"""Durable local broker session, budget, idempotency and receipt ledger."""
from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class SessionError(RuntimeError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class SessionContext:
    session_id: str
    incident_handle: str
    expires_at_epoch: float
    wall_deadline_epoch: float
    sql_limit: int
    sql_used: int

    @property
    def remaining_wall_ms(self) -> int:
        return max(0, int((self.wall_deadline_epoch - time.time()) * 1000))


class DurableSessionStore:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=5.0, isolation_level=None)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA busy_timeout=5000")
        return connection

    def _initialize(self) -> None:
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=FULL")
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS sessions(
                    session_id TEXT PRIMARY KEY,
                    token_sha256 TEXT NOT NULL UNIQUE,
                    incident_handle TEXT NOT NULL,
                    created_at_epoch REAL NOT NULL,
                    expires_at_epoch REAL NOT NULL,
                    wall_deadline_epoch REAL NOT NULL,
                    sql_limit INTEGER NOT NULL CHECK(sql_limit > 0),
                    sql_used INTEGER NOT NULL DEFAULT 0 CHECK(sql_used >= 0),
                    status TEXT NOT NULL DEFAULT 'ACTIVE'
                );
                CREATE TABLE IF NOT EXISTS requests(
                    session_id TEXT NOT NULL,
                    request_id TEXT NOT NULL,
                    operation TEXT NOT NULL,
                    response_json TEXT NOT NULL,
                    created_at_epoch REAL NOT NULL,
                    PRIMARY KEY(session_id, request_id),
                    FOREIGN KEY(session_id) REFERENCES sessions(session_id)
                );
                CREATE TABLE IF NOT EXISTS receipts(
                    receipt_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    receipt_json TEXT NOT NULL,
                    created_at_epoch REAL NOT NULL,
                    FOREIGN KEY(session_id) REFERENCES sessions(session_id)
                );
            """)
            columns = {row[1] for row in conn.execute("PRAGMA table_info(requests)")}
            if "request_sha256" not in columns:
                conn.execute("ALTER TABLE requests ADD COLUMN request_sha256 TEXT")
            if "request_status" not in columns:
                conn.execute("ALTER TABLE requests ADD COLUMN request_status TEXT NOT NULL DEFAULT 'COMPLETE'")

    @staticmethod
    def _token_hash(token: str) -> str:
        return hashlib.sha256(token.encode()).hexdigest()

    def health(self) -> bool:
        with self._connect() as conn:
            return conn.execute("SELECT 1").fetchone()[0] == 1

    @staticmethod
    def request_sha256(
        session_id: str, incident_handle: str, operation: str, candidate_id: str, plan_id: str,
    ) -> str:
        payload = json.dumps({
            "session_id": session_id, "incident_handle": incident_handle,
            "operation": operation, "candidate_id": candidate_id, "plan_id": plan_id,
        }, sort_keys=True, separators=(",", ":")).encode()
        return hashlib.sha256(payload).hexdigest()

    def create(self, incident_handle: str, sql_limit: int, wall_ms: int, *, token_ttl_seconds: int = 300) -> tuple[str, SessionContext]:
        now = time.time()
        token = secrets.token_urlsafe(32)
        session_id = "SES4-" + secrets.token_hex(12).upper()
        expires = now + token_ttl_seconds
        wall_deadline = now + wall_ms / 1000
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO sessions(session_id,token_sha256,incident_handle,created_at_epoch,expires_at_epoch,wall_deadline_epoch,sql_limit) VALUES(?,?,?,?,?,?,?)",
                (session_id, self._token_hash(token), incident_handle, now, expires, wall_deadline, sql_limit),
            )
        return token, SessionContext(session_id, incident_handle, expires, wall_deadline, sql_limit, 0)

    def authenticate(self, token: str, incident_handle: str | None = None) -> SessionContext:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM sessions WHERE token_sha256=?", (self._token_hash(token),)).fetchone()
        if row is None:
            raise SessionError("SESSION_TOKEN_INVALID")
        if row["status"] != "ACTIVE":
            raise SessionError("SESSION_NOT_ACTIVE")
        now = time.time()
        if now > row["expires_at_epoch"]:
            raise SessionError("SESSION_TOKEN_EXPIRED")
        if incident_handle is not None and row["incident_handle"] != incident_handle:
            raise SessionError("SESSION_INCIDENT_SCOPE_MISMATCH")
        return SessionContext(row["session_id"], row["incident_handle"], row["expires_at_epoch"], row["wall_deadline_epoch"], row["sql_limit"], row["sql_used"])

    def reserve(self, session_id: str, sql_count: int) -> SessionContext:
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM sessions WHERE session_id=?", (session_id,)).fetchone()
            if row is None or row["status"] != "ACTIVE":
                conn.execute("ROLLBACK")
                raise SessionError("SESSION_NOT_ACTIVE")
            now = time.time()
            if now > row["wall_deadline_epoch"]:
                conn.execute("ROLLBACK")
                raise SessionError("SESSION_WALL_BUDGET_EXHAUSTED")
            if row["sql_used"] + sql_count > row["sql_limit"]:
                conn.execute("ROLLBACK")
                raise SessionError("SESSION_SQL_BUDGET_EXHAUSTED")
            conn.execute("UPDATE sessions SET sql_used=sql_used+? WHERE session_id=?", (sql_count, session_id))
            conn.execute("COMMIT")
        return self.context(session_id)

    def context(self, session_id: str) -> SessionContext:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM sessions WHERE session_id=?", (session_id,)).fetchone()
        if row is None:
            raise SessionError("SESSION_NOT_ACTIVE")
        return SessionContext(row["session_id"], row["incident_handle"], row["expires_at_epoch"], row["wall_deadline_epoch"], row["sql_limit"], row["sql_used"])

    def cached_response(self, session_id: str, request_id: str, operation: str, request_sha256: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT operation,request_sha256,request_status,response_json FROM requests WHERE session_id=? AND request_id=?", (session_id, request_id)).fetchone()
        if row is None:
            return None
        if row["operation"] != operation:
            raise SessionError("IDEMPOTENCY_KEY_OPERATION_MISMATCH")
        if row["request_sha256"] != request_sha256:
            raise SessionError("IDEMPOTENCY_KEY_REQUEST_MISMATCH")
        if row["request_status"] != "COMPLETE":
            raise SessionError("IDEMPOTENCY_REQUEST_IN_PROGRESS")
        return json.loads(row["response_json"])

    def claim_request(self, session_id: str, request_id: str, operation: str, request_sha256: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT operation,request_sha256,request_status,response_json FROM requests WHERE session_id=? AND request_id=?",
                (session_id, request_id),
            ).fetchone()
            if row is not None:
                conn.execute("COMMIT")
                if row["operation"] != operation:
                    raise SessionError("IDEMPOTENCY_KEY_OPERATION_MISMATCH")
                if row["request_sha256"] != request_sha256:
                    raise SessionError("IDEMPOTENCY_KEY_REQUEST_MISMATCH")
                if row["request_status"] != "COMPLETE":
                    raise SessionError("IDEMPOTENCY_REQUEST_IN_PROGRESS")
                return json.loads(row["response_json"])
            conn.execute(
                "INSERT INTO requests(session_id,request_id,operation,response_json,created_at_epoch,request_sha256,request_status) VALUES(?,?,?,?,?,?,?)",
                (session_id, request_id, operation, "{}", time.time(), request_sha256, "PENDING"),
            )
            conn.execute("COMMIT")
        return None

    def store_response(self, session_id: str, request_id: str, operation: str, request_sha256: str, response: dict[str, Any]) -> None:
        payload = json.dumps(response, sort_keys=True, separators=(",", ":"), default=str)
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT operation,request_sha256,request_status,response_json FROM requests WHERE session_id=? AND request_id=?",
                (session_id, request_id),
            ).fetchone()
            if row is None:
                conn.execute(
                    "INSERT INTO requests(session_id,request_id,operation,response_json,created_at_epoch,request_sha256,request_status) VALUES(?,?,?,?,?,?,?)",
                    (session_id, request_id, operation, payload, time.time(), request_sha256, "COMPLETE"),
                )
            elif row["operation"] != operation:
                conn.execute("ROLLBACK")
                raise SessionError("IDEMPOTENCY_KEY_OPERATION_MISMATCH")
            elif row["request_sha256"] != request_sha256:
                conn.execute("ROLLBACK")
                raise SessionError("IDEMPOTENCY_KEY_REQUEST_MISMATCH")
            elif row["request_status"] == "COMPLETE" and json.loads(row["response_json"]) != json.loads(payload):
                conn.execute("ROLLBACK")
                raise SessionError("IDEMPOTENCY_RESPONSE_CONFLICT")
            else:
                conn.execute(
                    "UPDATE requests SET response_json=?,request_status='COMPLETE' WHERE session_id=? AND request_id=?",
                    (payload, session_id, request_id),
                )
            conn.execute("COMMIT")

    def store_receipt(self, session_id: str, receipt_id: str, receipt: dict[str, Any]) -> None:
        payload = json.dumps(receipt, sort_keys=True, separators=(",", ":"), default=str)
        with self._connect() as conn:
            conn.execute("INSERT INTO receipts VALUES(?,?,?,?)", (receipt_id, session_id, payload, time.time()))

    def receipt(self, session_id: str, receipt_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT receipt_json FROM receipts WHERE session_id=? AND receipt_id=?", (session_id, receipt_id)).fetchone()
        return None if row is None else json.loads(row["receipt_json"])
