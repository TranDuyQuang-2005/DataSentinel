"""Durable atomic reservation and settlement for broker-owned budgets."""
from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
from pathlib import Path
import sqlite3
from typing import Any


class BudgetExceeded(RuntimeError):
    pass


@dataclass(frozen=True)
class Cost:
    candidate_attempts: int
    sql_executions: int
    result_rows: int
    wall_ms: int

    def __post_init__(self) -> None:
        for value in asdict(self).values():
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError("COST_MUST_BE_EXPLICIT_NONNEGATIVE_INTEGERS")


@dataclass(frozen=True)
class Limits:
    max_candidates: int
    max_sql_executions: int
    max_result_rows: int
    max_wall_ms: int

    def __post_init__(self) -> None:
        values = asdict(self).values()
        if any(isinstance(value, bool) or not isinstance(value, int) or value < 0 for value in values):
            raise ValueError("LIMITS_MUST_BE_NONNEGATIVE_INTEGERS")


_METRICS = ("candidate_attempts", "sql_executions", "result_rows", "wall_ms")


class BudgetLedger:
    """SQLite-backed ledger; reservations survive process restarts."""

    def __init__(self, path: str | Path):
        self.path = str(path)
        with self._connect() as connection:
            connection.executescript("""
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS sessions(
              session_id TEXT PRIMARY KEY, run_id TEXT NOT NULL, incident_id TEXT NOT NULL,
              limits_json TEXT NOT NULL, used_json TEXT NOT NULL, reserved_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS reservations(
              reservation_id TEXT PRIMARY KEY, session_id TEXT NOT NULL,
              request_id TEXT NOT NULL, payload_digest TEXT NOT NULL,
              estimated_json TEXT NOT NULL, actual_json TEXT, state TEXT NOT NULL,
              outcome TEXT, receipt_id TEXT UNIQUE, within_budget INTEGER,
              UNIQUE(session_id, request_id),
              FOREIGN KEY(session_id) REFERENCES sessions(session_id)
            );
            """)

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        return connection

    @staticmethod
    def _json(value: Any) -> str:
        return json.dumps(value, sort_keys=True, separators=(",", ":"))

    def create_session(self, session_id: str, run_id: str, incident_id: str, limits: Limits) -> None:
        if not session_id or not run_id or not incident_id:
            raise ValueError("SESSION_BINDINGS_REQUIRED")
        zero = {name: 0 for name in _METRICS}
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute("SELECT * FROM sessions WHERE session_id=?", (session_id,)).fetchone()
            expected = self._json(asdict(limits))
            if row is None:
                connection.execute(
                    "INSERT INTO sessions VALUES(?,?,?,?,?,?)",
                    (session_id, run_id, incident_id, expected, self._json(zero), self._json(zero)),
                )
            elif (row["run_id"], row["incident_id"], row["limits_json"]) != (run_id, incident_id, expected):
                connection.rollback()
                raise ValueError("SESSION_ID_REUSE_WITH_DIFFERENT_BINDINGS")
            connection.commit()

    def reserve(
        self, session_id: str, request_id: str, payload_digest: str, estimated: Cost
    ) -> dict[str, Any]:
        if not request_id or not payload_digest:
            raise ValueError("REQUEST_ID_AND_PAYLOAD_DIGEST_REQUIRED")
        if estimated.candidate_attempts <= 0:
            raise ValueError("RESERVATION_MUST_COUNT_CANDIDATE_ATTEMPT")
        estimate = asdict(estimated)
        reservation_id = "RSV2-" + hashlib.sha256(
            f"{session_id}\0{request_id}\0{payload_digest}".encode()
        ).hexdigest()[:32].upper()
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                "SELECT * FROM reservations WHERE session_id=? AND request_id=?",
                (session_id, request_id),
            ).fetchone()
            if existing is not None:
                if existing["payload_digest"] != payload_digest:
                    connection.rollback()
                    raise ValueError("IDEMPOTENCY_KEY_REUSED_WITH_DIFFERENT_PAYLOAD")
                connection.commit()
                return {"reservation_id": existing["reservation_id"], "state": existing["state"], "idempotent": True}
            session = connection.execute("SELECT * FROM sessions WHERE session_id=?", (session_id,)).fetchone()
            if session is None:
                connection.rollback()
                raise ValueError("SESSION_NOT_FOUND")
            limits = json.loads(session["limits_json"])
            used = json.loads(session["used_json"])
            reserved = json.loads(session["reserved_json"])
            exceeded = [name for name in _METRICS if used[name] + reserved[name] + estimate[name] > limits["max_" + ("candidates" if name == "candidate_attempts" else name)]]
            if exceeded:
                connection.rollback()
                raise BudgetExceeded("BUDGET_RESERVATION_EXHAUSTED:" + ",".join(exceeded))
            for name in _METRICS:
                reserved[name] += estimate[name]
            connection.execute("UPDATE sessions SET reserved_json=? WHERE session_id=?", (self._json(reserved), session_id))
            connection.execute(
                "INSERT INTO reservations(reservation_id,session_id,request_id,payload_digest,estimated_json,state) VALUES(?,?,?,?,?,?)",
                (reservation_id, session_id, request_id, payload_digest, self._json(estimate), "RESERVED"),
            )
            connection.commit()
        return {"reservation_id": reservation_id, "state": "RESERVED", "idempotent": False}

    def settle(
        self, reservation_id: str, actual: Cost, *, outcome: str, receipt_id: str
    ) -> dict[str, Any]:
        if not outcome or not receipt_id:
            raise ValueError("OUTCOME_AND_RECEIPT_REQUIRED")
        actual_value = asdict(actual)
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            reservation = connection.execute(
                "SELECT * FROM reservations WHERE reservation_id=?", (reservation_id,)
            ).fetchone()
            if reservation is None:
                connection.rollback()
                raise ValueError("RESERVATION_NOT_FOUND")
            if reservation["state"] == "SETTLED":
                if reservation["actual_json"] != self._json(actual_value) or reservation["outcome"] != outcome or reservation["receipt_id"] != receipt_id:
                    connection.rollback()
                    raise ValueError("SETTLEMENT_REPLAY_MISMATCH")
                connection.commit()
                return {"reservation_id": reservation_id, "within_budget": bool(reservation["within_budget"]), "idempotent": True}
            session = connection.execute("SELECT * FROM sessions WHERE session_id=?", (reservation["session_id"],)).fetchone()
            limits = json.loads(session["limits_json"])
            used = json.loads(session["used_json"])
            reserved = json.loads(session["reserved_json"])
            estimated = json.loads(reservation["estimated_json"])
            for name in _METRICS:
                reserved[name] -= estimated[name]
                used[name] += actual_value[name]
            within = all(used[name] <= limits["max_" + ("candidates" if name == "candidate_attempts" else name)] for name in _METRICS)
            try:
                connection.execute(
                    "UPDATE reservations SET actual_json=?,state='SETTLED',outcome=?,receipt_id=?,within_budget=? WHERE reservation_id=?",
                    (self._json(actual_value), outcome, receipt_id, int(within), reservation_id),
                )
            except sqlite3.IntegrityError as exc:
                connection.rollback()
                raise ValueError("RECEIPT_ID_REUSE") from exc
            connection.execute(
                "UPDATE sessions SET used_json=?,reserved_json=? WHERE session_id=?",
                (self._json(used), self._json(reserved), reservation["session_id"]),
            )
            connection.commit()
        return {
            "reservation_id": reservation_id,
            "within_budget": within,
            "idempotent": False,
            "verdict_allowed": within and outcome != "BUDGET_EXHAUSTED",
            "used": used,
        }

    def snapshot(self, session_id: str) -> dict[str, Any]:
        with self._connect() as connection:
            row = connection.execute("SELECT * FROM sessions WHERE session_id=?", (session_id,)).fetchone()
            if row is None:
                raise ValueError("SESSION_NOT_FOUND")
            return {
                "session_id": session_id,
                "run_id": row["run_id"],
                "incident_id": row["incident_id"],
                "limits": json.loads(row["limits_json"]),
                "used": json.loads(row["used_json"]),
                "reserved": json.loads(row["reserved_json"]),
            }
