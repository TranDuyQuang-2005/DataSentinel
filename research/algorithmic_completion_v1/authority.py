"""Durable one-shot authorization state machine used before protected DDL."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import hmac
import json
from pathlib import Path
import sqlite3
from typing import Any, Mapping
from uuid import uuid4


TERMINAL = {"COMPLETED", "FAILED_TERMINAL"}
STATES = {"UNCONSUMED", "RESERVED", "CONSUMED", *TERMINAL}


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass(frozen=True)
class AuthorityBinding:
    authorization_id: str
    cohort_id: str
    cohort_manifest_sha256: str
    protocol_sha256: str
    runtime_commit: str
    p1_sha256: str
    p2_sha256: str
    evaluator_version: str
    scope: str
    approved_budget: int
    reference_commitment_sha256: str
    issuer: str
    attempt_policy: str

    def __post_init__(self) -> None:
        if any(not str(getattr(self, name)).strip() for name in self.__dataclass_fields__ if name != "approved_budget"):
            raise ValueError("AUTHORITY_BINDING_INCOMPLETE")
        for name in ("cohort_manifest_sha256", "protocol_sha256", "p1_sha256", "p2_sha256", "reference_commitment_sha256"):
            if len(str(getattr(self, name))) != 64:
                raise ValueError("AUTHORITY_HASH_INVALID:" + name)
        if self.approved_budget <= 0:
            raise ValueError("AUTHORITY_BUDGET_INVALID")

    def body(self) -> dict[str, Any]:
        return {name: getattr(self, name) for name in self.__dataclass_fields__}


class DurableOneShotLedger:
    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._db() as db:
            db.executescript("""
                PRAGMA journal_mode=WAL;
                PRAGMA synchronous=FULL;
                CREATE TABLE IF NOT EXISTS authorities(
                    authorization_id TEXT PRIMARY KEY,
                    binding_json TEXT NOT NULL,
                    binding_sha256 TEXT NOT NULL,
                    issuer_signature TEXT NOT NULL,
                    state TEXT NOT NULL,
                    claim_token TEXT,
                    protected_ddl_dispatched INTEGER NOT NULL DEFAULT 0,
                    created_at_utc TEXT NOT NULL,
                    updated_at_utc TEXT NOT NULL,
                    terminal_reason TEXT
                );
                CREATE TABLE IF NOT EXISTS transitions(
                    transition_id TEXT PRIMARY KEY,
                    authorization_id TEXT NOT NULL,
                    from_state TEXT NOT NULL,
                    to_state TEXT NOT NULL,
                    claim_token TEXT,
                    created_at_utc TEXT NOT NULL,
                    reason TEXT NOT NULL
                );
            """)

    def _db(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=15, isolation_level=None)
        db.execute("PRAGMA busy_timeout=15000")
        return db

    def register(self, binding: AuthorityBinding, *, issuer_signature: str, issuer_key: bytes) -> None:
        body = binding.body()
        expected = hmac.new(issuer_key, canonical(body), sha256).hexdigest()
        if not hmac.compare_digest(expected, issuer_signature):
            raise ValueError("AUTHORITY_ISSUER_SIGNATURE_INVALID")
        encoded = canonical(body).decode("ascii")
        commitment = sha256(encoded.encode("ascii")).hexdigest()
        now = utc_now()
        with self._db() as db:
            try:
                db.execute("BEGIN IMMEDIATE")
                db.execute(
                    "INSERT INTO authorities VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (binding.authorization_id, encoded, commitment, issuer_signature, "UNCONSUMED", None, 0, now, now, None),
                )
                db.commit()
            except sqlite3.IntegrityError as exc:
                db.rollback()
                raise RuntimeError("AUTHORITY_ALREADY_REGISTERED") from exc

    def claim(self, authorization_id: str, *, expected_binding_sha256: str) -> str:
        token = "CLAIM-" + uuid4().hex.upper()
        now = utc_now()
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT state,binding_sha256 FROM authorities WHERE authorization_id=?", (authorization_id,),
            ).fetchone()
            if row is None or row[1] != expected_binding_sha256:
                db.rollback()
                raise RuntimeError("AUTHORITY_BINDING_MISMATCH_OR_MISSING")
            if row[0] != "UNCONSUMED":
                db.rollback()
                raise RuntimeError("AUTHORITY_NOT_UNCONSUMED:" + str(row[0]))
            changed = db.execute(
                "UPDATE authorities SET state='RESERVED',claim_token=?,updated_at_utc=? WHERE authorization_id=? AND state='UNCONSUMED'",
                (token, now, authorization_id),
            ).rowcount
            if changed != 1:
                db.rollback()
                raise RuntimeError("AUTHORITY_ATOMIC_CLAIM_LOST")
            self._transition(db, authorization_id, "UNCONSUMED", "RESERVED", token, "ATOMIC_PRE_DDL_RESERVATION")
            db.commit()
        return token

    def consume_before_ddl(self, authorization_id: str, claim_token: str) -> None:
        now = utc_now()
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            changed = db.execute(
                "UPDATE authorities SET state='CONSUMED',protected_ddl_dispatched=1,updated_at_utc=? WHERE authorization_id=? AND state='RESERVED' AND claim_token=?",
                (now, authorization_id, claim_token),
            ).rowcount
            if changed != 1:
                db.rollback()
                raise RuntimeError("AUTHORITY_CONSUMPTION_PRECONDITION_FAILED")
            self._transition(db, authorization_id, "RESERVED", "CONSUMED", claim_token, "FIRST_PROTECTED_DDL_DISPATCH")
            db.commit()

    def complete(self, authorization_id: str, claim_token: str) -> None:
        self._terminal(authorization_id, claim_token, "COMPLETED", "EXECUTION_COMPLETED")

    def fail_terminal(self, authorization_id: str, claim_token: str, reason: str) -> None:
        self._terminal(authorization_id, claim_token, "FAILED_TERMINAL", reason)

    def _terminal(self, authorization_id: str, claim_token: str, target: str, reason: str) -> None:
        now = utc_now()
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT state,claim_token,protected_ddl_dispatched FROM authorities WHERE authorization_id=?", (authorization_id,),
            ).fetchone()
            if row is None or row[1] != claim_token or row[0] not in {"RESERVED", "CONSUMED"}:
                db.rollback()
                raise RuntimeError("AUTHORITY_TERMINAL_PRECONDITION_FAILED")
            if row[0] == "RESERVED" and target == "COMPLETED":
                db.rollback()
                raise RuntimeError("UNCONSUMED_AUTHORITY_CANNOT_COMPLETE")
            db.execute(
                "UPDATE authorities SET state=?,updated_at_utc=?,terminal_reason=? WHERE authorization_id=?",
                (target, now, reason, authorization_id),
            )
            self._transition(db, authorization_id, row[0], target, claim_token, reason)
            db.commit()

    def reconcile_uncertain(self, authorization_id: str, claim_token: str, reason: str) -> None:
        self.fail_terminal(authorization_id, claim_token, "UNCERTAIN_EXECUTION_FAIL_CLOSED:" + reason)

    def status(self, authorization_id: str) -> dict[str, Any]:
        with self._db() as db:
            row = db.execute(
                "SELECT binding_sha256,state,claim_token,protected_ddl_dispatched,terminal_reason FROM authorities WHERE authorization_id=?",
                (authorization_id,),
            ).fetchone()
            transitions = db.execute(
                "SELECT from_state,to_state,reason FROM transitions WHERE authorization_id=? ORDER BY rowid", (authorization_id,),
            ).fetchall()
        if row is None:
            raise KeyError(authorization_id)
        return {
            "binding_sha256": row[0], "state": row[1], "claim_token": row[2],
            "protected_ddl_dispatched": bool(row[3]), "terminal_reason": row[4],
            "transitions": [{"from": value[0], "to": value[1], "reason": value[2]} for value in transitions],
        }

    @staticmethod
    def _transition(db: sqlite3.Connection, auth: str, source: str, target: str, token: str | None, reason: str) -> None:
        if source not in STATES or target not in STATES:
            raise ValueError("AUTHORITY_STATE_INVALID")
        db.execute(
            "INSERT INTO transitions VALUES(?,?,?,?,?,?,?)",
            ("TR-" + uuid4().hex.upper(), auth, source, target, token, utc_now(), reason),
        )
