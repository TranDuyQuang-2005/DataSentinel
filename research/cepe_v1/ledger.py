"""Durable pre-dispatch accounting for Phase 07 connector work."""

from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from time import perf_counter
from typing import Any, Callable, Mapping
from uuid import uuid4


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _commitment(value: Any) -> str:
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode()).hexdigest()


class ResourceBudgetExceeded(RuntimeError):
    pass


class DurableConnectorResourceLedger:
    """Atomic reservation and reconciliation for actual connector dispatches."""

    CATEGORIES = {
        "PROVISIONING", "SOURCE_REGISTRATION", "CATALOG", "ATTESTATION",
        "SEED_DISCOVERY", "CLOSURE_EXPANSION", "EXTRACTION", "MATERIALIZATION",
        "FEATURE_EXTRACTION", "CANDIDATE_GENERATION", "REPLAY",
        "PROTECTED_CONSTRAINTS", "ALTERNATIVE_VERIFICATION", "CLEANUP",
    }

    def __init__(
        self, path: str | Path, *, run_id: str,
        actual_attempt_cap: int, logical_unit_cap: int,
        workstream_caps: Mapping[str, Mapping[str, int]], cleanup_reserve: int = 25,
    ) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.run_id = str(run_id)
        self.actual_attempt_cap = int(actual_attempt_cap)
        self.logical_unit_cap = int(logical_unit_cap)
        self.workstream_caps = {
            str(key): {str(k): int(v) for k, v in value.items()}
            for key, value in workstream_caps.items()
        }
        self.cleanup_reserve = int(cleanup_reserve)
        if min(self.actual_attempt_cap, self.logical_unit_cap) <= self.cleanup_reserve:
            raise ValueError("RESOURCE_CAP_INVALID")
        with self._db() as db:
            db.executescript("""
            PRAGMA journal_mode=WAL;
            PRAGMA synchronous=FULL;
            CREATE TABLE IF NOT EXISTS metadata(
              run_id TEXT PRIMARY KEY, actual_cap INTEGER NOT NULL,
              logical_cap INTEGER NOT NULL, cleanup_reserve INTEGER NOT NULL,
              workstream_caps_json TEXT NOT NULL, created_at_utc TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS attempts(
              attempt_id TEXT PRIMARY KEY, run_id TEXT NOT NULL,
              workstream TEXT NOT NULL, backend TEXT NOT NULL, source_id TEXT NOT NULL,
              snapshot_id TEXT NOT NULL, policy_id TEXT NOT NULL,
              execution_stage TEXT NOT NULL, category TEXT NOT NULL,
              statement_commitment_sha256 TEXT NOT NULL,
              reserved_actual_attempts INTEGER NOT NULL,
              reserved_logical_units INTEGER NOT NULL,
              dispatch_state TEXT NOT NULL, completion_state TEXT NOT NULL,
              failure_reason TEXT, actual_attempts INTEGER,
              actual_logical_units INTEGER, rows_returned INTEGER,
              bytes_returned INTEGER, wall_ms REAL, cleanup_status TEXT,
              created_at_utc TEXT NOT NULL, completed_at_utc TEXT
            );
            """)
            row = db.execute("SELECT * FROM metadata WHERE run_id=?", (self.run_id,)).fetchone()
            expected = json.dumps(self.workstream_caps, sort_keys=True, separators=(",", ":"))
            if row is None:
                db.execute("INSERT INTO metadata VALUES(?,?,?,?,?,?)", (
                    self.run_id, self.actual_attempt_cap, self.logical_unit_cap,
                    self.cleanup_reserve, expected, _now(),
                ))
            elif tuple(row[1:5]) != (
                self.actual_attempt_cap, self.logical_unit_cap, self.cleanup_reserve, expected,
            ):
                raise RuntimeError("RESOURCE_LEDGER_METADATA_MISMATCH")

    def _db(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path, timeout=30)

    @staticmethod
    def _usage(db: sqlite3.Connection, run_id: str, workstream: str | None = None) -> tuple[int, int]:
        where = "run_id=?" + (" AND workstream=?" if workstream is not None else "")
        args = (run_id,) if workstream is None else (run_id, workstream)
        row = db.execute(
            "SELECT COALESCE(SUM(MAX(reserved_actual_attempts,COALESCE(actual_attempts,0))),0),"
            "COALESCE(SUM(MAX(reserved_logical_units,COALESCE(actual_logical_units,0))),0) "
            "FROM attempts WHERE " + where, args,
        ).fetchone()
        return int(row[0]), int(row[1])

    def reserve(
        self, *, workstream: str, backend: str, source_id: str, snapshot_id: str,
        policy_id: str, stage: str, category: str, statement: Any,
        logical_units: int = 1,
    ) -> str:
        if category not in self.CATEGORIES:
            raise ValueError("RESOURCE_CATEGORY_INVALID")
        workstream = str(workstream)
        logical_units = int(logical_units)
        if logical_units <= 0:
            raise ValueError("LOGICAL_UNITS_INVALID")
        attempt_id = "CEPE-SQL-" + uuid4().hex.upper()
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            actual, logical = self._usage(db, self.run_id)
            cleanup = category == "CLEANUP"
            actual_cap = self.actual_attempt_cap if cleanup else self.actual_attempt_cap - self.cleanup_reserve
            logical_cap = self.logical_unit_cap if cleanup else self.logical_unit_cap - self.cleanup_reserve
            scope_actual, scope_logical = self._usage(db, self.run_id, workstream)
            scope = self.workstream_caps.get(workstream)
            violations = []
            if actual + 1 > actual_cap:
                violations.append("PROGRAM_ACTUAL_ATTEMPT_CAP")
            if logical + logical_units > logical_cap:
                violations.append("PROGRAM_LOGICAL_UNIT_CAP")
            if scope:
                if scope_actual + 1 > int(scope["actual_sql_attempts"]):
                    violations.append("WORKSTREAM_ACTUAL_ATTEMPT_CAP")
                if scope_logical + logical_units > int(scope["logical_units"]):
                    violations.append("WORKSTREAM_LOGICAL_UNIT_CAP")
            if violations:
                db.rollback()
                raise ResourceBudgetExceeded("RESOURCE_PRE_DISPATCH_REJECTED:" + ",".join(violations))
            db.execute(
                "INSERT INTO attempts VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    attempt_id, self.run_id, workstream, str(backend), str(source_id),
                    str(snapshot_id), str(policy_id), str(stage), category,
                    _commitment(statement), 1, logical_units, "RESERVED",
                    "OPEN", None, None, None, None, None, None, None,
                    _now(), None,
                ),
            )
            db.commit()
        return attempt_id

    def mark_dispatched(self, attempt_id: str) -> None:
        with self._db() as db:
            changed = db.execute(
                "UPDATE attempts SET dispatch_state='DISPATCHED' WHERE attempt_id=? AND run_id=? AND completion_state='OPEN' AND dispatch_state='RESERVED'",
                (attempt_id, self.run_id),
            ).rowcount
            if changed != 1:
                raise RuntimeError("RESOURCE_ATTEMPT_NOT_RESERVED")

    def complete(
        self, attempt_id: str, *, state: str, actual_logical_units: int = 1,
        rows_returned: int = 0, bytes_returned: int = 0, wall_ms: float = 0,
        failure_reason: str | None = None, cleanup_status: str | None = None,
    ) -> None:
        if state not in {"SUCCEEDED", "FAILED", "TIMEOUT", "REJECTED"}:
            raise ValueError("RESOURCE_COMPLETION_STATE_INVALID")
        with self._db() as db:
            changed = db.execute(
                "UPDATE attempts SET completion_state=?,failure_reason=?,actual_attempts=?,"
                "actual_logical_units=?,rows_returned=?,bytes_returned=?,wall_ms=?,"
                "cleanup_status=?,completed_at_utc=? WHERE attempt_id=? AND run_id=? AND completion_state='OPEN'",
                (
                    state, failure_reason, 0 if state == "REJECTED" else 1,
                    int(actual_logical_units), int(rows_returned), int(bytes_returned),
                    float(wall_ms), cleanup_status, _now(), attempt_id, self.run_id,
                ),
            ).rowcount
            if changed != 1:
                raise RuntimeError("RESOURCE_ATTEMPT_NOT_OPEN")

    def dispatch(self, operation: Callable[[], Any], **reservation: Any) -> Any:
        attempt = self.reserve(**reservation)
        self.mark_dispatched(attempt)
        started = perf_counter()
        try:
            value = operation()
        except Exception as exc:
            self.complete(
                attempt, state="FAILED", wall_ms=(perf_counter() - started) * 1000,
                failure_reason=type(exc).__name__ + ":" + str(exc),
            )
            raise
        rows = len(value) if isinstance(value, (list, tuple)) else 0
        byte_count = len(json.dumps(value, default=str).encode()) if rows else 0
        self.complete(
            attempt, state="SUCCEEDED", rows_returned=rows,
            bytes_returned=byte_count, wall_ms=(perf_counter() - started) * 1000,
        )
        return value

    def reconcile_open(self, reason: str) -> int:
        with self._db() as db:
            changed = db.execute(
                "UPDATE attempts SET completion_state='FAILED',failure_reason=?,"
                "actual_attempts=CASE WHEN dispatch_state='DISPATCHED' THEN 1 ELSE 0 END,"
                "actual_logical_units=reserved_logical_units,completed_at_utc=? "
                "WHERE run_id=? AND completion_state='OPEN'",
                ("INTERRUPTED:" + str(reason), _now(), self.run_id),
            ).rowcount
        return int(changed)

    def export(self) -> dict[str, Any]:
        with self._db() as db:
            db.row_factory = sqlite3.Row
            rows = [dict(row) for row in db.execute(
                "SELECT * FROM attempts WHERE run_id=? ORDER BY created_at_utc,attempt_id",
                (self.run_id,),
            )]
        actual = sum(max(row["reserved_actual_attempts"], row["actual_attempts"] or 0) for row in rows)
        logical = sum(max(row["reserved_logical_units"], row["actual_logical_units"] or 0) for row in rows)
        return {
            "schema_version": "datasentinel-phase07-durable-connector-ledger-1.0.0",
            "claim_status": "MEASURED",
            "run_id": self.run_id,
            "actual_sql_attempts_used_or_reserved": actual,
            "logical_units_used_or_reserved": logical,
            "actual_sql_attempt_cap": self.actual_attempt_cap,
            "logical_unit_cap": self.logical_unit_cap,
            "within_both_caps": actual <= self.actual_attempt_cap and logical <= self.logical_unit_cap,
            "unreconciled": sum(row["completion_state"] == "OPEN" for row in rows),
            "failed": sum(row["completion_state"] in {"FAILED", "TIMEOUT"} for row in rows),
            "by_category": {
                category: sum(row["actual_attempts"] or 0 for row in rows if row["category"] == category)
                for category in sorted({row["category"] for row in rows})
            },
            "rows": rows,
        }


class LedgeredCursor:
    """Driver cursor proxy that reserves each actual dispatch durably."""

    def __init__(self, cursor: Any, ledger: DurableConnectorResourceLedger, context: Mapping[str, Any]) -> None:
        self._cursor = cursor
        self._ledger = ledger
        self._context = dict(context)

    def execute(self, statement: Any, params: Any = None, **kwargs: Any) -> Any:
        return self._ledger.dispatch(
            lambda: self._cursor.execute(statement, params, **kwargs),
            statement={"sql": str(statement), "params_present": params is not None},
            **self._context,
        )

    def executemany(self, statement: Any, values: Any, **kwargs: Any) -> Any:
        materialized = list(values)
        return self._ledger.dispatch(
            lambda: self._cursor.executemany(statement, materialized, **kwargs),
            statement={"sql": str(statement), "batch_size": len(materialized)},
            logical_units=max(1, len(materialized)), **self._context,
        )

    def __getattr__(self, name: str) -> Any:
        return getattr(self._cursor, name)

    def __enter__(self) -> "LedgeredCursor":
        self._cursor.__enter__()
        return self

    def __exit__(self, *args: Any) -> Any:
        return self._cursor.__exit__(*args)


class LedgeredConnection:
    """Connection proxy used by the Phase 07 PostgreSQL adapter."""

    def __init__(self, connection: Any, ledger: DurableConnectorResourceLedger, context: Mapping[str, Any]) -> None:
        self._connection = connection
        self._ledger = ledger
        self._context = dict(context)

    def cursor(self, *args: Any, **kwargs: Any) -> LedgeredCursor:
        return LedgeredCursor(self._connection.cursor(*args, **kwargs), self._ledger, self._context)

    def rollback(self) -> Any:
        context = {**self._context, "category": "CLEANUP", "stage": "ROLLBACK"}
        return self._ledger.dispatch(self._connection.rollback, statement="DRIVER_ROLLBACK", **context)

    def commit(self) -> Any:
        context = {**self._context, "category": "CLEANUP", "stage": "COMMIT"}
        return self._ledger.dispatch(self._connection.commit, statement="DRIVER_COMMIT", **context)

    def close(self) -> Any:
        return self._connection.close()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._connection, name)
