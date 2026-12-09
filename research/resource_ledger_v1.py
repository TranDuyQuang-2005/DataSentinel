"""Durable, pre-dispatch SQL accounting for bounded local research runs."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
from hashlib import sha256
import sqlite3
from pathlib import Path
from time import perf_counter
from typing import Any, Iterator
from uuid import uuid4


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _query_digest(query: Any) -> str:
    return sha256(str(query).encode("utf-8", errors="replace")).hexdigest()


class SqlBudgetExceeded(RuntimeError):
    """Raised before dispatch when the locked SQL cap would be exceeded."""


class DurableSqlLedger:
    """Persist every SQL attempt before it reaches the PostgreSQL driver."""

    def __init__(self, path: Path, *, run_id: str, cap: int) -> None:
        self.path = Path(path)
        self.run_id = str(run_id)
        self.cap = int(cap)
        if self.cap <= 0:
            raise ValueError("SQL_CAP_MUST_BE_POSITIVE")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connection() as db:
            db.executescript(
                """
                PRAGMA journal_mode=WAL;
                PRAGMA synchronous=FULL;
                CREATE TABLE IF NOT EXISTS ledger_metadata (
                    run_id TEXT PRIMARY KEY,
                    sql_cap INTEGER NOT NULL,
                    created_at_utc TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS sql_attempts (
                    attempt_id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL,
                    lane TEXT NOT NULL,
                    phase TEXT NOT NULL,
                    query_sha256 TEXT NOT NULL,
                    planned_statements INTEGER NOT NULL,
                    actual_statements INTEGER,
                    started_at_utc TEXT NOT NULL,
                    completed_at_utc TEXT,
                    status TEXT NOT NULL,
                    error_type TEXT,
                    wall_ms REAL,
                    persisted_before_dispatch INTEGER NOT NULL,
                    reconciled INTEGER NOT NULL,
                    note TEXT
                );
                """
            )
            row = db.execute(
                "SELECT sql_cap FROM ledger_metadata WHERE run_id = ?", (self.run_id,),
            ).fetchone()
            if row is None:
                db.execute(
                    "INSERT INTO ledger_metadata(run_id, sql_cap, created_at_utc) VALUES (?, ?, ?)",
                    (self.run_id, self.cap, _utc_now()),
                )
            elif int(row[0]) != self.cap:
                raise RuntimeError("SQL_LEDGER_CAP_MISMATCH")

    def _connection(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path)
        db.execute("PRAGMA foreign_keys=ON")
        return db

    def used_or_reserved(self) -> int:
        with self._connection() as db:
            row = db.execute(
                """
                SELECT COALESCE(SUM(
                    CASE WHEN actual_statements IS NULL
                         THEN planned_statements
                         ELSE MAX(planned_statements, actual_statements)
                    END
                ), 0)
                FROM sql_attempts WHERE run_id = ?
                """,
                (self.run_id,),
            ).fetchone()
        return int(row[0] or 0)

    def begin(
        self, *, lane: str, phase: str, query: Any,
        planned_statements: int = 1, note: str | None = None,
    ) -> str:
        planned = int(planned_statements)
        if planned <= 0:
            raise ValueError("PLANNED_STATEMENTS_MUST_BE_POSITIVE")
        attempt_id = "SQL-" + uuid4().hex.upper()
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                """
                SELECT COALESCE(SUM(
                    CASE WHEN actual_statements IS NULL
                         THEN planned_statements
                         ELSE MAX(planned_statements, actual_statements)
                    END
                ), 0)
                FROM sql_attempts WHERE run_id = ?
                """,
                (self.run_id,),
            ).fetchone()
            used = int(row[0] or 0)
            if used + planned > self.cap:
                db.rollback()
                raise SqlBudgetExceeded(
                    f"SQL_BUDGET_PRE_DISPATCH_REJECTED:{used}+{planned}>{self.cap}"
                )
            db.execute(
                """
                INSERT INTO sql_attempts(
                    attempt_id, run_id, lane, phase, query_sha256,
                    planned_statements, started_at_utc, status,
                    persisted_before_dispatch, reconciled, note
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'STARTED', 1, 0, ?)
                """,
                (
                    attempt_id, self.run_id, str(lane), str(phase),
                    _query_digest(query), planned, _utc_now(), note,
                ),
            )
            db.commit()
        return attempt_id

    def finish(
        self, attempt_id: str, *, status: str, actual_statements: int,
        wall_ms: float, error_type: str | None = None,
    ) -> None:
        if status not in {"SUCCEEDED", "FAILED", "TIMEOUT", "CANCELLED"}:
            raise ValueError("SQL_ATTEMPT_TERMINAL_STATUS_INVALID")
        actual = int(actual_statements)
        if actual < 0:
            raise ValueError("ACTUAL_STATEMENTS_NEGATIVE")
        with self._connection() as db:
            updated = db.execute(
                """
                UPDATE sql_attempts
                   SET actual_statements = ?, completed_at_utc = ?, status = ?,
                       error_type = ?, wall_ms = ?, reconciled = 1
                 WHERE attempt_id = ? AND run_id = ? AND status = 'STARTED'
                """,
                (
                    actual, _utc_now(), status, error_type,
                    float(wall_ms), str(attempt_id), self.run_id,
                ),
            ).rowcount
            if updated != 1:
                raise RuntimeError("SQL_LEDGER_ATTEMPT_NOT_OPEN")
            db.commit()

    def record_post_hoc_known_attempt(
        self, *, attempt_id: str, lane: str, phase: str, query_sha256: str,
        actual_statements: int, status: str, note: str,
    ) -> None:
        """Preserve a known pre-ledger attempt without pretending pre-dispatch durability."""

        if not query_sha256 or len(query_sha256) != 64:
            raise ValueError("POST_HOC_QUERY_DIGEST_INVALID")
        with self._connection() as db:
            db.execute(
                """
                INSERT OR IGNORE INTO sql_attempts(
                    attempt_id, run_id, lane, phase, query_sha256,
                    planned_statements, actual_statements, started_at_utc,
                    completed_at_utc, status, persisted_before_dispatch,
                    reconciled, note
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 1, ?)
                """,
                (
                    attempt_id, self.run_id, lane, phase, query_sha256,
                    int(actual_statements), int(actual_statements), _utc_now(),
                    _utc_now(), status, note,
                ),
            )
            db.commit()

    def reconcile_started(self, *, reason: str) -> int:
        """Fail closed any attempt left open by an interrupted process."""

        with self._connection() as db:
            updated = db.execute(
                """
                UPDATE sql_attempts
                   SET actual_statements = planned_statements,
                       completed_at_utc = ?, status = 'FAILED',
                       error_type = 'INTERRUPTED_PROCESS', reconciled = 1,
                       note = COALESCE(note || ';', '') || ?
                 WHERE run_id = ? AND status = 'STARTED'
                """,
                (_utc_now(), str(reason), self.run_id),
            ).rowcount
            db.commit()
        return int(updated)

    def summary(self) -> dict[str, Any]:
        with self._connection() as db:
            rows = db.execute(
                """
                SELECT status, persisted_before_dispatch, reconciled,
                       planned_statements, actual_statements
                  FROM sql_attempts WHERE run_id = ?
                """,
                (self.run_id,),
            ).fetchall()
        status_counts: dict[str, int] = {}
        for row in rows:
            status_counts[str(row[0])] = status_counts.get(str(row[0]), 0) + 1
        used = sum(max(int(row[3]), int(row[4] or 0)) for row in rows)
        post_hoc = sum(int(row[1]) == 0 for row in rows)
        unreconciled = sum(int(row[2]) == 0 for row in rows)
        return {
            "schema_version": "datasentinel-durable-sql-ledger-summary-1.0.0",
            "claim_status": "MEASURED",
            "run_id": self.run_id,
            "sql_budget_cap": self.cap,
            "sql_used_or_reserved": used,
            "within_cap": used <= self.cap,
            "attempt_count": len(rows),
            "status_counts": dict(sorted(status_counts.items())),
            "post_hoc_known_attempt_count": post_hoc,
            "unreconciled_attempt_count": unreconciled,
            "durability_status": (
                "PASS" if rows and post_hoc == 0 and unreconciled == 0
                else "PARTIAL_PRE_LEDGER_ATTEMPT_RECORDED_POST_HOC"
                if post_hoc > 0 and unreconciled == 0
                else "NOT_VERIFIED"
            ),
        }


class LedgerCursor:
    def __init__(self, cursor: Any, ledger: DurableSqlLedger, *, lane: str, phase: str) -> None:
        self._cursor = cursor
        self._ledger = ledger
        self._lane = lane
        self._phase = phase

    def execute(self, query: Any, params: Any = None, **kwargs: Any) -> Any:
        attempt = self._ledger.begin(lane=self._lane, phase=self._phase, query=query)
        started = perf_counter()
        try:
            value = self._cursor.execute(query, params, **kwargs)
        except Exception as exc:
            self._ledger.finish(
                attempt, status="FAILED", actual_statements=1,
                wall_ms=(perf_counter() - started) * 1000,
                error_type=type(exc).__name__,
            )
            raise
        self._ledger.finish(
            attempt, status="SUCCEEDED", actual_statements=1,
            wall_ms=(perf_counter() - started) * 1000,
        )
        return value

    def executemany(self, query: Any, params_seq: Any, **kwargs: Any) -> Any:
        values = list(params_seq)
        planned = max(1, len(values))
        attempt = self._ledger.begin(
            lane=self._lane, phase=self._phase, query=query,
            planned_statements=planned,
        )
        started = perf_counter()
        try:
            value = self._cursor.executemany(query, values, **kwargs)
        except Exception as exc:
            self._ledger.finish(
                attempt, status="FAILED", actual_statements=planned,
                wall_ms=(perf_counter() - started) * 1000,
                error_type=type(exc).__name__,
            )
            raise
        self._ledger.finish(
            attempt, status="SUCCEEDED", actual_statements=planned,
            wall_ms=(perf_counter() - started) * 1000,
        )
        return value

    def __getattr__(self, name: str) -> Any:
        return getattr(self._cursor, name)

    def __enter__(self) -> "LedgerCursor":
        self._cursor.__enter__()
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> Any:
        return self._cursor.__exit__(exc_type, exc, traceback)


class LedgerConnection:
    """Small transparent proxy used by provisioners and brokers."""

    def __init__(self, connection: Any, ledger: DurableSqlLedger, *, lane: str, phase: str) -> None:
        self._connection = connection
        self._ledger = ledger
        self._lane = lane
        self._phase = phase

    def cursor(self, *args: Any, **kwargs: Any) -> LedgerCursor:
        return LedgerCursor(
            self._connection.cursor(*args, **kwargs), self._ledger,
            lane=self._lane, phase=self._phase,
        )

    def execute(self, query: Any, params: Any = None, **kwargs: Any) -> Any:
        return self.cursor().execute(query, params, **kwargs)

    def _transaction_control(self, operation: str) -> Any:
        attempt = self._ledger.begin(
            lane=self._lane,
            phase=self._phase + "_CLEANUP",
            query=operation,
            note="Driver transaction-control operation counted as cleanup.",
        )
        started = perf_counter()
        try:
            value = getattr(self._connection, operation.lower())()
        except Exception as exc:
            self._ledger.finish(
                attempt, status="FAILED", actual_statements=1,
                wall_ms=(perf_counter() - started) * 1000,
                error_type=type(exc).__name__,
            )
            raise
        self._ledger.finish(
            attempt, status="SUCCEEDED", actual_statements=1,
            wall_ms=(perf_counter() - started) * 1000,
        )
        return value

    def commit(self) -> Any:
        return self._transaction_control("COMMIT")

    def rollback(self) -> Any:
        return self._transaction_control("ROLLBACK")

    def __getattr__(self, name: str) -> Any:
        return getattr(self._connection, name)

    def __enter__(self) -> "LedgerConnection":
        self._connection.__enter__()
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> Any:
        return self._connection.__exit__(exc_type, exc, traceback)


@contextmanager
def ledger_connection(
    connection: Any, ledger: DurableSqlLedger, *, lane: str, phase: str,
) -> Iterator[LedgerConnection]:
    wrapped = LedgerConnection(connection, ledger, lane=lane, phase=phase)
    try:
        yield wrapped
    finally:
        connection.close()
