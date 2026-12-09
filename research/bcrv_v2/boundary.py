"""Typed PostgreSQL execution boundary and tamper-evident receipts."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import time
from dataclasses import asdict, dataclass, replace
from datetime import date, datetime, timezone
from decimal import Decimal
from typing import Any, Mapping

import psycopg

from .templates import TEMPLATES


SCHEMA_RE = re.compile(r"^b07_[a-z0-9_]{4,48}$")


def _jsonable(value: Any) -> Any:
    if isinstance(value, Decimal):
        return {"decimal": format(value, "f")}
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).isoformat()
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, tuple):
        return [_jsonable(row) for row in value]
    if isinstance(value, list):
        return [_jsonable(row) for row in value]
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    return value


def _canonical(value: Any) -> bytes:
    return json.dumps(_jsonable(value), sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


@dataclass(frozen=True)
class ExecutionReceipt:
    receipt_id: str
    schema_version: str
    run_id: str
    incident_id: str
    candidate_id: str
    action_id: str
    mandatory: bool
    execution_backend: str
    template_id: str
    template_version: str
    statement_fingerprint_sha256: str
    safe_parameters: Mapping[str, Any]
    snapshot_id: str
    snapshot_sha256: str
    execution_status: str
    sqlstate: str | None
    error_class: str | None
    result_columns: tuple[str, ...]
    result_subset: tuple[tuple[Any, ...], ...]
    result_digest_sha256: str | None
    started_at_utc: str
    finished_at_utc: str
    duration_ms: float
    underlying_query_count: int
    rows_returned: int | None
    rows_affected: int | None
    transaction_outcome: str
    reset_outcome: str
    required_constraint_ids: tuple[str, ...]
    signature_sha256: str

    def public_dict(self) -> dict[str, Any]:
        return _jsonable(asdict(self))


class ExecutionUnavailable(RuntimeError):
    pass


class ReceiptRejected(ValueError):
    pass


class ExecutionBoundary:
    """Executes only registered templates and signs receipts at the DB boundary."""

    backend = "POSTGRESQL_16_PSYCOPG_3"

    def __init__(self, dsn: str, run_id: str, *, signing_key: bytes | None = None):
        self._dsn = dsn
        self.run_id = run_id
        self._key = signing_key or secrets.token_bytes(32)
        self._issued: dict[str, ExecutionReceipt] = {}
        self.query_count = 0

    def _connect(self) -> psycopg.Connection[Any]:
        try:
            return psycopg.connect(self._dsn, connect_timeout=5, autocommit=False)
        except psycopg.Error as exc:
            raise ExecutionUnavailable(type(exc).__name__) from exc

    @staticmethod
    def _render(template_id: str, schema: str) -> tuple[str, Any]:
        if template_id not in TEMPLATES:
            raise ValueError(f"UNREGISTERED_TEMPLATE:{template_id}")
        if not SCHEMA_RE.fullmatch(schema):
            raise ValueError("IDENTIFIER_NOT_ALLOWLISTED")
        template = TEMPLATES[template_id]
        return template.sql.format(schema=schema).strip(), template

    def _snapshot(self, conn: psycopg.Connection[Any], schema: str, family: str) -> tuple[str, str]:
        if not SCHEMA_RE.fullmatch(schema):
            raise ValueError("IDENTIFIER_NOT_ALLOWLISTED")
        if family == "O2C":
            statements = (
                f'SELECT * FROM "{schema}".orders ORDER BY order_id',
                f'SELECT * FROM "{schema}".order_items ORDER BY order_id,item_id,ctid',
                f'SELECT * FROM "{schema}".order_payments ORDER BY order_id,payment_sequence,ctid',
            )
        elif family == "FULFILLMENT":
            statements = (
                f'SELECT * FROM "{schema}".shipments ORDER BY shipment_id,ctid',
                f'SELECT * FROM "{schema}".shipment_lines ORDER BY shipment_id,line_id,ctid',
            )
        else:
            raise ValueError(f"UNREGISTERED_FAMILY:{family}")
        payload: list[Any] = []
        for statement in statements:
            self.query_count += 1
            payload.append(conn.execute(statement).fetchall())
        digest = hashlib.sha256(_canonical(payload)).hexdigest()
        return f"SNAP-{digest[:16].upper()}", digest

    def _signature(self, receipt: ExecutionReceipt) -> str:
        unsigned = replace(receipt, signature_sha256="")
        return hmac.new(self._key, _canonical(asdict(unsigned)), hashlib.sha256).hexdigest()

    def execute(
        self,
        *,
        incident_id: str,
        candidate_id: str,
        action_id: str,
        template_id: str,
        schema: str,
        family: str,
        mandatory: bool | None = None,
        statement_timeout_ms: int = 2000,
        required_constraint_ids: tuple[str, ...] = (),
        reset_outcome: str = "NOT_APPLICABLE",
    ) -> ExecutionReceipt:
        sql, template = self._render(template_id, schema)
        if template.family not in {family, "COMMON"}:
            raise ValueError("TEMPLATE_FAMILY_MISMATCH")
        is_mandatory = template.mandatory if mandatory is None else mandatory
        before_count = self.query_count
        started = datetime.now(timezone.utc)
        timer = time.perf_counter()
        status = "EXECUTED_SUCCESS"
        sqlstate = None
        error_class = None
        columns: tuple[str, ...] = ()
        rows: tuple[tuple[Any, ...], ...] = ()
        rowcount: int | None = None
        snapshot_id = "SNAPSHOT_UNAVAILABLE"
        snapshot_hash = ""
        transaction = "ROLLED_BACK_READ_ONLY"
        conn: psycopg.Connection[Any] | None = None
        try:
            conn = self._connect()
            conn.execute("SET TRANSACTION READ ONLY")
            conn.execute("SET LOCAL search_path = pg_catalog")
            conn.execute("SET LOCAL lock_timeout = '500ms'")
            conn.execute("SELECT set_config('statement_timeout', %s, true)", (f"{statement_timeout_ms}ms",))
            snapshot_id, snapshot_hash = self._snapshot(conn, schema, family)
            self.query_count += 1
            cursor = conn.execute(sql)
            columns = tuple(item.name for item in (cursor.description or ()))
            rows = tuple(tuple(row) for row in cursor.fetchall())
            rowcount = len(rows)
            conn.rollback()
        except (psycopg.Error, ExecutionUnavailable) as exc:
            status = "EXECUTED_FAILED" if not isinstance(exc, ExecutionUnavailable) else "EXECUTION_UNAVAILABLE"
            sqlstate = getattr(exc, "sqlstate", None)
            error_class = type(exc).__name__
            transaction = "ROLLED_BACK_AFTER_ERROR" if conn is not None else "NOT_STARTED"
            if conn is not None:
                conn.rollback()
        finally:
            if conn is not None:
                conn.close()
        finished = datetime.now(timezone.utc)
        duration_ms = round((time.perf_counter() - timer) * 1000, 3)
        result_digest = hashlib.sha256(_canonical({"columns": columns, "rows": rows})).hexdigest() if status == "EXECUTED_SUCCESS" else None
        fingerprint = hashlib.sha256(" ".join(sql.split()).encode("utf-8")).hexdigest()
        receipt_id = "RCPT-" + secrets.token_hex(12).upper()
        receipt = ExecutionReceipt(
            receipt_id=receipt_id,
            schema_version="2.0.0",
            run_id=self.run_id,
            incident_id=incident_id,
            candidate_id=candidate_id,
            action_id=action_id,
            mandatory=is_mandatory,
            execution_backend=self.backend,
            template_id=template.template_id,
            template_version=template.version,
            statement_fingerprint_sha256=fingerprint,
            safe_parameters={"schema_token_sha256": hashlib.sha256(schema.encode()).hexdigest()},
            snapshot_id=snapshot_id,
            snapshot_sha256=snapshot_hash,
            execution_status=status,
            sqlstate=sqlstate,
            error_class=error_class,
            result_columns=columns,
            result_subset=rows[:20],
            result_digest_sha256=result_digest,
            started_at_utc=started.isoformat(),
            finished_at_utc=finished.isoformat(),
            duration_ms=duration_ms,
            underlying_query_count=self.query_count - before_count,
            rows_returned=rowcount,
            rows_affected=None,
            transaction_outcome=transaction,
            reset_outcome=reset_outcome,
            required_constraint_ids=required_constraint_ids,
            signature_sha256="",
        )
        receipt = replace(receipt, signature_sha256=self._signature(receipt))
        self._issued[receipt_id] = receipt
        return receipt

    def verify_receipt(
        self,
        receipt: ExecutionReceipt,
        *,
        incident_id: str,
        candidate_id: str,
        snapshot_sha256: str | None = None,
    ) -> None:
        original = self._issued.get(receipt.receipt_id)
        if original is None or not hmac.compare_digest(original.signature_sha256, receipt.signature_sha256):
            raise ReceiptRejected("FORGED_OR_UNKNOWN_RECEIPT")
        if original != receipt or not hmac.compare_digest(self._signature(receipt), receipt.signature_sha256):
            raise ReceiptRejected("RECEIPT_CONTENT_TAMPERED")
        if receipt.run_id != self.run_id or receipt.incident_id != incident_id:
            raise ReceiptRejected("STALE_OR_CROSS_INCIDENT_RECEIPT")
        if receipt.candidate_id != candidate_id:
            raise ReceiptRejected("CROSS_CANDIDATE_RECEIPT")
        if snapshot_sha256 is not None and receipt.snapshot_sha256 != snapshot_sha256:
            raise ReceiptRejected("SNAPSHOT_MISMATCH")
