"""Durable monitoring, incident and notification orchestration.

This module is product infrastructure.  It never evaluates private labels and
never grants a causal verdict.  Detection is delegated to ``EnterpriseProduct``
and causal verification remains exclusively in the canonical BCRV broker.
"""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation, ROUND_HALF_EVEN
from hashlib import sha256
import json
from pathlib import Path
import secrets
import sqlite3
import threading
from typing import Any, Iterator, Mapping, Sequence
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from research.enterprise_v1 import EnterpriseProduct, ProductError
from research.enterprise_v1.product import apply_business_window, commitment, compile_metric_plan, identifier
from research.multisource_v1 import (
    DuckDBExecutionAdapter,
    ParquetRegistration,
    PostgresExecutionAdapter,
)
from research.multisource_v1.adapters import file_sha256


REFERENCE_TYPES = {"APPROVED_FIXED_VALUE", "INDEPENDENT_TYPED_METRIC_QUERY"}
MONITORING_IMPLEMENTATION_VERSION = "phase09c-monitoring-1.0.0"
SAFETY_ATTESTATION_TTL_SECONDS = 86400
REFERENCE_FAILURES = {
    "MISSING", "STALE", "STALE_DATA", "CONFLICTING", "UNAUTHORIZED", "INVALID_SCOPE",
    "INVALID_GRAIN", "INVALID_UNIT", "UNSUPPORTED",
    "INSUFFICIENT_EVIDENCE",
}
JOB_TERMINAL = {
    "SUCCEEDED", "FAILED", "BLOCKED", "CANCELLED", "TIMED_OUT",
    "ABANDONED_RECONCILIATION_REQUIRED",
}
INCIDENT_STATES = {
    "OPEN", "INVESTIGATING", "AWAITING_REVIEW", "ACKNOWLEDGED",
    "AWAITING_RECHECK", "RESOLVED", "REOPENED",
}


class MonitoringError(ValueError):
    pass


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def parse_utc(value: str) -> datetime:
    parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise MonitoringError("TIMEZONE_REQUIRED")
    return parsed.astimezone(timezone.utc)


def resolve_business_window(
    value: Mapping[str, Any], *, at: datetime | None = None,
) -> dict[str, Any]:
    """Resolve a friendly window into one typed half-open UTC range."""

    if not isinstance(value, Mapping):
        raise MonitoringError("DATA_WINDOW_INVALID")
    kind = str(value.get("type", "")).upper()
    if kind in {"REGISTERED_FULL_SCOPE", "REGISTERED_CONFIGURATION_SCOPE", "ALL_DATA"}:
        if set(value) != {"type"}:
            raise MonitoringError("DATA_WINDOW_FIELDS_INVALID")
        return {"type": "REGISTERED_FULL_SCOPE"}
    allowed = {"type", "observed_column", "reference_column", "timezone", "start_utc", "end_utc"}
    if set(value) - allowed or not value.get("observed_column"):
        raise MonitoringError("DATA_WINDOW_FIELDS_INVALID")
    reference_column = value.get("reference_column") or value.get("observed_column")
    if kind == "FIXED_RANGE":
        if not value.get("start_utc") or not value.get("end_utc"):
            raise MonitoringError("DATA_WINDOW_RANGE_REQUIRED")
        start, end = parse_utc(str(value["start_utc"])), parse_utc(str(value["end_utc"]))
    elif kind in {"CURRENT_DAY", "CURRENT_PERIOD"}:
        try:
            zone = ZoneInfo(str(value.get("timezone") or "UTC"))
        except ZoneInfoNotFoundError as exc:
            raise MonitoringError("DATA_WINDOW_TIMEZONE_INVALID") from exc
        local = (at or datetime.now(timezone.utc)).astimezone(zone)
        if kind == "CURRENT_DAY":
            local_start = local.replace(hour=0, minute=0, second=0, microsecond=0)
            local_end = local_start + timedelta(days=1)
        else:
            local_start = local.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
            local_end = (local_start.replace(day=28) + timedelta(days=4)).replace(day=1)
        start, end = local_start.astimezone(timezone.utc), local_end.astimezone(timezone.utc)
    else:
        raise MonitoringError("DATA_WINDOW_TYPE_UNSUPPORTED")
    if start >= end:
        raise MonitoringError("DATA_WINDOW_RANGE_INVALID")
    return {
        "type": "FIXED_RANGE", "start_utc": start.isoformat(), "end_utc": end.isoformat(),
        "observed_column": identifier(value["observed_column"], "DATA_WINDOW_OBSERVED_COLUMN"),
        "reference_column": identifier(reference_column, "DATA_WINDOW_REFERENCE_COLUMN"),
        "timezone": str(value.get("timezone") or "UTC"),
    }


def canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), default=str)


def digest(value: Any) -> str:
    return sha256(canonical(value).encode("ascii")).hexdigest()


def public_id(prefix: str) -> str:
    return prefix + "-" + secrets.token_hex(10).upper()


def _as_decimal(value: Any) -> Decimal | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float, Decimal, str)):
        try:
            result = Decimal(str(value))
        except InvalidOperation:
            return None
        return result if result.is_finite() else None
    return None


def _difference(
    expected: Mapping[str, Any],
    observed: Mapping[str, Any],
    *,
    group_keys: Sequence[str] = (),
    metric_columns: Sequence[str] | None = None,
    tolerance: Mapping[str, Any] | None = None,
    rounding: str = "NONE",
    null_handling: str = "EXACT",
) -> dict[str, Any]:
    """Compare result documents by declared business keys, never row position."""

    expected_columns = list(map(str, expected.get("columns", [])))
    observed_columns = list(map(str, observed.get("columns", [])))
    if len(expected_columns) != len(set(expected_columns)) or len(observed_columns) != len(set(observed_columns)):
        return {"status": "INVALID_COMPARISON", "reason": "DUPLICATE_COLUMN_NAME", "groups": []}
    if set(expected_columns) != set(observed_columns):
        return {
            "status": "INVALID_COMPARISON", "reason": "SCHEMA_MISMATCH",
            "columns": observed_columns, "expected_columns": expected_columns, "groups": [],
        }
    keys = list(map(str, group_keys))
    if set(keys) - set(expected_columns) or len(keys) != len(set(keys)):
        return {"status": "INVALID_COMPARISON", "reason": "GROUP_KEY_INVALID", "groups": []}
    metrics = list(map(str, metric_columns or [name for name in expected_columns if name not in keys]))
    if not metrics or set(metrics) - set(expected_columns) or set(metrics) & set(keys):
        return {"status": "INVALID_COMPARISON", "reason": "METRIC_COLUMN_INVALID", "groups": []}

    def indexed(document: Mapping[str, Any], columns: list[str]) -> tuple[dict[tuple[Any, ...], dict[str, Any]], list[list[Any]], str | None]:
        rows = [list(row) for row in document.get("rows", [])]
        if any(len(row) != len(columns) for row in rows):
            return {}, rows, "ROW_WIDTH_MISMATCH"
        if not keys and len(rows) > 1:
            return {}, rows, "GROUP_KEYS_REQUIRED_FOR_MULTIROW_RESULT"
        result: dict[tuple[Any, ...], dict[str, Any]] = {}
        for row in rows:
            value = dict(zip(columns, row))
            key = tuple(value[name] for name in keys) if keys else ("__SINGLE_RESULT__",)
            if key in result:
                return {}, rows, "DUPLICATE_GROUP_KEY"
            result[key] = value
        return result, rows, None

    expected_by, expected_rows, expected_error = indexed(expected, expected_columns)
    observed_by, observed_rows, observed_error = indexed(observed, observed_columns)
    if expected_error or observed_error:
        return {
            "status": "INVALID_COMPARISON", "reason": expected_error or observed_error,
            "group_keys": keys, "metric_columns": metrics, "groups": [],
        }

    policy = dict(tolerance or {})
    absolute_tolerance = _as_decimal(policy.get("absolute", 0))
    relative_tolerance = _as_decimal(policy.get("relative", 0))
    if absolute_tolerance is None or relative_tolerance is None or absolute_tolerance < 0 or relative_tolerance < 0:
        return {"status": "INVALID_COMPARISON", "reason": "TOLERANCE_INVALID", "groups": []}
    quantum: Decimal | None = None
    if rounding != "NONE":
        try:
            quantum = Decimal(str(rounding))
            if quantum <= 0:
                raise InvalidOperation
        except (InvalidOperation, ValueError):
            return {"status": "INVALID_COMPARISON", "reason": "ROUNDING_POLICY_INVALID", "groups": []}

    groups: list[dict[str, Any]] = []
    maximum: Decimal | None = None
    actionable = False
    within_tolerance = False
    missing = sorted(set(expected_by) - set(observed_by), key=str)
    unexpected = sorted(set(observed_by) - set(expected_by), key=str)
    if missing or unexpected:
        actionable = True
    for key in sorted(set(expected_by) | set(observed_by), key=str):
        before_row, after_row = expected_by.get(key), observed_by.get(key)
        cells: list[dict[str, Any]] = []
        if before_row is not None and after_row is not None:
            for column in metrics:
                before, after = before_row[column], after_row[column]
                before_numeric, after_numeric = _as_decimal(before), _as_decimal(after)
                if before_numeric is not None and after_numeric is not None:
                    if quantum is not None:
                        before_numeric = before_numeric.quantize(quantum, rounding=ROUND_HALF_EVEN)
                        after_numeric = after_numeric.quantize(quantum, rounding=ROUND_HALF_EVEN)
                    signed = after_numeric - before_numeric
                    absolute = abs(signed)
                    maximum = absolute if maximum is None else max(maximum, absolute)
                    relative = None if before_numeric == 0 else absolute / abs(before_numeric)
                    matches = absolute == 0
                    accepted = matches or absolute <= absolute_tolerance or (
                        relative is not None and relative <= relative_tolerance
                    )
                    if not matches and accepted:
                        within_tolerance = True
                    if not accepted:
                        actionable = True
                    cells.append({
                        "column": column, "expected": before, "observed": after,
                        "signed_difference": format(signed, "f"),
                        "absolute_difference": format(absolute, "f"),
                        "relative_difference": None if relative is None else format(relative, "f"),
                        "relative_status": "NOT_APPLICABLE_REFERENCE_ZERO" if relative is None else "DEFINED",
                        "matches": matches, "within_tolerance": accepted,
                    })
                else:
                    matches = before == after if null_handling == "EXACT" else before is None and after is None
                    if not matches:
                        actionable = True
                    cells.append({
                        "column": column, "expected": before, "observed": after,
                        "signed_difference": None, "absolute_difference": None,
                        "relative_difference": None, "relative_status": "NOT_NUMERIC",
                        "matches": matches, "within_tolerance": matches,
                    })
        groups.append({
            "key": {name: item for name, item in zip(keys, key)} if keys else {},
            "expected_present": before_row is not None,
            "observed_present": after_row is not None,
            "cells": cells,
        })
    status = "ACTIONABLE_DISCREPANCY" if actionable else "WITHIN_TOLERANCE" if within_tolerance else "MATCH"
    return {
        "status": status, "columns": expected_columns, "group_keys": keys,
        "metric_columns": metrics, "groups": groups,
        "missing_group_count": len(missing), "unexpected_group_count": len(unexpected),
        "maximum_absolute_numeric_difference": None if maximum is None else format(maximum, "f"),
        "tolerance": {"absolute": format(absolute_tolerance, "f"), "relative": format(relative_tolerance, "f")},
        "rounding": rounding, "null_handling": null_handling,
        "row_order_independent": bool(keys),
    }


class MonitoringService:
    def __init__(
        self,
        product: EnterpriseProduct,
        state_path: str | Path,
        *,
        approved_file_roots: Sequence[str | Path] = (),
        postgres_enrollment_authorities: Mapping[str, Mapping[str, Any]] | None = None,
        maximum_global_jobs: int = 1,
        minimum_interval_seconds: int = 2,
    ) -> None:
        self.product = product
        self.path = Path(state_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.approved_file_roots = tuple(Path(item).resolve() for item in approved_file_roots)
        self.postgres_enrollment_authorities = {
            str(key): dict(value) for key, value in (postgres_enrollment_authorities or {}).items()
        }
        self.maximum_global_jobs = max(1, int(maximum_global_jobs))
        self.minimum_interval_seconds = max(1, int(minimum_interval_seconds))
        self._context = threading.local()
        self._init()
        self._rehydrate_registered_adapters()
        self._attach_dispatch_observers()

    def _db(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=30)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA busy_timeout=30000")
        return db

    def _init(self) -> None:
        with self._db() as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS reference_policies(
              reference_key TEXT PRIMARY KEY, reference_id TEXT NOT NULL,
              version TEXT NOT NULL, source_id TEXT NOT NULL, contract_id TEXT NOT NULL,
              contract_version TEXT NOT NULL, type TEXT NOT NULL, status TEXT NOT NULL,
              document_json TEXT NOT NULL, commitment TEXT NOT NULL, created_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS source_safety(
              source_id TEXT PRIMARY KEY, status TEXT NOT NULL,
              adapter_binding_commitment TEXT NOT NULL,
              evidence_json TEXT NOT NULL, checked_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS source_adapter_registrations(
              source_id TEXT PRIMARY KEY, backend_type TEXT NOT NULL,
              document_json TEXT NOT NULL, commitment TEXT NOT NULL,
              created_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS monitoring_policies(
              policy_key TEXT PRIMARY KEY, policy_id TEXT NOT NULL, version INTEGER NOT NULL,
              enabled INTEGER NOT NULL, document_json TEXT NOT NULL,
              next_run_utc TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS jobs(
              job_id TEXT PRIMARY KEY, idempotency_key TEXT NOT NULL UNIQUE,
              policy_key TEXT NOT NULL, trigger_type TEXT NOT NULL, scheduled_slot TEXT NOT NULL,
              attempt INTEGER NOT NULL, status TEXT NOT NULL, lease_owner TEXT,
              lease_expires_at TEXT, heartbeat_at TEXT, deadline_at TEXT,
              result_json TEXT, error_code TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS jobs_status_idx ON jobs(status,created_at);
            CREATE TABLE IF NOT EXISTS checks(
              check_id TEXT PRIMARY KEY, job_id TEXT NOT NULL UNIQUE, policy_key TEXT NOT NULL,
              incident_id TEXT, detection_state TEXT NOT NULL, reference_status TEXT NOT NULL,
              result_json TEXT NOT NULL, created_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS incidents(
              incident_id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL UNIQUE,
              policy_key TEXT NOT NULL, source_id TEXT NOT NULL, contract_key TEXT NOT NULL,
              lifecycle_state TEXT NOT NULL, causal_verdict TEXT NOT NULL,
              first_detected_at TEXT NOT NULL, last_detected_at TEXT NOT NULL,
              occurrences INTEGER NOT NULL, current_result_json TEXT NOT NULL,
              latest_investigation_json TEXT, resolution_json TEXT);
            CREATE TABLE IF NOT EXISTS incident_events(
              event_id TEXT PRIMARY KEY, incident_id TEXT NOT NULL, kind TEXT NOT NULL,
              detail_json TEXT NOT NULL, created_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS notifications(
              notification_id TEXT PRIMARY KEY, incident_id TEXT, event_id TEXT NOT NULL,
              event_type TEXT NOT NULL, channel TEXT NOT NULL, recipient_scope TEXT NOT NULL,
              content_json TEXT NOT NULL, delivery_state TEXT NOT NULL,
              retry_count INTEGER NOT NULL, last_error TEXT, read_state TEXT NOT NULL,
              idempotency_key TEXT NOT NULL UNIQUE, created_at TEXT NOT NULL, delivered_at TEXT);
            CREATE TABLE IF NOT EXISTS dispatch_ledger(
              dispatch_id TEXT PRIMARY KEY, job_id TEXT, run_id TEXT, source_id TEXT,
              stage TEXT NOT NULL, statement_kind TEXT NOT NULL, unit_index INTEGER NOT NULL,
              reservation_state TEXT NOT NULL, reserved_at TEXT NOT NULL, reconciled_at TEXT);
            CREATE TABLE IF NOT EXISTS worker_state(
              worker_id TEXT PRIMARY KEY, state TEXT NOT NULL, pid INTEGER,
              started_at TEXT NOT NULL, heartbeat_at TEXT NOT NULL, stopped_at TEXT);
            CREATE TABLE IF NOT EXISTS report_dependencies(
              report_key TEXT PRIMARY KEY, document_json TEXT NOT NULL,
              status TEXT NOT NULL, created_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS impact_measurements(
              measurement_id TEXT PRIMARY KEY, incident_id TEXT NOT NULL,
              status TEXT NOT NULL, result_json TEXT NOT NULL,
              created_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS recheck_requests(
              job_id TEXT PRIMARY KEY, incident_id TEXT NOT NULL,
              requested_at TEXT NOT NULL, completed_at TEXT,
              outcome TEXT, detail_json TEXT);
            CREATE INDEX IF NOT EXISTS recheck_incident_idx
              ON recheck_requests(incident_id,requested_at);
            """)
            columns = {row[1] for row in db.execute("PRAGMA table_info(jobs)")}
            if "requested_mode" not in columns:
                db.execute("ALTER TABLE jobs ADD COLUMN requested_mode TEXT")
            if "effective_mode" not in columns:
                db.execute("ALTER TABLE jobs ADD COLUMN effective_mode TEXT")

    def _store_adapter_registration(
        self, source_id: str, backend_type: str, document: Mapping[str, Any],
    ) -> None:
        value = dict(document)
        with self._db() as db:
            db.execute(
                "INSERT INTO source_adapter_registrations VALUES(?,?,?,?,?)",
                (source_id, backend_type, canonical(value), digest(value), utc_now()),
            )

    def _rehydrate_registered_adapters(self) -> None:
        """Rebuild user-enrolled adapters for a separate worker process.

        Only local authorization metadata is persisted.  Credential values and
        connection factories are never serialized; PostgreSQL factories must
        still come from the pre-authorized runtime authority on every start.
        """

        with self._db() as db:
            rows = db.execute(
                "SELECT source_id,backend_type,document_json,commitment "
                "FROM source_adapter_registrations ORDER BY created_at"
            ).fetchall()
        for row in rows:
            source_id, backend = str(row[0]), str(row[1])
            if source_id in self.product.adapters:
                continue
            document = json.loads(row[2])
            if digest(document) != row[3] or document.get("source_id") != source_id:
                raise MonitoringError("ADAPTER_REGISTRATION_COMMITMENT_INVALID:" + source_id)
            credential_ref = str(document.get("credential_ref", ""))
            if backend == "DUCKDB":
                path = Path(str(document["database_path"])).resolve(strict=True)
                if not path.is_file() or not self._inside_root(path, self.approved_file_roots):
                    raise MonitoringError("PERSISTED_DUCKDB_SOURCE_OUTSIDE_APPROVED_ROOT:" + source_id)
                adapter = DuckDBExecutionAdapter(
                    connector_id="P09B-" + source_id,
                    database_path=path,
                    allowed_schemas=tuple(map(str, document["allowed_schemas"])),
                    source_rights="REGISTERED_READ_ONLY_LOCAL_SOURCE",
                )
            elif backend == "PARQUET":
                root = Path(str(document["authorized_root"])).resolve(strict=True)
                if not root.is_dir() or not self._inside_root(root, self.approved_file_roots):
                    raise MonitoringError("PERSISTED_PARQUET_ROOT_OUTSIDE_APPROVED_ROOT:" + source_id)
                tables: dict[str, dict[str, Path]] = {}
                for item in document["files"]:
                    path = Path(str(item["path"])).resolve(strict=True)
                    if (
                        not path.is_file() or root not in path.parents
                        or path.stat().st_size != int(item["bytes"])
                        or file_sha256(path) != str(item["sha256"]).lower()
                    ):
                        raise MonitoringError("PERSISTED_PARQUET_FILE_COMMITMENT_INVALID:" + source_id)
                    tables.setdefault(str(item["schema"]), {})[str(item["table"])] = path
                registration = ParquetRegistration(
                    source_id, root, tables, "REGISTERED_READ_ONLY_AUTHORIZED_PARQUET_FILES",
                )
                adapter = DuckDBExecutionAdapter(
                    connector_id="P09C-" + source_id, parquet=registration,
                    allowed_schemas=tuple(map(str, document["allowed_schemas"])),
                    source_rights=registration.source_rights,
                    adapter_version="phase09c-parquet-1.0.0",
                )
            elif backend == "POSTGRESQL":
                authority = self.postgres_enrollment_authorities.get(credential_ref)
                factory = authority.get("connection_factory") if authority else None
                if not callable(factory):
                    raise MonitoringError("PERSISTED_POSTGRES_AUTHORITY_UNAVAILABLE:" + source_id)
                target = document["approved_target"]
                for field in ("approved_host", "port", "database", "ssl_policy"):
                    if str(target[field]) != str(authority.get(field)):
                        raise MonitoringError("PERSISTED_POSTGRES_TARGET_MISMATCH:" + field.upper())
                adapter = PostgresExecutionAdapter(
                    factory, connector_id="P09C-" + source_id,
                    allowed_schemas=tuple(map(str, document["allowed_schemas"])),
                    source_rights="REGISTERED_READ_ONLY_AUTHORIZED_POSTGRESQL_SOURCE",
                    adapter_version="phase09c-postgres-1.0.0",
                )
            else:
                raise MonitoringError("PERSISTED_ADAPTER_TYPE_UNSUPPORTED:" + backend)
            self.product.add_authorized_adapter(source_id, adapter, credential_ref)

    @staticmethod
    def _inside_root(path: Path, roots: Sequence[Path]) -> bool:
        resolved = path.resolve(strict=True)
        return any(resolved == root or root in resolved.parents for root in roots)

    @staticmethod
    def _safe_source_id(value: Any) -> str:
        return identifier(value, "SOURCE_ID")

    def _attach_dispatch_observers(self) -> None:
        for source_id, adapter in self.product.adapters.items():
            if hasattr(adapter, "set_dispatch_observer"):
                adapter.set_dispatch_observer(
                    lambda kind, units, sid=source_id: self._reserve_dispatch(sid, kind, units)
                )

    def _reserve_dispatch(self, source_id: str, kind: str, units: int) -> None:
        context = getattr(self._context, "value", {}) or {}
        moment = utc_now()
        with self._db() as db:
            if context.get("job_id") and context.get("sql_budget") is not None:
                consumed = int(db.execute(
                    "SELECT COUNT(*) FROM dispatch_ledger WHERE job_id=?",
                    (context["job_id"],),
                ).fetchone()[0])
                if consumed + max(0, int(units)) > int(context["sql_budget"]):
                    raise MonitoringError("JOB_SQL_BUDGET_EXHAUSTED_BEFORE_DISPATCH")
            for index in range(max(0, int(units))):
                db.execute(
                    "INSERT INTO dispatch_ledger VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (public_id("DSP"), context.get("job_id"), context.get("run_id"), source_id,
                     context.get("stage", "UNSCOPED_ADAPTER_BOUNDARY"), str(kind), index,
                     "RESERVED_PRE_DISPATCH", moment, None),
                )

    @contextmanager
    def execution_context(self, *, job_id: str | None, run_id: str, stage: str, sql_budget: int | None = None) -> Iterator[None]:
        previous = getattr(self._context, "value", None)
        self._context.value = {"job_id": job_id, "run_id": run_id, "stage": stage, "sql_budget": sql_budget}
        try:
            yield
        finally:
            self._context.value = previous

    def _reconcile_dispatches(self, job_id: str) -> None:
        with self._db() as db:
            db.execute(
                "UPDATE dispatch_ledger SET reservation_state='RECONCILED_CONSUMED',reconciled_at=? "
                "WHERE job_id=? AND reservation_state='RESERVED_PRE_DISPATCH'",
                (utc_now(), job_id),
            )

    def enroll_duckdb_source(self, request: Mapping[str, Any]) -> dict[str, Any]:
        required = {
            "source_id", "display_name", "database_path", "allowed_schemas",
            "allowed_relations", "resource_policy", "credential_ref",
        }
        if set(request) != required:
            raise MonitoringError("DUCKDB_ENROLLMENT_FIELDS_INVALID")
        raw_path = Path(str(request["database_path"]))
        path = raw_path.resolve(strict=True)
        if not path.is_file() or not self._inside_root(path, self.approved_file_roots):
            raise MonitoringError("SOURCE_FILE_OUTSIDE_APPROVED_ROOT")
        source_id = str(request["source_id"])
        adapter = DuckDBExecutionAdapter(
            connector_id="P09B-" + source_id,
            database_path=path,
            allowed_schemas=tuple(map(str, request["allowed_schemas"])),
            source_rights="REGISTERED_READ_ONLY_LOCAL_SOURCE",
        )
        self.product.add_authorized_adapter(source_id, adapter, str(request["credential_ref"]))
        self._attach_dispatch_observers()
        profile = {
            "source_id": source_id,
            "display_name": str(request["display_name"]),
            "backend_type": "DUCKDB",
            "source_mode": "DUCKDB",
            "authorized_owner": "LOCAL_PROJECT_OWNER",
            "approved_target": "CANONICAL_LOCAL_FILE:" + path.name,
            "allowed_database": path.name,
            "allowed_schemas": list(map(str, request["allowed_schemas"])),
            "allowed_relations": list(map(str, request["allowed_relations"])),
            "read_only_policy": "REQUIRED",
            "resource_policy": dict(request["resource_policy"]),
            "credential_ref": str(request["credential_ref"]),
            "registration_version": "1",
        }
        enrolled = self.product.register_source(profile)
        self._store_adapter_registration(source_id, "DUCKDB", {
            "source_id": source_id, "database_path": str(path),
            "allowed_schemas": list(map(str, request["allowed_schemas"])),
            "allowed_relations": list(map(str, request["allowed_relations"])),
            "credential_ref": str(request["credential_ref"]),
        })
        self.evaluate_source_safety(source_id)
        return enrolled

    def enroll_postgres_source(self, request: Mapping[str, Any]) -> dict[str, Any]:
        """Create a PostgreSQL adapter only from a pre-authorized credential authority."""

        required = {
            "source_id", "display_name", "approved_host", "port", "database",
            "credential_ref", "ssl_policy", "allowed_schemas", "allowed_relations",
            "connection_timeout_seconds", "statement_timeout_ms",
        }
        if not isinstance(request, Mapping) or set(request) != required:
            raise MonitoringError("POSTGRES_ENROLLMENT_FIELDS_INVALID")
        credential_ref = str(request["credential_ref"])
        authority = self.postgres_enrollment_authorities.get(credential_ref)
        if authority is None:
            raise MonitoringError("POSTGRES_CREDENTIAL_REFERENCE_NOT_PREAUTHORIZED")
        for field in ("approved_host", "port", "database", "ssl_policy"):
            if str(request[field]) != str(authority.get(field)):
                raise MonitoringError("POSTGRES_APPROVED_TARGET_MISMATCH:" + field.upper())
        if int(request["connection_timeout_seconds"]) < 1 or int(request["connection_timeout_seconds"]) > 30:
            raise MonitoringError("POSTGRES_CONNECTION_TIMEOUT_INVALID")
        if int(request["statement_timeout_ms"]) < 100 or int(request["statement_timeout_ms"]) > 30000:
            raise MonitoringError("POSTGRES_STATEMENT_TIMEOUT_INVALID")
        factory = authority.get("connection_factory")
        if not callable(factory):
            raise MonitoringError("POSTGRES_CONNECTION_FACTORY_UNAVAILABLE")
        source_id = self._safe_source_id(request["source_id"])
        adapter = PostgresExecutionAdapter(
            factory, connector_id="P09C-" + source_id,
            allowed_schemas=tuple(map(str, request["allowed_schemas"])),
            source_rights="REGISTERED_READ_ONLY_AUTHORIZED_POSTGRESQL_SOURCE",
            adapter_version="phase09c-postgres-1.0.0",
        )
        self.product.add_authorized_adapter(source_id, adapter, credential_ref)
        self._attach_dispatch_observers()
        profile = {
            "source_id": source_id, "display_name": str(request["display_name"]),
            "backend_type": "POSTGRESQL", "source_mode": "POSTGRESQL",
            "authorized_owner": str(authority.get("authorized_owner", "LOCAL_PROJECT_OWNER")),
            "approved_target": "PREAUTHORIZED_POSTGRESQL_TARGET:" + commitment({
                "host": request["approved_host"], "port": request["port"],
                "database": request["database"], "ssl_policy": request["ssl_policy"],
            })[:20],
            "allowed_database": str(request["database"]),
            "allowed_schemas": list(map(str, request["allowed_schemas"])),
            "allowed_relations": list(map(str, request["allowed_relations"])),
            "read_only_policy": "REQUIRED",
            "resource_policy": {
                "connection_timeout_seconds": int(request["connection_timeout_seconds"]),
                "statement_timeout_ms": int(request["statement_timeout_ms"]),
                "max_rows": 1000,
            },
            "credential_ref": credential_ref, "registration_version": "phase09c-v1",
        }
        enrolled = self.product.register_source(profile)
        self._store_adapter_registration(source_id, "POSTGRESQL", {
            "source_id": source_id,
            "approved_target": {
                "approved_host": str(request["approved_host"]), "port": int(request["port"]),
                "database": str(request["database"]), "ssl_policy": str(request["ssl_policy"]),
            },
            "allowed_schemas": list(map(str, request["allowed_schemas"])),
            "allowed_relations": list(map(str, request["allowed_relations"])),
            "credential_ref": credential_ref,
        })
        self.evaluate_source_safety(source_id)
        return enrolled

    def enroll_parquet_source(self, request: Mapping[str, Any]) -> dict[str, Any]:
        """Enroll an exact bounded Parquet manifest, never an arbitrary glob."""

        required = {
            "source_id", "display_name", "authorized_root", "credential_ref",
            "allowed_schemas", "allowed_relations", "files", "resource_policy",
        }
        if not isinstance(request, Mapping) or set(request) != required:
            raise MonitoringError("PARQUET_ENROLLMENT_FIELDS_INVALID")
        root = Path(str(request["authorized_root"])).resolve(strict=True)
        if not root.is_dir() or not self._inside_root(root, self.approved_file_roots):
            raise MonitoringError("PARQUET_ROOT_OUTSIDE_APPROVED_ROOT")
        files = request["files"]
        if not isinstance(files, list) or not files or len(files) > 128:
            raise MonitoringError("PARQUET_FILE_MANIFEST_INVALID")
        tables: dict[str, dict[str, Path]] = {}
        observed_relations: set[str] = set()
        for item in files:
            if not isinstance(item, Mapping) or set(item) != {"schema", "table", "path", "bytes", "sha256"}:
                raise MonitoringError("PARQUET_FILE_ENTRY_INVALID")
            schema = identifier(item["schema"], "PARQUET_SCHEMA")
            table = identifier(item["table"], "PARQUET_TABLE")
            path = Path(str(item["path"])).resolve(strict=True)
            if not path.is_file() or root not in path.parents or path.suffix.lower() != ".parquet":
                raise MonitoringError("PARQUET_PATH_OUTSIDE_AUTHORIZED_ROOT")
            if path.stat().st_size != int(item["bytes"]) or file_sha256(path) != str(item["sha256"]).lower():
                raise MonitoringError("PARQUET_FILE_COMMITMENT_MISMATCH")
            if table in tables.setdefault(schema, {}):
                raise MonitoringError("PARQUET_LOGICAL_TABLE_DUPLICATE")
            tables[schema][table] = path
            observed_relations.add(schema + "." + table)
        allowed_relations = set(map(str, request["allowed_relations"]))
        if allowed_relations != observed_relations:
            raise MonitoringError("PARQUET_RELATION_MANIFEST_MISMATCH")
        source_id = self._safe_source_id(request["source_id"])
        registration = ParquetRegistration(
            source_id, root, tables, "REGISTERED_READ_ONLY_AUTHORIZED_PARQUET_FILES",
        )
        adapter = DuckDBExecutionAdapter(
            connector_id="P09C-" + source_id, parquet=registration,
            allowed_schemas=tuple(map(str, request["allowed_schemas"])),
            source_rights=registration.source_rights,
            adapter_version="phase09c-parquet-1.0.0",
        )
        credential_ref = str(request["credential_ref"])
        self.product.add_authorized_adapter(source_id, adapter, credential_ref)
        self._attach_dispatch_observers()
        profile = {
            "source_id": source_id, "display_name": str(request["display_name"]),
            "backend_type": "PARQUET", "source_mode": "PARQUET_VIA_IMMUTABLE_DUCKDB_STAGING",
            "authorized_owner": "LOCAL_PROJECT_OWNER",
            "approved_target": "REGISTERED_PARQUET_MANIFEST:" + commitment(files)[:20],
            "allowed_database": "IMMUTABLE_REGISTERED_FILE_SET",
            "allowed_schemas": list(map(str, request["allowed_schemas"])),
            "allowed_relations": sorted(allowed_relations), "read_only_policy": "REQUIRED",
            "resource_policy": dict(request["resource_policy"]),
            "credential_ref": credential_ref, "registration_version": "phase09c-v1",
        }
        enrolled = self.product.register_source(profile)
        self._store_adapter_registration(source_id, "PARQUET", {
            "source_id": source_id, "authorized_root": str(root),
            "allowed_schemas": list(map(str, request["allowed_schemas"])),
            "allowed_relations": sorted(allowed_relations), "files": [dict(item) for item in files],
            "credential_ref": credential_ref,
        })
        self.evaluate_source_safety(source_id)
        return enrolled

    def register_business_configuration(self, request: Mapping[str, Any]) -> dict[str, Any]:
        """Create a detection-capable contract from a normal visual form.

        The wizard does not invent candidate-local causal evidence.  Generic
        configurations therefore remain detection-only until an authorized
        evidence inventory is registered through a separately reviewed path.
        """

        legacy_required = {
            "contract_id", "version", "display_name", "business_domain",
            "source_id", "table", "alias", "group_by", "metrics", "filters",
            "fixed_reference_result", "reference_id", "reference_valid_until_utc",
            "unit", "grain", "authorized_owner",
        }
        multitable_required = {
            "contract_id", "version", "display_name", "business_domain",
            "source_id", "tables", "relationships", "group_by", "metrics", "filters",
            "fixed_reference_result", "reference_id", "reference_valid_until_utc",
            "unit", "grain", "authorized_owner",
        }
        optional = {"rca_semantics"}
        supplied = set(request)
        if not (
            (legacy_required.issubset(supplied) and supplied <= legacy_required | optional)
            or (multitable_required.issubset(supplied) and supplied <= multitable_required | optional)
        ):
            expected = multitable_required if "tables" in supplied else legacy_required
            raise MonitoringError(
                "BUSINESS_CONFIGURATION_FIELDS_INVALID:"
                + canonical({
                    "missing": sorted(expected - supplied),
                    "unexpected": sorted(supplied - expected - optional),
                })
            )
        source = next((row for row in self.product.sources() if row["source_id"] == request["source_id"]), None)
        if source is None or source.get("status") != "ACTIVE":
            raise MonitoringError("SOURCE_NOT_ACTIVE")
        catalog = source.get("catalog") or {}
        catalog_by = {
            f"{row.get('schema')}.{row.get('table')}": row for row in catalog.get("tables", [])
        }
        if "tables" in request:
            declared_tables = [dict(row) for row in request["tables"]]
            if not declared_tables or len(declared_tables) > 8 or any(set(row) != {"table", "alias", "business_role"} for row in declared_tables):
                raise MonitoringError("CONFIGURATION_TABLES_INVALID")
        else:
            declared_tables = [{"table": request["table"], "alias": request["alias"], "business_role": "primary"}]
        aliases = [identifier(row["alias"], "CONFIGURATION_ALIAS") for row in declared_tables]
        if len(aliases) != len(set(aliases)):
            raise MonitoringError("CONFIGURATION_ALIAS_DUPLICATE")
        table_by_alias: dict[str, dict[str, Any]] = {}
        for item, alias_name in zip(declared_tables, aliases):
            table_name = str(item["table"])
            catalog_row = catalog_by.get(table_name)
            if catalog_row is None:
                raise MonitoringError("TABLE_NOT_IN_AUTHORIZED_CATALOG")
            table_by_alias[alias_name] = {
                "table": table_name, "role": identifier(item["business_role"], "BUSINESS_ROLE"),
                "columns": {str(row["name"]): str(row.get("type", "")) for row in catalog_row.get("columns", [])},
            }
        table, alias = table_by_alias[aliases[0]]["table"], aliases[0]
        groups = list(map(str, request["group_by"]))
        metrics = [dict(row) for row in request["metrics"]]
        filters = [dict(row) for row in request["filters"]]
        for value in groups + [str(row["column"]) for row in metrics if row.get("column") != "*"] + [str(row["column"]) for row in filters]:
            if "." not in value:
                raise MonitoringError("CONFIGURATION_COLUMN_MUST_BIND_TABLE_ALIAS")
            owner, column = value.split(".", 1)
            if owner not in table_by_alias or column not in table_by_alias[owner]["columns"]:
                raise MonitoringError("CONFIGURATION_COLUMN_NOT_IN_CATALOG")
        joins: list[dict[str, Any]] = []
        relationships = [dict(row) for row in request.get("relationships", [])]
        if len(declared_tables) > 1 and len(relationships) != len(declared_tables) - 1:
            raise MonitoringError("CONFIGURATION_RELATIONSHIP_GRAPH_INCOMPLETE")
        joined_aliases = {alias}
        for relationship in relationships:
            required_relationship = {"type", "left_alias", "right_alias", "left_column", "right_column"}
            if set(relationship) != required_relationship:
                raise MonitoringError("CONFIGURATION_RELATIONSHIP_FIELDS_INVALID")
            left_alias, right_alias = str(relationship["left_alias"]), str(relationship["right_alias"])
            if left_alias not in joined_aliases or right_alias in joined_aliases or right_alias not in table_by_alias:
                raise MonitoringError("CONFIGURATION_RELATIONSHIP_ORDER_INVALID")
            left_column, right_column = str(relationship["left_column"]), str(relationship["right_column"])
            if left_column not in table_by_alias[left_alias]["columns"] or right_column not in table_by_alias[right_alias]["columns"]:
                raise MonitoringError("CONFIGURATION_RELATIONSHIP_COLUMN_INVALID")
            left_type = table_by_alias[left_alias]["columns"][left_column].lower()
            right_type = table_by_alias[right_alias]["columns"][right_column].lower()
            if left_type != right_type:
                raise MonitoringError("CONFIGURATION_RELATIONSHIP_TYPE_MISMATCH")
            joins.append({
                "type": str(relationship["type"]).upper(),
                "table": table_by_alias[right_alias]["table"], "alias": right_alias,
                "left": left_alias + "." + left_column,
                "right": right_alias + "." + right_column,
            })
            joined_aliases.add(right_alias)
        query_plan = {
            "from": {"table": table, "alias": alias}, "joins": joins,
            "metrics": metrics, "group_by": groups, "filters": filters,
        }
        semantics = request.get("rca_semantics")
        protected_metric_aliases: list[str] = []
        allowed_families: list[str] = []
        candidate_scope_complete = False
        relation_semantics: dict[str, dict[str, Any]] = {}
        if semantics is not None:
            if not isinstance(semantics, Mapping) or set(semantics) != {
                "business_keys", "relationship_cardinalities", "protected_metric_aliases"
            }:
                raise MonitoringError("RCA_SEMANTICS_FIELDS_INVALID")
            key_rows = semantics["business_keys"]
            cardinalities = semantics["relationship_cardinalities"]
            protected_metric_aliases = list(map(str, semantics["protected_metric_aliases"]))
            if not isinstance(key_rows, list) or not isinstance(cardinalities, list):
                raise MonitoringError("RCA_SEMANTICS_INVALID")
            for row in key_rows:
                if not isinstance(row, Mapping) or set(row) != {"alias", "columns"}:
                    raise MonitoringError("RCA_BUSINESS_KEY_INVALID")
                owner = str(row["alias"])
                columns = list(map(str, row["columns"]))
                if owner not in table_by_alias or not columns or any(column not in table_by_alias[owner]["columns"] for column in columns):
                    raise MonitoringError("RCA_BUSINESS_KEY_NOT_IN_CATALOG")
                relation_semantics[owner] = {"key_columns": columns, "parent_key_columns": []}
            metric_aliases = {str(row["alias"]) for row in metrics}
            if not protected_metric_aliases or set(protected_metric_aliases) - metric_aliases:
                raise MonitoringError("RCA_PROTECTED_METRIC_INVALID")
            declared_cards: dict[tuple[str, str], str] = {}
            for row in cardinalities:
                if not isinstance(row, Mapping) or set(row) != {"left_alias", "right_alias", "cardinality"}:
                    raise MonitoringError("RCA_RELATIONSHIP_CARDINALITY_INVALID")
                pair = (str(row["left_alias"]), str(row["right_alias"]))
                if str(row["cardinality"]).upper() != "ONE_TO_MANY":
                    raise MonitoringError("RCA_RELATIONSHIP_CARDINALITY_UNSUPPORTED")
                declared_cards[pair] = "ONE_TO_MANY"
            if len(joins) >= 2:
                parent_alias = alias
                direct_children = []
                for relationship in relationships:
                    pair = (str(relationship["left_alias"]), str(relationship["right_alias"]))
                    if pair[0] != parent_alias or pair not in declared_cards:
                        raise MonitoringError("RCA_F03_REQUIRES_DIRECT_ONE_TO_MANY_CHILDREN")
                    child = pair[1]
                    parent_keys = relation_semantics.get(parent_alias, {}).get("key_columns", [])
                    child_keys = relation_semantics.get(child, {}).get("key_columns", [])
                    if str(relationship["left_column"]) not in parent_keys or not child_keys:
                        raise MonitoringError("RCA_F03_KEY_SEMANTICS_INCOMPLETE")
                    relation_semantics.setdefault(child, {"key_columns": child_keys, "parent_key_columns": []})
                    relation_semantics[child]["parent_key_columns"] = [str(relationship["right_column"])]
                    direct_children.append(child)
                if len(direct_children) >= 2 and parent_alias in relation_semantics:
                    allowed_families = ["F03"]
                    candidate_scope_complete = True
        canonical_contract = {
            "contract_id": str(request["contract_id"]),
            "pipeline": str(request["business_domain"]),
            "cohort_scope": "REGISTERED_CONFIGURATION_SCOPE",
            "hypothesis_scope_id": str(request["contract_id"]) + (":F03" if candidate_scope_complete else ":DETECTION_ONLY"),
            "candidate_scope_complete": candidate_scope_complete,
            "source_semantics": "AUTHORIZED_USER_CONFIGURED_SOURCE",
            "relations": [{
                "role": table_by_alias[name]["role"],
                "table": table_by_alias[name]["table"].split(".")[-1],
                "kind": (
                    "COMPOSITE_PARENT" if candidate_scope_complete and name == alias
                    else "CHILD" if candidate_scope_complete else "BUSINESS_RELATION"
                ),
                "key_columns": relation_semantics.get(name, {}).get("key_columns", []),
                "parent_key_columns": relation_semantics.get(name, {}).get("parent_key_columns", []),
                "event_key_columns": [],
            } for name in aliases],
            "metrics": [{
                "metric_id": str(row["alias"]), "aggregation": str(row["aggregate"]).upper(),
                "sources": [] if row["column"] == "*" else [str(row["column"]).split(".", 1)[-1]],
                "source_roles": [table_by_alias[str(row["column"]).split(".", 1)[0]]["role"]] if row["column"] != "*" else [table_by_alias[alias]["role"]],
                "grain": str(request["grain"]), "unit": str(request["unit"]),
            } for row in metrics],
            "protected_metrics": protected_metric_aliases,
            "required_group_by": groups,
            # The visual query filters are part of the observed plan.  They do
            # not become independent proof obligations merely because the user
            # selected them.  A future dedicated business-policy declaration
            # may populate required_predicates through a separately validated
            # path.
            "required_predicates": [],
            "report_mappings": [],
        }
        contract = self.product.register_contract({
            "contract_id": str(request["contract_id"]), "version": str(request["version"]),
            "display_name": str(request["display_name"]), "business_domain": str(request["business_domain"]),
            "source_id": str(request["source_id"]), "query_plan": query_plan,
            "canonical_contract": canonical_contract,
            "authorized_reference": dict(request["fixed_reference_result"]),
            "authorized_evidence": {"role_inventories": []},
            "allowed_families": allowed_families,
            "limitations": (
                ["GENERIC_VISUAL_CONFIGURATION", "BOUNDED_F03_DIRECT_CHILD_PREAGGREGATION"]
                if candidate_scope_complete else [
                    "DETECTION_ONLY_UNTIL_AUTHORIZED_CAUSAL_EVIDENCE_EXISTS",
                    "GENERIC_VISUAL_CONFIGURATION", "MULTITABLE_RELATIONSHIPS_DECLARED_BY_USER",
                ]
            ),
        })
        # Contract activation changes the execution surface; refresh the
        # implementation-owned source safety attestation before scheduling.
        self.evaluate_source_safety(str(request["source_id"]))
        now_value = datetime.now(timezone.utc)
        result_group_keys = [value.split(".", 1)[-1] for value in groups]
        reference = self.register_reference({
            "reference_id": str(request["reference_id"]), "version": "v1",
            "source_id": str(request["source_id"]), "contract_id": str(request["contract_id"]),
            "contract_version": str(request["version"]), "type": "APPROVED_FIXED_VALUE",
            "authorized_owner": str(request["authorized_owner"]),
            "provenance": "AUTHORIZED_VISUAL_CONFIGURATION",
            "data_type": "TABLE", "unit": str(request["unit"]), "group_keys": result_group_keys,
            "grain": str(request["grain"]), "valid_from_utc": now_value.isoformat(),
            "valid_until_utc": str(request["reference_valid_until_utc"]),
            "freshness_seconds": max(1, int((parse_utc(str(request["reference_valid_until_utc"])) - now_value).total_seconds())),
            "null_handling": "EXACT", "tolerance": {"absolute": 0}, "rounding": "NONE",
            "authority_status": "AUTHORIZED", "config": {"result": dict(request["fixed_reference_result"])},
        })
        return {
            "status": "ACTIVE_RCA_CAPABLE_IN_SCOPE" if candidate_scope_complete else "ACTIVE_DETECTION_ONLY",
            "contract": contract, "reference": reference,
            "automatic_rca_eligible": candidate_scope_complete,
            "eligibility": {
                "candidate_scope_complete": candidate_scope_complete,
                "allowed_families": allowed_families,
                "protected_metrics": protected_metric_aliases,
                "reason": "SUPPORTED_DIRECT_TWO_CHILD_F03" if candidate_scope_complete else "AUTHORIZED_CAUSAL_SEMANTICS_INCOMPLETE",
            },
        }

    def register_reference(self, document: Mapping[str, Any]) -> dict[str, Any]:
        required = {
            "reference_id", "version", "source_id", "contract_id", "contract_version",
            "type", "authorized_owner", "provenance", "data_type", "unit", "group_keys",
            "grain", "valid_from_utc", "valid_until_utc", "freshness_seconds",
            "null_handling", "tolerance", "rounding", "authority_status", "config",
        }
        optional = {"freshness_metadata", "business_window", "source_version", "reference_version"}
        if not required.issubset(document) or set(document) - required - optional:
            raise MonitoringError("REFERENCE_POLICY_FIELDS_INVALID")
        kind = str(document["type"]).upper()
        if kind not in REFERENCE_TYPES:
            raise MonitoringError("REFERENCE_TYPE_NOT_IMPLEMENTED")
        if document["authority_status"] != "AUTHORIZED":
            raise MonitoringError("REFERENCE_NOT_AUTHORIZED")
        start, end = parse_utc(str(document["valid_from_utc"])), parse_utc(str(document["valid_until_utc"]))
        if start >= end:
            raise MonitoringError("REFERENCE_VALIDITY_INVALID")
        if int(document["freshness_seconds"]) < 1:
            raise MonitoringError("REFERENCE_FRESHNESS_INVALID")
        config = document["config"]
        if kind == "APPROVED_FIXED_VALUE" and (not isinstance(config, Mapping) or set(config) - {"result", "secondary_result"} or "result" not in config):
            raise MonitoringError("FIXED_REFERENCE_CONFIG_INVALID")
        if kind == "INDEPENDENT_TYPED_METRIC_QUERY" and (not isinstance(config, Mapping) or set(config) != {"query_plan"}):
            raise MonitoringError("TYPED_REFERENCE_CONFIG_INVALID")
        normalized = dict(document)
        normalized["business_window"] = resolve_business_window(
            document.get("business_window", {"type": "REGISTERED_FULL_SCOPE"})
        )
        freshness = document.get("freshness_metadata")
        if freshness is not None:
            if not isinstance(freshness, Mapping) or set(freshness) != {
                "basis", "authoritative_refreshed_at_utc", "data_effective_at_utc"
            }:
                raise MonitoringError("REFERENCE_FRESHNESS_METADATA_INVALID")
            for field in ("authoritative_refreshed_at_utc", "data_effective_at_utc"):
                parse_utc(str(freshness[field]))
            normalized["freshness_metadata"] = dict(freshness)
        elif kind == "APPROVED_FIXED_VALUE":
            normalized["freshness_metadata"] = {
                "basis": "OWNER_APPROVED_BUSINESS_VALIDITY_WINDOW",
                "authoritative_refreshed_at_utc": None,
                "data_effective_at_utc": start.isoformat(),
            }
        else:
            normalized["freshness_metadata"] = None
        contract = next((row for row in self.product.contracts() if row["source_id"] == document["source_id"] and row["contract_id"] == document["contract_id"] and row["version"] == document["contract_version"]), None)
        if contract is None:
            raise MonitoringError("REFERENCE_CONTRACT_NOT_ACTIVE")
        if kind == "INDEPENDENT_TYPED_METRIC_QUERY":
            observed_sql = compile_metric_plan(contract["query_plan"])
            reference_sql = compile_metric_plan(config["query_plan"])
            if observed_sql == reference_sql:
                raise MonitoringError("SELF_REFERENCE_OR_LOGICALLY_EQUIVALENT_REFERENCE_REJECTED")
            observed_relations = self.product._plan_relations(observed_sql)
            reference_relations = self.product._plan_relations(reference_sql)
            shared = sorted(observed_relations & reference_relations)
            normalized["independence_assessment"] = {
                "status": "SHARED_DEPENDENCY_LIMITED" if shared else "INDEPENDENT_QUERY_DEFINITION",
                "observed_query_commitment_sha256": commitment(observed_sql),
                "reference_query_commitment_sha256": commitment(reference_sql),
                "shared_relations": shared,
                "absolute_upstream_independence_claimed": False,
            }
        else:
            normalized["independence_assessment"] = {
                "status": "AUTHORIZED_FIXED_VALUE_WITH_PROVENANCE",
                "absolute_upstream_independence_claimed": False,
            }
        key = f"{document['reference_id']}:{document['version']}"
        with self._db() as db:
            db.execute(
                "INSERT INTO reference_policies VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (key, document["reference_id"], document["version"], document["source_id"],
                 document["contract_id"], document["contract_version"], kind, "ACTIVE",
                 canonical(normalized), digest(normalized), utc_now()),
            )
        return {
            "reference_key": key, "status": "ACTIVE",
            "commitment_sha256": digest(normalized),
            "independence_assessment": normalized["independence_assessment"],
        }

    def record_source_safety_gate(self, source_id: str, evidence: Mapping[str, Any]) -> dict[str, Any]:
        del source_id, evidence
        raise MonitoringError("CALLER_PROVIDED_SAFETY_ATTESTATION_FORBIDDEN")

    def evaluate_source_safety(self, source_id: str) -> dict[str, Any]:
        """Issue an implementation-owned attestation from observed controls."""

        profile, registered_catalog = self.product._source(source_id)
        adapter = self.product.adapters.get(source_id)
        if adapter is None:
            raise MonitoringError("SOURCE_ADAPTER_NOT_AUTHORIZED")
        checked = datetime.now(timezone.utc)
        controls: list[dict[str, Any]] = []

        def control(name: str, passed: bool, evidence_value: Any) -> None:
            controls.append({"control": name, "passed": bool(passed), "evidence": evidence_value})

        actual_binding = self.product._adapter_binding(adapter)
        binding = commitment(actual_binding)
        control("ADAPTER_IDENTITY_BOUND", binding == profile.get("adapter_binding_commitment_sha256"), binding)
        validation = adapter.validate_source()
        control("CURRENT_SOURCE_READ_ONLY_VALIDATION", validation.get("status") == "PASS" and validation.get("read_only", True) is True, validation)
        catalog = adapter.discover_catalog()
        catalog_commitment = commitment(catalog)
        control(
            "CURRENT_CATALOG_BOUND",
            catalog_commitment == profile.get("catalog_version") == commitment(registered_catalog),
            catalog_commitment,
        )
        control(
            "CREDENTIAL_REFERENCE_BOUND",
            profile.get("credential_ref") == self.product.credential_refs.get(source_id),
            commitment(str(profile.get("credential_ref", ""))),
        )
        control(
            "SOURCE_CAPABILITY_READ_ONLY",
            str(adapter.capabilities.source_mutability) == "READ_ONLY_SOURCE" and profile.get("read_only_policy") == "REQUIRED",
            {"capability": adapter.capabilities.source_mutability, "profile": profile.get("read_only_policy")},
        )
        write_rejected = False
        try:
            adapter.compile_plan("UPDATE forbidden_table SET value = 1")
        except Exception:
            write_rejected = True
        control("WRITE_PLAN_REJECTED_BEFORE_SQL", write_rejected, {"source_write_attempts": 0})

        contract_controls: list[dict[str, Any]] = []
        for contract in self.product.contracts():
            if contract.get("source_id") != source_id:
                continue
            compiled = compile_metric_plan(contract["query_plan"])
            _, adapter_plan = adapter.compile_plan(compiled)
            actual = commitment({"canonical_sql": compiled, "adapter_plan_commitment": adapter_plan})
            contract_controls.append({
                "contract_key": str(contract["contract_id"]) + ":" + str(contract["version"]),
                "expected_compiled_plan_commitment_sha256": contract.get("expected_compiled_plan_commitment_sha256"),
                "actual_compiled_plan_commitment_sha256": actual,
                "passed": actual == contract.get("expected_compiled_plan_commitment_sha256"),
            })
        control(
            "CONTRACT_COMPILED_PLANS_BOUND",
            all(item["passed"] for item in contract_controls),
            contract_controls,
        )
        passed = all(item["passed"] for item in controls)
        evidence_document = {
            "schema_version": "datasentinel-phase09c-source-safety-attestation-v1",
            "issuer": "DATASENTINEL_PHASE09C_TRUSTED_LOCAL_ENROLLMENT",
            "implementation_version": MONITORING_IMPLEMENTATION_VERSION,
            "source_id": source_id,
            "adapter_binding_commitment_sha256": binding,
            "catalog_commitment_sha256": catalog_commitment,
            "authorization_scope_commitment_sha256": commitment({
                "allowed_schemas": profile.get("allowed_schemas", []),
                "allowed_relations": profile.get("allowed_relations", []),
                "approved_target": profile.get("approved_target"),
                "resource_policy": profile.get("resource_policy"),
            }),
            "controls": controls,
            "checked_at_utc": checked.isoformat(),
            "expires_at_utc": (checked + timedelta(seconds=SAFETY_ATTESTATION_TTL_SECONDS)).isoformat(),
            "caller_boolean_flags_accepted": False,
        }
        status = "PASS_IN_SCOPE" if passed else "FAIL_SAFETY"
        with self._db() as db:
            db.execute(
                "INSERT OR REPLACE INTO source_safety VALUES(?,?,?,?,?)",
                (source_id, status, binding, canonical(evidence_document), checked.isoformat()),
            )
        return {"source_id": source_id, "status": status, "evidence": evidence_document}

    def _require_safety_gate(self, source_id: str) -> None:
        profile, registered_catalog = self.product._source(source_id)
        adapter = self.product.adapters.get(source_id)
        if adapter is None:
            raise MonitoringError("SOURCE_ADAPTER_NOT_AUTHORIZED")
        with self._db() as db:
            row = db.execute(
                "SELECT status,adapter_binding_commitment,evidence_json FROM source_safety WHERE source_id=?",
                (source_id,),
            ).fetchone()
        if row is None or row[0] != "PASS_IN_SCOPE":
            raise MonitoringError("PRE_MONITORING_SAFETY_GATE_NOT_PASS")
        evidence = json.loads(row[2])
        if evidence.get("issuer") != "DATASENTINEL_PHASE09C_TRUSTED_LOCAL_ENROLLMENT":
            raise MonitoringError("PRE_MONITORING_SAFETY_GATE_ISSUER_INVALID")
        if evidence.get("implementation_version") != MONITORING_IMPLEMENTATION_VERSION:
            raise MonitoringError("PRE_MONITORING_SAFETY_GATE_IMPLEMENTATION_STALE")
        if parse_utc(evidence["expires_at_utc"]) < datetime.now(timezone.utc):
            raise MonitoringError("PRE_MONITORING_SAFETY_GATE_EXPIRED")
        actual_binding = commitment(self.product._adapter_binding(adapter))
        if row[1] != profile.get("adapter_binding_commitment_sha256") or row[1] != actual_binding:
            raise MonitoringError("PRE_MONITORING_SAFETY_GATE_STALE_BINDING")
        if profile.get("credential_ref") != self.product.credential_refs.get(source_id):
            raise MonitoringError("PRE_MONITORING_SAFETY_GATE_CREDENTIAL_CHANGED")
        current_catalog = adapter.discover_catalog()
        if commitment(current_catalog) != profile.get("catalog_version") or commitment(current_catalog) != commitment(registered_catalog):
            raise MonitoringError("PRE_MONITORING_SAFETY_GATE_CATALOG_CHANGED")

    def resolve_reference(
        self, reference_key: str, *, at_utc: str | None = None, execute: bool = True,
        business_window: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        with self._db() as db:
            row = db.execute(
                "SELECT document_json,status FROM reference_policies WHERE reference_key=?",
                (reference_key,),
            ).fetchone()
        if row is None:
            return {"status": "MISSING", "result": None}
        document = json.loads(row[0])
        if row[1] != "ACTIVE" or document["authority_status"] != "AUTHORIZED":
            return {"status": "UNAUTHORIZED", "result": None}
        moment = parse_utc(at_utc or utc_now())
        if moment < parse_utc(document["valid_from_utc"]) or moment > parse_utc(document["valid_until_utc"]):
            return {"status": "STALE", "result": None}
        requested_window = resolve_business_window(
            business_window or {"type": "REGISTERED_FULL_SCOPE"}, at=moment,
        )
        declared_window = resolve_business_window(
            document.get("business_window", {"type": "REGISTERED_FULL_SCOPE"}), at=moment,
        )
        if (
            declared_window["type"] != "REGISTERED_FULL_SCOPE"
            and digest(declared_window) != digest(requested_window)
        ) or (
            document["type"] == "APPROVED_FIXED_VALUE"
            and requested_window["type"] != "REGISTERED_FULL_SCOPE"
            and declared_window["type"] == "REGISTERED_FULL_SCOPE"
        ):
            return {"status": "INVALID_SCOPE", "result": None, "declared_window": declared_window, "requested_window": requested_window}
        freshness = document.get("freshness_metadata")
        if document["type"] == "INDEPENDENT_TYPED_METRIC_QUERY" and not freshness:
            return {"status": "INSUFFICIENT_EVIDENCE", "result": None, "reason": "AUTHORITATIVE_REFRESH_METADATA_MISSING"}
        refreshed = None if not freshness else freshness.get("authoritative_refreshed_at_utc")
        if refreshed:
            refreshed_at = parse_utc(str(refreshed))
            age = (moment - refreshed_at).total_seconds()
            if age < 0 or age > int(document["freshness_seconds"]):
                return {
                    "status": "STALE_DATA", "result": None,
                    "authoritative_refreshed_at_utc": refreshed_at.isoformat(),
                    "age_seconds": age, "freshness_seconds": int(document["freshness_seconds"]),
                }
        kind = document["type"]
        if kind == "APPROVED_FIXED_VALUE":
            result = document["config"]["result"]
            secondary = document["config"].get("secondary_result")
            if secondary is not None:
                comparison = _difference(
                    result, secondary, group_keys=document.get("group_keys", []),
                    tolerance=document.get("tolerance", {}), rounding=str(document.get("rounding", "NONE")),
                    null_handling=str(document.get("null_handling", "EXACT")),
                )
                if comparison["status"] not in {"MATCH", "WITHIN_TOLERANCE"}:
                    return {"status": "CONFLICTING", "result": None, "comparison": comparison}
            return {
                "status": "AVAILABLE", "result": result,
                "reference_commitment_sha256": digest(document),
                "comparison_consistency": "AUTHORIZED_FIXED_VALUE_WITH_VALIDITY_SCOPE",
                "comparison_spec": {
                    "group_keys": document.get("group_keys", []), "unit": document.get("unit"),
                    "grain": document.get("grain"), "tolerance": document.get("tolerance", {}),
                    "rounding": document.get("rounding", "NONE"),
                    "null_handling": document.get("null_handling", "EXACT"),
                },
                "independence_assessment": document.get("independence_assessment"),
                "freshness": freshness,
                "business_window": requested_window,
                "reference_observed_at_utc": moment.isoformat(),
            }
        if kind == "INDEPENDENT_TYPED_METRIC_QUERY":
            if not execute:
                return {
                    "status": "AVAILABLE", "result": None,
                    "reference_type": kind,
                    "query_plan": document["config"]["query_plan"],
                    "reference_commitment_sha256": digest(document),
                    "comparison_spec": {
                        "group_keys": document.get("group_keys", []), "unit": document.get("unit"),
                        "grain": document.get("grain"), "tolerance": document.get("tolerance", {}),
                        "rounding": document.get("rounding", "NONE"),
                        "null_handling": document.get("null_handling", "EXACT"),
                    },
                    "independence_assessment": document.get("independence_assessment"),
                    "freshness": freshness,
                    "business_window": requested_window,
                    "reference_observed_at_utc": moment.isoformat(),
                }
            execution = self.product.execute_reference_plan(
                document["source_id"], document["contract_id"],
                document["contract_version"], document["config"]["query_plan"],
                business_window=requested_window,
            )
            return {
                "status": "AVAILABLE", "result": execution["result"],
                "reference_commitment_sha256": digest(document),
                "execution": execution,
                "comparison_consistency": "SAME_AUTHORIZED_SOURCE_SEQUENTIALLY_REVALIDATED_NOT_CROSS_SOURCE_ATOMIC",
                "comparison_spec": {
                    "group_keys": document.get("group_keys", []), "unit": document.get("unit"),
                    "grain": document.get("grain"), "tolerance": document.get("tolerance", {}),
                    "rounding": document.get("rounding", "NONE"),
                    "null_handling": document.get("null_handling", "EXACT"),
                },
                "independence_assessment": document.get("independence_assessment"),
                "freshness": freshness,
                "business_window": requested_window,
                "reference_observed_at_utc": moment.isoformat(),
            }
        return {"status": "UNSUPPORTED", "result": None}

    @staticmethod
    def _next_daily_run(moment: datetime, timezone_name: str, daily_time_local: str) -> datetime:
        try:
            local_zone = ZoneInfo(timezone_name)
        except ZoneInfoNotFoundError as exc:
            raise MonitoringError("SCHEDULE_TIMEZONE_INVALID") from exc
        try:
            hour, minute = (int(value) for value in daily_time_local.split(":"))
        except (ValueError, AttributeError) as exc:
            raise MonitoringError("DAILY_LOCAL_TIME_INVALID") from exc
        if hour not in range(24) or minute not in range(60):
            raise MonitoringError("DAILY_LOCAL_TIME_INVALID")
        local_now = moment.astimezone(local_zone)
        candidate = local_now.replace(hour=hour, minute=minute, second=0, microsecond=0)
        if candidate <= local_now:
            candidate += timedelta(days=1)
        # ZoneInfo resolves DST transitions using the platform timezone data.
        # Round-trip validation rejects nonexistent local wall times.
        round_trip = candidate.astimezone(timezone.utc).astimezone(local_zone)
        if (round_trip.hour, round_trip.minute) != (hour, minute):
            raise MonitoringError("DAILY_LOCAL_TIME_NONEXISTENT")
        return candidate.astimezone(timezone.utc)

    def _next_policy_run(self, policy: Mapping[str, Any], *, after: datetime | None = None) -> str:
        moment = (after or datetime.now(timezone.utc)).astimezone(timezone.utc)
        if policy["schedule_type"] == "DAILY":
            return self._next_daily_run(
                moment, str(policy["timezone"]), str(policy["daily_time_local"]),
            ).isoformat()
        return (moment + timedelta(seconds=int(policy["interval_seconds"]))).isoformat()

    def create_policy(self, document: Mapping[str, Any]) -> dict[str, Any]:
        required = {
            "policy_id", "source_id", "contract_id", "contract_version", "metric_id",
            "schedule_type", "interval_seconds", "timezone", "data_window",
            "reference_key", "discrepancy_tolerance", "severity_thresholds",
            "automatic_rca", "notifications_enabled", "job_timeout_seconds",
            "sql_budget", "retry_policy", "enabled",
        }
        allowed = required | {"daily_time_local"}
        if not required.issubset(document) or set(document) - allowed:
            raise MonitoringError("MONITORING_POLICY_FIELDS_INVALID")
        if document["schedule_type"] not in {"FIXED_INTERVAL", "DAILY"}:
            raise MonitoringError("SCHEDULE_TYPE_UNSUPPORTED")
        if document["schedule_type"] == "FIXED_INTERVAL" and int(document["interval_seconds"]) < self.minimum_interval_seconds:
            raise MonitoringError("SCHEDULE_INTERVAL_BELOW_SUPPORTED_MINIMUM")
        if document["schedule_type"] == "DAILY" and not document.get("daily_time_local"):
            raise MonitoringError("DAILY_LOCAL_TIME_REQUIRED")
        tolerance = document["discrepancy_tolerance"]
        if not isinstance(tolerance, Mapping) or set(tolerance) - {"absolute", "relative"}:
            raise MonitoringError("DISCREPANCY_TOLERANCE_INVALID")
        if _as_decimal(tolerance.get("absolute", 0)) is None or _as_decimal(tolerance.get("relative", 0)) is None:
            raise MonitoringError("DISCREPANCY_TOLERANCE_INVALID")
        thresholds = document["severity_thresholds"]
        if not isinstance(thresholds, Mapping) or "high_absolute" not in thresholds or set(thresholds) - {"medium_absolute", "high_absolute"}:
            raise MonitoringError("SEVERITY_THRESHOLDS_INVALID")
        medium, high = _as_decimal(thresholds.get("medium_absolute", 0)), _as_decimal(thresholds["high_absolute"])
        if medium is None or high is None or medium < 0 or high < medium:
            raise MonitoringError("SEVERITY_THRESHOLDS_INVALID")
        retry = document["retry_policy"]
        if not isinstance(retry, Mapping) or set(retry) != {"maximum_attempts", "recoverable_only"}:
            raise MonitoringError("RETRY_POLICY_INVALID")
        if int(retry["maximum_attempts"]) not in range(1, 4) or retry["recoverable_only"] is not True:
            raise MonitoringError("RETRY_POLICY_INVALID")
        if int(document["job_timeout_seconds"]) < 1 or int(document["job_timeout_seconds"]) > 3600:
            raise MonitoringError("JOB_TIMEOUT_INVALID")
        resolved_window = resolve_business_window(document["data_window"])
        self._require_safety_gate(str(document["source_id"]))
        reference = self.resolve_reference(
            str(document["reference_key"]), execute=False, business_window=resolved_window,
        )
        if reference["status"] != "AVAILABLE":
            raise MonitoringError("REFERENCE_NOT_ACTIVATABLE:" + reference["status"])
        contract = next((row for row in self.product.contracts() if row["source_id"] == document["source_id"] and row["contract_id"] == document["contract_id"] and row["version"] == document["contract_version"]), None)
        if contract is None:
            raise MonitoringError("CONTRACT_NOT_ACTIVE")
        # Compile both typed sides at activation time so a displayed window is
        # never merely decorative.  Current source authorization is rechecked
        # again at execution time.
        compile_metric_plan(apply_business_window(contract["query_plan"], resolved_window))
        if reference.get("reference_type") == "INDEPENDENT_TYPED_METRIC_QUERY":
            compile_metric_plan(apply_business_window(
                reference["query_plan"], resolved_window, column_field="reference_column",
            ))
        if bool(document["automatic_rca"]) and "DETECTION_ONLY_UNTIL_AUTHORIZED_CAUSAL_EVIDENCE_EXISTS" in contract.get("limitations", []):
            raise MonitoringError("AUTOMATIC_RCA_NOT_ELIGIBLE_FOR_DETECTION_ONLY_CONTRACT")
        latest = self._latest_policy_version(str(document["policy_id"])) + 1
        key = f"{document['policy_id']}:v{latest}"
        value = dict(document)
        value["data_window"] = resolved_window
        value["severity_thresholds"] = {
            "medium_absolute": str(medium), "high_absolute": str(high),
        }
        value.update({"version": latest, "status": "ACTIVE" if document["enabled"] else "PAUSED"})
        next_run = self._next_policy_run(value) if document["enabled"] else None
        moment = utc_now()
        with self._db() as db:
            db.execute(
                "INSERT INTO monitoring_policies VALUES(?,?,?,?,?,?,?,?)",
                (key, document["policy_id"], latest, int(bool(document["enabled"])),
                 canonical(value), next_run, moment, moment),
            )
        return {"policy_key": key, "version": latest, "status": value["status"], "next_run_utc": next_run}

    def _latest_policy_version(self, policy_id: str) -> int:
        with self._db() as db:
            row = db.execute("SELECT COALESCE(MAX(version),0) FROM monitoring_policies WHERE policy_id=?", (policy_id,)).fetchone()
        return int(row[0])

    def set_policy_enabled(self, policy_key: str, enabled: bool) -> dict[str, Any]:
        with self._db() as db:
            row = db.execute("SELECT document_json FROM monitoring_policies WHERE policy_key=?", (policy_key,)).fetchone()
            if row is None:
                raise MonitoringError("POLICY_NOT_FOUND")
            document = json.loads(row[0])
            document["enabled"] = bool(enabled)
            document["status"] = "ACTIVE" if enabled else "PAUSED"
            next_run = self._next_policy_run(document) if enabled else None
            db.execute(
                "UPDATE monitoring_policies SET enabled=?,document_json=?,next_run_utc=?,updated_at=? WHERE policy_key=?",
                (int(enabled), canonical(document), next_run, utc_now(), policy_key),
            )
        return {"policy_key": policy_key, "status": document["status"], "next_run_utc": next_run}

    def _policy(self, policy_key: str) -> dict[str, Any]:
        with self._db() as db:
            row = db.execute("SELECT document_json FROM monitoring_policies WHERE policy_key=?", (policy_key,)).fetchone()
        if row is None:
            raise MonitoringError("POLICY_NOT_FOUND")
        return json.loads(row[0])

    def admit_job(
        self, policy_key: str, *, trigger_type: str, scheduled_slot: str | None = None,
        requested_mode: str | None = None,
    ) -> dict[str, Any]:
        policy = self._policy(policy_key)
        trigger = str(trigger_type).upper()
        if trigger not in {"SCHEDULED", "MANUAL", "RECHECK"}:
            raise MonitoringError("TRIGGER_TYPE_INVALID")
        default_mode = "DETECTION_AND_RCA" if trigger == "SCHEDULED" and bool(policy.get("automatic_rca")) else "DETECTION_ONLY"
        requested = str(requested_mode or default_mode).upper()
        if requested not in {"DETECTION_ONLY", "DETECTION_AND_RCA"}:
            raise MonitoringError("CHECK_MODE_INVALID")
        contract = next((
            row for row in self.product.contracts()
            if row["source_id"] == policy["source_id"]
            and row["contract_id"] == policy["contract_id"]
            and row["version"] == policy["contract_version"]
        ), None)
        if contract is None:
            raise MonitoringError("CONTRACT_NOT_ACTIVE")
        rca_eligible = bool(
            contract.get("canonical_contract", {}).get("candidate_scope_complete") is True
            and contract.get("allowed_families")
            and "DETECTION_ONLY_UNTIL_AUTHORIZED_CAUSAL_EVIDENCE_EXISTS" not in contract.get("limitations", [])
        )
        if requested == "DETECTION_AND_RCA" and not rca_eligible:
            raise MonitoringError("RCA_MODE_NOT_ELIGIBLE_FOR_CONFIGURATION")
        effective = requested
        slot = scheduled_slot or utc_now()
        nonce = "" if trigger == "SCHEDULED" else ":" + secrets.token_hex(8)
        idempotency = digest({"policy_key": policy_key, "slot": slot, "trigger": trigger, "nonce": nonce})
        job_id = public_id("JOB")
        deadline = (datetime.now(timezone.utc) + timedelta(seconds=int(policy["job_timeout_seconds"]))).isoformat()
        moment = utc_now()
        try:
            with self._db() as db:
                db.execute(
                    "INSERT INTO jobs(job_id,idempotency_key,policy_key,trigger_type,scheduled_slot,attempt,status,lease_owner,lease_expires_at,heartbeat_at,deadline_at,result_json,error_code,created_at,updated_at,requested_mode,effective_mode) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (job_id, idempotency, policy_key, trigger, slot, 1, "QUEUED", None,
                     None, None, deadline, None, None, moment, moment, requested, effective),
                )
        except sqlite3.IntegrityError:
            with self._db() as db:
                row = db.execute(
                    "SELECT job_id,status,requested_mode,effective_mode FROM jobs WHERE idempotency_key=?",
                    (idempotency,),
                ).fetchone()
            return {
                "job_id": row[0], "status": row[1], "duplicate_logical_admission": True,
                "requested_mode": row[2], "effective_mode": row[3],
            }
        return {
            "job_id": job_id, "status": "QUEUED", "duplicate_logical_admission": False,
            "requested_mode": requested, "effective_mode": effective,
        }

    def schedule_due(self, *, at_utc: str | None = None) -> list[dict[str, Any]]:
        moment = parse_utc(at_utc or utc_now())
        created: list[dict[str, Any]] = []
        with self._db() as db:
            rows = db.execute(
                "SELECT policy_key,document_json,next_run_utc FROM monitoring_policies "
                "WHERE enabled=1 AND next_run_utc IS NOT NULL AND next_run_utc<=? ORDER BY next_run_utc",
                (moment.isoformat(),),
            ).fetchall()
        for row in rows:
            policy = json.loads(row[1])
            slot = str(row[2])
            created.append(self.admit_job(row[0], trigger_type="SCHEDULED", scheduled_slot=slot))
            if policy["schedule_type"] == "DAILY":
                next_run = self._next_policy_run(policy, after=moment)
            else:
                next_run = (parse_utc(slot) + timedelta(seconds=int(policy["interval_seconds"]))).isoformat()
                if parse_utc(next_run) <= moment:
                    # Bounded missed-run policy: skip backlog and schedule only
                    # the next future fixed-interval slot.
                    next_run = self._next_policy_run(policy, after=moment)
            with self._db() as db:
                db.execute("UPDATE monitoring_policies SET next_run_utc=?,updated_at=? WHERE policy_key=?", (next_run, utc_now(), row[0]))
        return created

    def claim_next_job(self, worker_id: str, *, lease_seconds: int = 30) -> dict[str, Any] | None:
        moment = datetime.now(timezone.utc)
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            running = db.execute("SELECT COUNT(*) FROM jobs WHERE status='RUNNING'").fetchone()[0]
            if int(running) >= self.maximum_global_jobs:
                return None
            row = db.execute("SELECT job_id FROM jobs WHERE status='QUEUED' ORDER BY created_at LIMIT 1").fetchone()
            if row is None:
                return None
            job_id = row[0]
            updated = db.execute(
                "UPDATE jobs SET status='RUNNING',lease_owner=?,lease_expires_at=?,heartbeat_at=?,updated_at=? "
                "WHERE job_id=? AND status='QUEUED'",
                (worker_id, (moment + timedelta(seconds=lease_seconds)).isoformat(), moment.isoformat(), moment.isoformat(), job_id),
            ).rowcount
            if updated != 1:
                return None
            job = db.execute("SELECT * FROM jobs WHERE job_id=?", (job_id,)).fetchone()
        return dict(job)

    def claim_job(self, job_id: str, worker_id: str, *, lease_seconds: int = 30) -> dict[str, Any] | None:
        """Claim one exact queued job; never substitute another queue item."""

        moment = datetime.now(timezone.utc)
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            running = db.execute("SELECT COUNT(*) FROM jobs WHERE status='RUNNING'").fetchone()[0]
            if int(running) >= self.maximum_global_jobs:
                return None
            changed = db.execute(
                "UPDATE jobs SET status='RUNNING',lease_owner=?,lease_expires_at=?,heartbeat_at=?,updated_at=? "
                "WHERE job_id=? AND status='QUEUED'",
                (worker_id, (moment + timedelta(seconds=lease_seconds)).isoformat(),
                 moment.isoformat(), moment.isoformat(), job_id),
            ).rowcount
            if changed != 1:
                return None
            row = db.execute("SELECT * FROM jobs WHERE job_id=?", (job_id,)).fetchone()
        return dict(row)

    def _reference_or_block(self, policy: Mapping[str, Any]) -> dict[str, Any]:
        return self.resolve_reference(
            str(policy["reference_key"]), execute=False,
            business_window=policy["data_window"],
        )

    @staticmethod
    def _is_discrepant(state: str) -> bool:
        value = str(state).upper()
        return "DISCREPANT" in value or "MISMATCH" in value

    def run_job(self, job_id: str, *, worker_id: str) -> dict[str, Any]:
        with self._db() as db:
            row = db.execute("SELECT * FROM jobs WHERE job_id=?", (job_id,)).fetchone()
        if row is None or row["status"] != "RUNNING" or row["lease_owner"] != worker_id:
            raise MonitoringError("JOB_NOT_OWNED")
        policy = self._policy(row["policy_key"])
        run_id = public_id("MON")
        try:
            if parse_utc(row["deadline_at"]) <= datetime.now(timezone.utc):
                result = {"status": "TIMED_OUT", "error": "JOB_DEADLINE_EXCEEDED_BEFORE_DISPATCH", "run_id": run_id}
                self._finish_job(job_id, "TIMED_OUT", result, "JOB_DEADLINE_EXCEEDED_BEFORE_DISPATCH")
                return result
            self._require_safety_gate(str(policy["source_id"]))
            with self.execution_context(job_id=job_id, run_id=run_id, stage="DYNAMIC_REFERENCE", sql_budget=int(policy["sql_budget"])):
                reference = self._reference_or_block(policy)
            if reference["status"] != "AVAILABLE":
                result = {
                    "status": "BLOCKED_REFERENCE", "reference_status": reference["status"],
                    "detection_state": "INSUFFICIENT_EVIDENCE", "run_id": run_id,
                }
                self._persist_check(row, policy, result, None)
                self._finish_job(job_id, "BLOCKED", result, "REFERENCE_" + reference["status"])
                self._notification(None, "REFERENCE_UNAVAILABLE", result, idempotency=job_id + ":REFERENCE", policy_key=row["policy_key"])
                return result
            with self.execution_context(job_id=job_id, run_id=run_id, stage="MONITORING_DETECTION", sql_budget=int(policy["sql_budget"])):
                if reference.get("reference_type") == "INDEPENDENT_TYPED_METRIC_QUERY":
                    detection = self.product.detect_with_reference_plan(
                        policy["source_id"], policy["contract_id"], policy["contract_version"],
                        reference["query_plan"], trigger_type=row["trigger_type"],
                        business_window=policy["data_window"],
                    )
                    reference["result"] = detection["expected"]
                else:
                    detection = self.product.detect(
                        policy["source_id"], policy["contract_id"], policy["contract_version"],
                        authorized_reference=reference["result"], reference_status="AVAILABLE",
                        trigger_type=row["trigger_type"], business_window=policy["data_window"],
                    )
            detection["requested_mode"] = row["requested_mode"] or "DETECTION_ONLY"
            detection["effective_mode"] = row["effective_mode"] or "DETECTION_ONLY"
            detection["reference_observation"] = {
                "commitment_sha256": reference.get("reference_commitment_sha256"),
                "observed_at_utc": reference.get("reference_observed_at_utc"),
                "freshness": reference.get("freshness"),
                "business_window": reference.get("business_window"),
            }
            spec = reference.get("comparison_spec", {})
            comparison = _difference(
                detection["expected"], detection["observed"],
                group_keys=spec.get("group_keys", []),
                tolerance=policy.get("discrepancy_tolerance", spec.get("tolerance", {})),
                rounding=str(spec.get("rounding", "NONE")),
                null_handling=str(spec.get("null_handling", "EXACT")),
            )
            detection["raw_detection_state"] = detection["detection_state"]
            detection["comparison"] = comparison
            if comparison["status"] == "ACTIONABLE_DISCREPANCY":
                detection["detection_state"] = "TARGET_DISCREPANT"
            elif comparison["status"] in {"MATCH", "WITHIN_TOLERANCE"}:
                detection["detection_state"] = "NO_OBSERVED_DISCREPANCY_IN_SCOPE"
            else:
                detection["detection_state"] = "INVALID_COMPARISON"
            maximum = _as_decimal(comparison.get("maximum_absolute_numeric_difference")) or Decimal(0)
            severity = policy["severity_thresholds"]
            high = _as_decimal(severity["high_absolute"]) or Decimal(0)
            medium = _as_decimal(severity["medium_absolute"]) or Decimal(0)
            detection["severity"] = (
                "HIGH" if comparison["status"] == "ACTIONABLE_DISCREPANCY" and maximum >= high
                else "MEDIUM" if comparison["status"] == "ACTIONABLE_DISCREPANCY" and maximum >= medium
                else "LOW" if comparison["status"] == "ACTIONABLE_DISCREPANCY"
                else "NONE"
            )
            if parse_utc(row["deadline_at"]) <= datetime.now(timezone.utc):
                result = {"status": "TIMED_OUT", "error": "JOB_DEADLINE_EXCEEDED_AFTER_BOUNDED_SOURCE_EXECUTION", "run_id": run_id}
                self._persist_check(row, policy, {**detection, **result, "detection_state": "CHECK_TIMED_OUT"}, None)
                self._finish_job(job_id, "TIMED_OUT", result, result["error"])
                self._reconcile_dispatches(job_id)
                return result
            incident_id: str | None = None
            if comparison["status"] == "ACTIONABLE_DISCREPANCY":
                incident_id = self._upsert_incident(row["policy_key"], policy, detection)
                self._notification(incident_id, "DISCREPANCY_DETECTED", detection, idempotency=incident_id + ":DETECTED:" + row["scheduled_slot"], policy_key=row["policy_key"])
                if str(row["effective_mode"] or "DETECTION_ONLY") == "DETECTION_AND_RCA":
                    self._transition_incident(incident_id, "INVESTIGATING", "AUTOMATIC_INVESTIGATION_STARTED", {"job_id": job_id})
                    self._notification(incident_id, "INVESTIGATION_STARTED", detection, idempotency=job_id + ":RCA_STARTED", policy_key=row["policy_key"])
                    # The broker opens a new source snapshot.  Re-resolve the
                    # reference and re-execute detection first; a stale value
                    # from the earlier observation is never carried forward.
                    refreshed = self.resolve_reference(
                        str(policy["reference_key"]), execute=False,
                        business_window=policy["data_window"],
                    )
                    if refreshed["status"] != "AVAILABLE":
                        investigation = {
                            "schema_version": "datasentinel-final-closure-investigation-block-v1",
                            "claim_status": "MEASURED", "run_id": run_id,
                            "verification": {"verdict": "INSUFFICIENT_EVIDENCE", "reasons": ["REFERENCE_CHANGED_OR_UNAVAILABLE_BEFORE_INVESTIGATION"]},
                            "detection": {"state": detection["detection_state"]},
                            "limitations": ["CANONICAL_BCRV_NOT_INVOKED"],
                        }
                    elif refreshed.get("reference_type") == "INDEPENDENT_TYPED_METRIC_QUERY":
                        current = self.product.detect_with_reference_plan(
                            policy["source_id"], policy["contract_id"], policy["contract_version"],
                            refreshed["query_plan"], trigger_type="PRE_INVESTIGATION_REVALIDATION",
                            business_window=policy["data_window"],
                        )
                        refreshed["result"] = current["expected"]
                        if current["detection_state"] != "TARGET_DISCREPANT":
                            investigation = {
                                "schema_version": "datasentinel-final-closure-investigation-block-v1",
                                "claim_status": "MEASURED", "run_id": run_id,
                                "verification": {"verdict": "INSUFFICIENT_EVIDENCE", "reasons": ["DISCREPANCY_NO_LONGER_PRESENT_BEFORE_INVESTIGATION"]},
                                "detection": {"state": current["detection_state"]},
                                "limitations": ["CANONICAL_BCRV_NOT_INVOKED"],
                            }
                        else:
                            # The current broker API cannot execute a dynamic
                            # reference query inside its own transaction.  Fail
                            # closed instead of publishing a cross-snapshot
                            # causal verdict.
                            investigation = {
                                "schema_version": "datasentinel-final-closure-investigation-block-v1",
                                "claim_status": "MEASURED", "run_id": run_id,
                                "verification": {"verdict": "INSUFFICIENT_EVIDENCE", "reasons": ["DYNAMIC_REFERENCE_NOT_ATOMIC_WITH_BROKER_SNAPSHOT"]},
                                "detection": current,
                                "limitations": ["CANONICAL_BCRV_NOT_INVOKED", "DYNAMIC_REFERENCE_CROSS_SNAPSHOT_RCA_BLOCKED"],
                            }
                    else:
                        current = self.product.detect(
                            policy["source_id"], policy["contract_id"], policy["contract_version"],
                            authorized_reference=refreshed["result"], reference_status="AVAILABLE",
                            trigger_type="PRE_INVESTIGATION_REVALIDATION",
                            business_window=policy["data_window"],
                        )
                        if current["detection_state"] != "TARGET_DISCREPANT":
                            investigation = {
                                "schema_version": "datasentinel-final-closure-investigation-block-v1",
                                "claim_status": "MEASURED", "run_id": run_id,
                                "verification": {"verdict": "INSUFFICIENT_EVIDENCE", "reasons": ["DISCREPANCY_NO_LONGER_PRESENT_BEFORE_INVESTIGATION"]},
                                "detection": {"state": current["detection_state"]},
                                "limitations": ["CANONICAL_BCRV_NOT_INVOKED"],
                            }
                        else:
                            with self.execution_context(job_id=job_id, run_id=run_id, stage="CANONICAL_BCRV", sql_budget=int(policy["sql_budget"])):
                                investigation = self.product.investigate(
                                    policy["source_id"], policy["contract_id"], policy["contract_version"],
                                    authorized_reference=refreshed["result"], trigger_type="AUTOMATIC",
                                    business_window=policy["data_window"],
                                )
                            investigation["detection_to_investigation"] = {
                                "reference_recalculated": True,
                                "reference_commitment_sha256": refreshed.get("reference_commitment_sha256"),
                                "business_window": policy["data_window"],
                                "pre_investigation_detection_run_id": current.get("run_id"),
                                "discrepancy_still_present": True,
                            }
                    self._record_investigation(incident_id, investigation)
                    detection["investigation"] = investigation
                    self._notification(incident_id, "INVESTIGATION_COMPLETED", investigation, idempotency=job_id + ":RCA_COMPLETED", policy_key=row["policy_key"])
            self._persist_check(row, policy, detection, incident_id)
            self._finish_job(job_id, "SUCCEEDED", detection, None)
            self._reconcile_dispatches(job_id)
            return detection
        except (ProductError, MonitoringError) as exc:
            result = {"status": "BLOCKED", "error": str(exc), "run_id": run_id}
            self._finish_job(job_id, "BLOCKED", result, type(exc).__name__)
            self._reconcile_dispatches(job_id)
            self._notification(None, "MONITORING_FAILURE", result, idempotency=job_id + ":FAILURE", policy_key=row["policy_key"])
            return result
        except Exception as exc:
            result = {"status": "FAILED", "error": type(exc).__name__, "run_id": run_id}
            self._finish_job(job_id, "FAILED", result, type(exc).__name__)
            self._reconcile_dispatches(job_id)
            self._notification(None, "MONITORING_FAILURE", result, idempotency=job_id + ":FAILURE", policy_key=row["policy_key"])
            return result

    def _finish_job(self, job_id: str, status: str, result: Mapping[str, Any], error: str | None) -> None:
        with self._db() as db:
            db.execute(
                "UPDATE jobs SET status=?,result_json=?,error_code=?,updated_at=? WHERE job_id=?",
                (status, canonical(result), error, utc_now(), job_id),
            )
        self._complete_bound_recheck(job_id, status, result)

    def _complete_bound_recheck(
        self, job_id: str, job_status: str, result: Mapping[str, Any],
    ) -> bool:
        """Finalize an exact incident-bound recheck after any execution path.

        A recheck may run inline or later through the worker queue.  Resolution
        therefore cannot depend on the request process still being alive.  The
        durable binding also prevents one clean policy run from closing a
        different incident.
        """

        with self._db() as db:
            binding = db.execute(
                "SELECT incident_id,completed_at,outcome FROM recheck_requests WHERE job_id=?",
                (job_id,),
            ).fetchone()
            if binding is None:
                return False
            if binding[1] is not None:
                return str(binding[2]) == "RESOLVED"
            incident = db.execute(
                "SELECT policy_key,lifecycle_state FROM incidents WHERE incident_id=?",
                (binding[0],),
            ).fetchone()
            job = db.execute("SELECT policy_key,status FROM jobs WHERE job_id=?", (job_id,)).fetchone()
        comparison = result.get("comparison") if isinstance(result.get("comparison"), Mapping) else {}
        clean_evidence = (
            job_status == "SUCCEEDED"
            and job is not None and str(job[1]) == "SUCCEEDED"
            and incident is not None and str(job[0]) == str(incident[0])
            and str(incident[1]) == "AWAITING_RECHECK"
            and result.get("detection_state") == "NO_OBSERVED_DISCREPANCY_IN_SCOPE"
            and result.get("reference_status") == "AVAILABLE"
            and comparison.get("status") in {"MATCH", "WITHIN_TOLERANCE"}
        )
        outcome = "RESOLVED" if clean_evidence else "NOT_RESOLVED"
        detail = {
            "recheck_job_id": job_id,
            "job_status": job_status,
            "actual_terminal_detection_state": result.get("detection_state"),
            "reference_status": result.get("reference_status"),
            "comparison_status": comparison.get("status"),
            "fresh_source_recheck": job_status == "SUCCEEDED",
            "resolved": clean_evidence,
        }
        completed = utc_now()
        with self._db() as db:
            changed = db.execute(
                "UPDATE recheck_requests SET completed_at=?,outcome=?,detail_json=? "
                "WHERE job_id=? AND completed_at IS NULL",
                (completed, outcome, canonical(detail), job_id),
            ).rowcount
            if changed != 1:
                row = db.execute("SELECT outcome FROM recheck_requests WHERE job_id=?", (job_id,)).fetchone()
                return row is not None and str(row[0]) == "RESOLVED"
            if clean_evidence:
                resolution = {
                    **detail,
                    "resolved_at_utc": completed,
                    "reference_commitment_sha256": result.get("reference_commitment_sha256"),
                    "check_id": result.get("check_id"),
                    "run_id": result.get("run_id"),
                }
                db.execute(
                    "UPDATE incidents SET lifecycle_state='RESOLVED',resolution_json=? WHERE incident_id=?",
                    (canonical(resolution), binding[0]),
                )
                event_kind = "INCIDENT_RESOLVED_AFTER_CLEAN_RECHECK"
                event_detail = resolution
            else:
                event_kind = "RECHECK_COMPLETED_NOT_RESOLVED"
                event_detail = detail
            db.execute(
                "INSERT INTO incident_events VALUES(?,?,?,?,?)",
                (public_id("IEV"), binding[0], event_kind, canonical(event_detail), completed),
            )
        if clean_evidence:
            self._notification(
                str(binding[0]), "INCIDENT_RESOLVED", event_detail,
                idempotency=str(binding[0]) + ":RESOLVED:" + job_id,
                policy_key=str(incident[0]),
            )
        return clean_evidence

    def _persist_check(self, job: Mapping[str, Any], policy: Mapping[str, Any], result: Mapping[str, Any], incident_id: str | None) -> None:
        check_id = str(result.get("check_id") or public_id("CHK"))
        with self._db() as db:
            db.execute(
                "INSERT INTO checks VALUES(?,?,?,?,?,?,?,?)",
                (check_id, job["job_id"], job["policy_key"], incident_id,
                 str(result.get("detection_state", "CHECK_FAILED")),
                 str(result.get("reference_status", "UNKNOWN")), canonical(result), utc_now()),
            )

    def _fingerprint(self, policy: Mapping[str, Any], detection: Mapping[str, Any]) -> str:
        return digest({
            "source_id": policy["source_id"], "contract_id": policy["contract_id"],
            "contract_version": policy["contract_version"], "metric_id": policy["metric_id"],
            "business_window": policy["data_window"], "violation": detection["detection_state"],
        })

    def _upsert_incident(self, policy_key: str, policy: Mapping[str, Any], detection: Mapping[str, Any]) -> str:
        fingerprint = self._fingerprint(policy, detection)
        moment = utc_now()
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT incident_id,lifecycle_state,occurrences FROM incidents WHERE fingerprint=?", (fingerprint,)).fetchone()
            if row is None:
                incident_id = public_id("INC")
                db.execute(
                    "INSERT INTO incidents VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (incident_id, fingerprint, policy_key, policy["source_id"],
                     f"{policy['contract_id']}:{policy['contract_version']}", "OPEN", "NOT_RUN",
                     moment, moment, 1, canonical(detection), None, None),
                )
                event_kind = "INCIDENT_OPENED"
            else:
                incident_id = row[0]
                state = "REOPENED" if row[1] == "RESOLVED" else row[1]
                db.execute(
                    "UPDATE incidents SET lifecycle_state=?,last_detected_at=?,occurrences=?,current_result_json=? WHERE incident_id=?",
                    (state, moment, int(row[2]) + 1, canonical(detection), incident_id),
                )
                event_kind = "INCIDENT_REOPENED" if row[1] == "RESOLVED" else "INCIDENT_OCCURRENCE_DEDUPLICATED"
            event_id = public_id("IEV")
            db.execute("INSERT INTO incident_events VALUES(?,?,?,?,?)", (event_id, incident_id, event_kind, canonical({"detection_state": detection["detection_state"]}), moment))
        return incident_id

    def _transition_incident(self, incident_id: str, state: str, kind: str, detail: Mapping[str, Any]) -> None:
        if state not in INCIDENT_STATES:
            raise MonitoringError("INCIDENT_STATE_INVALID")
        with self._db() as db:
            if db.execute("SELECT 1 FROM incidents WHERE incident_id=?", (incident_id,)).fetchone() is None:
                raise MonitoringError("INCIDENT_NOT_FOUND")
            db.execute("UPDATE incidents SET lifecycle_state=? WHERE incident_id=?", (state, incident_id))
            db.execute("INSERT INTO incident_events VALUES(?,?,?,?,?)", (public_id("IEV"), incident_id, kind, canonical(detail), utc_now()))

    def _record_investigation(self, incident_id: str, investigation: Mapping[str, Any]) -> None:
        verdict = str(investigation.get("verification", {}).get("verdict", "INSUFFICIENT_EVIDENCE"))
        next_state = "AWAITING_REVIEW"
        with self._db() as db:
            db.execute(
                "UPDATE incidents SET causal_verdict=?,latest_investigation_json=?,lifecycle_state=? WHERE incident_id=?",
                (verdict, canonical(investigation), next_state, incident_id),
            )
            db.execute("INSERT INTO incident_events VALUES(?,?,?,?,?)", (public_id("IEV"), incident_id, "INVESTIGATION_COMPLETED", canonical({"verdict": verdict}), utc_now()))

    def acknowledge_incident(self, incident_id: str, note: str) -> dict[str, Any]:
        self._transition_incident(incident_id, "ACKNOWLEDGED", "INCIDENT_ACKNOWLEDGED", {"note": str(note)})
        return {"incident_id": incident_id, "lifecycle_state": "ACKNOWLEDGED"}

    def request_recheck(self, incident_id: str, *, worker_id: str = "INLINE_RECHECK") -> dict[str, Any]:
        with self._db() as db:
            row = db.execute("SELECT policy_key FROM incidents WHERE incident_id=?", (incident_id,)).fetchone()
        if row is None:
            raise MonitoringError("INCIDENT_NOT_FOUND")
        admitted = self.admit_job(row[0], trigger_type="RECHECK")
        requested = utc_now()
        with self._db() as db:
            existing = db.execute(
                "SELECT incident_id FROM recheck_requests WHERE job_id=?", (admitted["job_id"],),
            ).fetchone()
            if existing is not None and str(existing[0]) != incident_id:
                raise MonitoringError("RECHECK_JOB_INCIDENT_BINDING_CONFLICT")
            db.execute(
                "INSERT OR IGNORE INTO recheck_requests(job_id,incident_id,requested_at) VALUES(?,?,?)",
                (admitted["job_id"], incident_id, requested),
            )
            db.execute(
                "UPDATE incidents SET lifecycle_state='AWAITING_RECHECK' WHERE incident_id=?",
                (incident_id,),
            )
            db.execute(
                "INSERT INTO incident_events VALUES(?,?,?,?,?)",
                (public_id("IEV"), incident_id, "RECHECK_REQUESTED",
                 canonical({"job_id": admitted["job_id"]}), requested),
            )
        claimed = self.claim_job(admitted["job_id"], worker_id)
        if claimed is None:
            return {"incident_id": incident_id, "job_id": admitted["job_id"], "status": "QUEUED"}
        result = self.run_job(admitted["job_id"], worker_id=worker_id)
        with self._db() as db:
            completion = db.execute(
                "SELECT outcome FROM recheck_requests WHERE job_id=?", (admitted["job_id"],),
            ).fetchone()
        return {
            "incident_id": incident_id, "job_id": admitted["job_id"],
            "resolved": completion is not None and str(completion[0]) == "RESOLVED",
            "result": result,
        }

    def _notification(
        self, incident_id: str | None, event_type: str, evidence: Mapping[str, Any],
        *, idempotency: str, policy_key: str | None = None,
    ) -> None:
        if policy_key is None and incident_id is not None:
            with self._db() as db:
                row = db.execute("SELECT policy_key FROM incidents WHERE incident_id=?", (incident_id,)).fetchone()
            policy_key = None if row is None else str(row[0])
        if policy_key is not None and not bool(self._policy(policy_key).get("notifications_enabled")):
            return
        content = {
            "title": {
                "DISCREPANCY_DETECTED": "Phát hiện sai lệch dữ liệu",
                "INVESTIGATION_STARTED": "Đang điều tra nguyên nhân",
                "INVESTIGATION_COMPLETED": "Đã hoàn tất điều tra trong phạm vi kiểm tra",
                "REFERENCE_UNAVAILABLE": "Nguồn đối chiếu chưa sẵn sàng",
                "MONITORING_FAILURE": "Lượt kiểm tra không hoàn tất",
                "INCIDENT_RESOLVED": "Sự cố đã qua kiểm tra lại",
            }.get(event_type, "Cập nhật giám sát dữ liệu"),
            "incident_id": incident_id,
            "detection_state": evidence.get("detection_state"),
            "verdict": evidence.get("verification", {}).get("verdict") if isinstance(evidence.get("verification"), Mapping) else None,
            "next_action": "Mở chi tiết sự cố để xem phạm vi và bằng chứng.",
        }
        if incident_id is not None and event_type == "DISCREPANCY_DETECTED":
            with self._db() as db:
                previous = db.execute(
                    "SELECT created_at FROM notifications WHERE incident_id=? AND event_type=? ORDER BY created_at DESC LIMIT 1",
                    (incident_id, event_type),
                ).fetchone()
            if previous is not None and datetime.now(timezone.utc) - parse_utc(previous[0]) < timedelta(minutes=5):
                return
        try:
            with self._db() as db:
                db.execute(
                    "INSERT INTO notifications VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (public_id("NTF"), incident_id, public_id("NEV"), event_type, "IN_APP",
                     "LOCAL_AUTHORIZED_USERS", canonical(content), "PERSISTED", 0, None,
                     "UNREAD", idempotency, utc_now(), utc_now()),
                )
        except sqlite3.IntegrityError:
            return

    def notifications(self, *, unread_only: bool = False) -> list[dict[str, Any]]:
        clause = " WHERE read_state='UNREAD'" if unread_only else ""
        with self._db() as db:
            rows = db.execute("SELECT * FROM notifications" + clause + " ORDER BY created_at DESC").fetchall()
        return [{**dict(row), "content": json.loads(row["content_json"])} for row in rows]

    def mark_notification_read(self, notification_id: str) -> dict[str, Any]:
        with self._db() as db:
            changed = db.execute("UPDATE notifications SET read_state='READ' WHERE notification_id=?", (notification_id,)).rowcount
        if changed != 1:
            raise MonitoringError("NOTIFICATION_NOT_FOUND")
        return {"notification_id": notification_id, "read_state": "READ"}

    def register_report_dependency(self, document: Mapping[str, Any]) -> dict[str, Any]:
        """Register one bounded, typed downstream report dependency.

        Phase 09B activates only the PostgreSQL F01 row-deduplication
        comparison.  Other backends may be inventoried, but are never
        presented as measured impact without an executable comparison.
        """

        required = {
            "report_id", "version", "report_name", "source_id", "contract_key",
            "authorized_scope", "owner_status", "candidate_family",
            "typed_plan", "unit",
        }
        if not isinstance(document, Mapping) or set(document) != required:
            raise MonitoringError("REPORT_DEPENDENCY_FIELDS_INVALID")
        report_id = identifier(document["report_id"], "REPORT_ID")
        version = identifier(document["version"], "REPORT_VERSION")
        source_id = identifier(document["source_id"], "SOURCE_ID")
        contract_key = str(document["contract_key"])
        if ":" not in contract_key:
            raise MonitoringError("REPORT_CONTRACT_KEY_INVALID")
        contract_id, contract_version = contract_key.rsplit(":", 1)
        contracts = {
            f"{row['contract_id']}:{row['version']}": row
            for row in self.product.contracts()
        }
        sources = {row["source_id"]: row for row in self.product.sources()}
        if contract_key not in contracts or contracts[contract_key].get("source_id") != source_id:
            raise MonitoringError("REPORT_CONTRACT_BINDING_INVALID")
        source = sources.get(source_id)
        if source is None:
            raise MonitoringError("REPORT_SOURCE_NOT_FOUND")
        plan = document["typed_plan"]
        plan_fields = {
            "relation", "group_columns", "metrics", "counterfactual_operator",
            "dedup_key", "row_order_column",
        }
        if not isinstance(plan, Mapping) or set(plan) != plan_fields:
            raise MonitoringError("REPORT_TYPED_PLAN_FIELDS_INVALID")
        relation = identifier(plan["relation"], "REPORT_RELATION")
        if relation not in set(map(str, source.get("allowed_relations", []))):
            raise MonitoringError("REPORT_RELATION_NOT_AUTHORIZED")
        groups = plan["group_columns"]
        metrics = plan["metrics"]
        if not isinstance(groups, list) or not groups or not isinstance(metrics, list) or not metrics:
            raise MonitoringError("REPORT_PLAN_COLUMNS_REQUIRED")
        declared_columns = {
            str(column["name"])
            for table in (source.get("catalog") or {}).get("tables", [])
            if f"{table.get('schema')}.{table.get('table')}" == relation
            for column in table.get("columns", [])
        }
        requested_columns = {
            identifier(value, "REPORT_GROUP_COLUMN") for value in groups
        }
        requested_columns |= {
            identifier(plan["dedup_key"], "REPORT_DEDUP_KEY"),
            identifier(plan["row_order_column"], "REPORT_ROW_ORDER_COLUMN"),
        }
        aliases: set[str] = set()
        normalized_metrics: list[dict[str, str]] = []
        for metric in metrics:
            if not isinstance(metric, Mapping) or set(metric) != {"aggregate", "column", "alias"}:
                raise MonitoringError("REPORT_METRIC_FIELDS_INVALID")
            aggregate = str(metric["aggregate"]).upper()
            if aggregate not in {"COUNT", "SUM", "MIN", "MAX"}:
                raise MonitoringError("REPORT_AGGREGATE_UNSUPPORTED")
            column = str(metric["column"])
            if column != "*":
                column = identifier(column, "REPORT_METRIC_COLUMN")
                requested_columns.add(column)
            alias = identifier(metric["alias"], "REPORT_METRIC_ALIAS")
            if alias in aliases:
                raise MonitoringError("REPORT_METRIC_ALIAS_DUPLICATE")
            aliases.add(alias)
            normalized_metrics.append({"aggregate": aggregate, "column": column, "alias": alias})
        if not declared_columns or requested_columns - declared_columns:
            raise MonitoringError("REPORT_COLUMN_NOT_IN_CURRENT_CATALOG")
        if document["candidate_family"] != "F01" or plan["counterfactual_operator"] != "DEDUPLICATE_EVENT_KEY_FIRST_ROW":
            raise MonitoringError("REPORT_COUNTERFACTUAL_OPERATOR_NOT_SUPPORTED")
        normalized = {
            **dict(document),
            "report_id": report_id,
            "version": version,
            "source_id": source_id,
            "contract_id": contract_id,
            "contract_version": contract_version,
            "typed_plan": {**dict(plan), "metrics": normalized_metrics},
        }
        backend = str(source.get("backend_type"))
        status = "ACTIVE_SUPPORTED_POSTGRESQL" if backend == "POSTGRESQL" else "REGISTERED_NOT_SUPPORTED_BACKEND"
        normalized["configuration_commitment_sha256"] = commitment(normalized)
        report_key = report_id + ":" + version
        with self._db() as db:
            db.execute(
                "INSERT INTO report_dependencies VALUES(?,?,?,?)",
                (report_key, canonical(normalized), status, utc_now()),
            )
        return {
            "report_key": report_key,
            "status": status,
            "configuration_commitment_sha256": normalized["configuration_commitment_sha256"],
            "measured": False,
        }

    @staticmethod
    def _compile_report_statements(document: Mapping[str, Any]) -> tuple[str, str]:
        plan = document["typed_plan"]
        relation = identifier(plan["relation"], "REPORT_RELATION")
        groups = [identifier(value, "REPORT_GROUP_COLUMN") for value in plan["group_columns"]]
        metric_sql: list[str] = []
        for metric in plan["metrics"]:
            column = "*" if metric["column"] == "*" else "r." + identifier(metric["column"], "REPORT_METRIC_COLUMN")
            metric_sql.append(
                f"{metric['aggregate']}({column}) AS {identifier(metric['alias'], 'REPORT_METRIC_ALIAS')}"
            )
        projections = ["r." + value for value in groups] + metric_sql
        group_sql = ", ".join("r." + value for value in groups)
        baseline = (
            "SELECT " + ", ".join(projections) + f" FROM {relation} AS r "
            + "GROUP BY " + group_sql + " ORDER BY " + group_sql
        )
        dedup_key = identifier(plan["dedup_key"], "REPORT_DEDUP_KEY")
        row_order = identifier(plan["row_order_column"], "REPORT_ROW_ORDER_COLUMN")
        counterfactual = (
            "WITH ds_ranked AS (SELECT r.*, ROW_NUMBER() OVER (PARTITION BY r."
            + dedup_key + " ORDER BY r." + row_order + ") AS ds_rank FROM "
            + relation + " AS r) SELECT " + ", ".join(projections)
            + " FROM ds_ranked AS r WHERE r.ds_rank = 1 GROUP BY "
            + group_sql + " ORDER BY " + group_sql
        )
        return baseline, counterfactual

    def measure_incident_impact(self, incident_id: str) -> dict[str, Any]:
        with self._db() as db:
            incident = db.execute(
                "SELECT * FROM incidents WHERE incident_id=?", (incident_id,),
            ).fetchone()
            dependency_rows = db.execute(
                "SELECT report_key,document_json,status FROM report_dependencies ORDER BY report_key"
            ).fetchall()
        if incident is None:
            raise MonitoringError("INCIDENT_NOT_FOUND")
        current = json.loads(incident["current_result_json"])
        investigation = json.loads(incident["latest_investigation_json"]) if incident["latest_investigation_json"] else None
        selected = ((investigation or {}).get("verification") or {}).get("selected_candidate") or {}
        source_id = str(incident["source_id"])
        contract_key = str(incident["contract_key"])
        relevant = [
            (row[0], json.loads(row[1]), row[2]) for row in dependency_rows
            if json.loads(row[1]).get("source_id") == source_id
            and json.loads(row[1]).get("contract_key") == contract_key
        ]
        potential = [row[0] for row in relevant]
        measurements: list[dict[str, Any]] = []
        unknown: list[dict[str, str]] = []
        for report_key, document, status in relevant:
            if status != "ACTIVE_SUPPORTED_POSTGRESQL":
                unknown.append({"report_key": report_key, "reason": status})
                continue
            if selected.get("family") != document.get("candidate_family"):
                unknown.append({"report_key": report_key, "reason": "VERIFIED_CANDIDATE_FAMILY_NOT_BOUND_TO_REPORT_OPERATOR"})
                continue
            contract_id, contract_version = contract_key.rsplit(":", 1)
            run_id = "P09B-IMPACT-" + secrets.token_hex(10).upper()
            _profile, _config, adapter, authorization = self.product._execution_authorization(
                source_id, contract_id, contract_version, run_id,
            )
            before_count = int(adapter.accounting_snapshot()["actual_sql_statement_attempts"])
            baseline_sql, counterfactual_sql = self._compile_report_statements(document)
            baseline_plan, baseline_plan_sha = adapter.compile_plan(baseline_sql)
            counterfactual_plan, counterfactual_plan_sha = adapter.compile_plan(counterfactual_sql)
            with self.execution_context(job_id=None, run_id=run_id, stage="DOWNSTREAM_IMPACT", sql_budget=None):
                session = adapter.open_session()
                try:
                    baseline = adapter.execute_readonly(session, baseline_sql).document()
                    counterfactual = adapter.execute_readonly(session, counterfactual_sql).document()
                finally:
                    adapter.cleanup(session)
            after_count = int(adapter.accounting_snapshot()["actual_sql_statement_attempts"])
            difference = _difference(counterfactual, baseline)
            affected = difference["status"] != "MATCH"
            measurements.append({
                "report_key": report_key,
                "status": "MEASURED_AFFECTED" if affected else "NO_OBSERVED_IMPACT",
                "affected": affected,
                "snapshot_id": session.snapshot_id,
                "baseline": {
                    "document": baseline,
                    "compiled_sql_commitment_sha256": commitment(baseline_plan),
                    "adapter_plan_commitment_sha256": baseline_plan_sha,
                },
                "controlled_intervention": {
                    "operator": document["typed_plan"]["counterfactual_operator"],
                    "document": counterfactual,
                    "compiled_sql_commitment_sha256": commitment(counterfactual_plan),
                    "adapter_plan_commitment_sha256": counterfactual_plan_sha,
                },
                "group_metric_differences": difference,
                "same_pinned_transaction_snapshot": True,
                "source_write_attempts": 0,
                "actual_source_sql_attempts": after_count - before_count,
                "authorization": authorization,
            })
        if measurements and not unknown:
            status = "PASS_IN_SCOPE"
        elif measurements:
            status = "PARTIAL"
        else:
            status = "NOT_MEASURED"
        result = {
            "schema_version": "datasentinel-phase09b-impact-v1",
            "claim_status": "MEASURED",
            "measurement_id": public_id("IMPACT"),
            "incident_id": incident_id,
            "status": status,
            "incident_detection_state": current.get("detection_state"),
            "causal_verdict": incident["causal_verdict"],
            "verdict_used_as_impact_evidence": False,
            "potentially_affected_reports": potential,
            "measured_affected_reports": [row["report_key"] for row in measurements if row["affected"]],
            "no_observed_impact_reports": [row["report_key"] for row in measurements if not row["affected"]],
            "unknown_reports": unknown,
            "measurements": measurements,
            "scope": "REGISTERED_POSTGRESQL_TYPED_REPORT_QUERY_AND_F01_CONTROLLED_READ_ONLY_INTERVENTION",
            "limitations": [
                "EXPOSED_SYNTHETIC_DEVELOPMENT_SOURCE",
                "NOT_ACTUAL_BUSINESS_LOSS",
                "DUCKDB_AND_PARQUET_IMPACT_NOT_VALIDATED",
                "NO_EXTERNAL_DASHBOARD_LINEAGE_INFERENCE",
            ],
            "completed_at_utc": utc_now(),
        }
        with self._db() as db:
            db.execute(
                "INSERT INTO impact_measurements VALUES(?,?,?,?,?)",
                (result["measurement_id"], incident_id, status, canonical(result), result["completed_at_utc"]),
            )
        return result

    def report_dependencies(self) -> list[dict[str, Any]]:
        with self._db() as db:
            rows = db.execute("SELECT report_key,document_json,status,created_at FROM report_dependencies ORDER BY report_key").fetchall()
        return [{"report_key": row[0], "document": json.loads(row[1]), "status": row[2], "created_at": row[3]} for row in rows]

    def impact_measurements(self) -> list[dict[str, Any]]:
        with self._db() as db:
            rows = db.execute("SELECT result_json FROM impact_measurements ORDER BY created_at DESC").fetchall()
        return [json.loads(row[0]) for row in rows]

    def export_incident(self, incident_id: str) -> dict[str, Any]:
        """Return a public-safe evidence document for a registered incident."""

        with self._db() as db:
            incident = db.execute("SELECT * FROM incidents WHERE incident_id=?", (incident_id,)).fetchone()
            events = db.execute(
                "SELECT event_id,kind,detail_json,created_at FROM incident_events WHERE incident_id=? ORDER BY created_at",
                (incident_id,),
            ).fetchall()
            notifications = db.execute(
                "SELECT notification_id,event_type,channel,recipient_scope,content_json,delivery_state,read_state,created_at,delivered_at "
                "FROM notifications WHERE incident_id=? ORDER BY created_at", (incident_id,),
            ).fetchall()
            impacts = db.execute(
                "SELECT result_json FROM impact_measurements WHERE incident_id=? ORDER BY created_at", (incident_id,),
            ).fetchall()
        if incident is None:
            raise MonitoringError("INCIDENT_NOT_FOUND")
        return {
            "schema_version": "datasentinel-phase09b-sanitized-incident-export-v1",
            "claim_status": "MEASURED",
            "incident": {
                "incident_id": incident["incident_id"], "policy_key": incident["policy_key"],
                "source_id": incident["source_id"], "contract_key": incident["contract_key"],
                "lifecycle_state": incident["lifecycle_state"], "causal_verdict": incident["causal_verdict"],
                "first_detected_at": incident["first_detected_at"], "last_detected_at": incident["last_detected_at"],
                "occurrences": incident["occurrences"],
                "current_result": json.loads(incident["current_result_json"]),
                "latest_investigation": json.loads(incident["latest_investigation_json"]) if incident["latest_investigation_json"] else None,
                "resolution": json.loads(incident["resolution_json"]) if incident["resolution_json"] else None,
            },
            "events": [{**dict(row), "detail": json.loads(row["detail_json"])} for row in events],
            "notifications": [{**dict(row), "content": json.loads(row["content_json"])} for row in notifications],
            "impact_measurements": [json.loads(row[0]) for row in impacts],
            "content_controls": {
                "credentials_included": False, "signing_keys_included": False,
                "private_labels_included": False, "hidden_gold_included": False,
                "raw_restricted_data_included": False,
            },
            "exported_at_utc": utc_now(),
        }

    def backup_document(self) -> dict[str, Any]:
        """Export bounded product state without credential values or source data."""

        product_tables = ("sources", "contracts", "investigations", "audit_events")
        monitoring_tables = (
            "source_adapter_registrations", "reference_policies", "monitoring_policies", "jobs", "checks", "incidents",
            "incident_events", "notifications", "dispatch_ledger", "report_dependencies",
            "impact_measurements", "recheck_requests",
        )

        def rows(connection: sqlite3.Connection, table: str) -> list[dict[str, Any]]:
            return [dict(row) for row in connection.execute("SELECT * FROM " + table)]

        with self.product._db() as product_db, self._db() as monitoring_db:
            payload = {
                "product": {table: rows(product_db, table) for table in product_tables},
                "monitoring": {table: rows(monitoring_db, table) for table in monitoring_tables},
            }
        document = {
            "schema_version": "datasentinel-phase09c-backup-v1",
            "claim_status": "MEASURED",
            "created_at_utc": utc_now(),
            "payload": payload,
            "content_controls": {
                "credential_values_included": False, "signing_keys_included": False,
                "business_database_rows_included": False, "private_labels_included": False,
            },
        }
        document["payload_commitment_sha256"] = digest(payload)
        return document

    def restore_backup_document(self, document: Mapping[str, Any]) -> dict[str, Any]:
        """Restore into an empty explicit target, pausing all monitoring policies."""

        if document.get("schema_version") != "datasentinel-phase09c-backup-v1":
            raise MonitoringError("BACKUP_SCHEMA_UNSUPPORTED")
        payload = document.get("payload")
        if not isinstance(payload, Mapping) or digest(payload) != document.get("payload_commitment_sha256"):
            raise MonitoringError("BACKUP_CONTENT_COMMITMENT_INVALID")
        with self.product._db() as product_db, self._db() as monitoring_db:
            if product_db.execute("SELECT COUNT(*) FROM sources").fetchone()[0] or monitoring_db.execute("SELECT COUNT(*) FROM monitoring_policies").fetchone()[0]:
                raise MonitoringError("RESTORE_TARGET_MUST_BE_EMPTY")

            def insert_rows(connection: sqlite3.Connection, table: str, values: Sequence[Mapping[str, Any]]) -> None:
                columns = [row[1] for row in connection.execute("PRAGMA table_info(" + table + ")")]
                placeholders = ",".join("?" for _ in columns)
                for value in values:
                    if set(value) != set(columns):
                        raise MonitoringError("BACKUP_TABLE_SHAPE_INVALID:" + table)
                    connection.execute(
                        "INSERT INTO " + table + "(" + ",".join(columns) + ") VALUES(" + placeholders + ")",
                        tuple(value[column] for column in columns),
                    )

            product_payload = payload.get("product", {})
            monitoring_payload = payload.get("monitoring", {})
            for table in ("sources", "contracts", "investigations", "audit_events"):
                insert_rows(product_db, table, product_payload.get(table, []))
            for table in (
                "reference_policies", "jobs", "checks", "incidents", "incident_events",
                "notifications", "dispatch_ledger", "report_dependencies", "impact_measurements",
                "recheck_requests",
            ):
                insert_rows(monitoring_db, table, monitoring_payload.get(table, []))
            policy_rows = []
            for value in monitoring_payload.get("monitoring_policies", []):
                restored = dict(value)
                config = json.loads(restored["document_json"])
                config["enabled"] = False
                config["status"] = "PAUSED_AFTER_RESTORE"
                restored.update({
                    "enabled": 0, "document_json": canonical(config), "next_run_utc": None,
                    "updated_at": utc_now(),
                })
                policy_rows.append(restored)
            insert_rows(monitoring_db, "monitoring_policies", policy_rows)
            monitoring_db.execute(
                "UPDATE jobs SET status='ABANDONED_RECONCILIATION_REQUIRED',error_code='RESTORED_NONTERMINAL_JOB',updated_at=? "
                "WHERE status IN ('QUEUED','RUNNING')", (utc_now(),),
            )
        safety: list[dict[str, Any]] = []
        for source in self.product.sources():
            source_id = str(source["source_id"])
            if source_id not in self.product.adapters:
                safety.append({"source_id": source_id, "status": "BLOCKED_ADAPTER_NOT_PROVISIONED"})
                continue
            try:
                safety.append(self.evaluate_source_safety(source_id))
            except Exception as exc:
                safety.append({"source_id": source_id, "status": "FAIL_SAFETY", "reason": type(exc).__name__})
        return {
            "status": "RESTORED_MONITORING_PAUSED",
            "payload_commitment_sha256": document["payload_commitment_sha256"],
            "source_safety_revalidation": safety,
            "monitoring_automatically_resumed": False,
        }

    def worker_cycle(self, worker_id: str, *, at_utc: str | None = None) -> dict[str, Any]:
        # Source enrollment occurs in the application process while execution
        # is deliberately isolated in a worker process.  Refresh only
        # commitment-bound local registrations before admitting/claiming work.
        self._rehydrate_registered_adapters()
        self._attach_dispatch_observers()
        # A predecessor may have died after claiming a job.  Reconcile expired
        # leases on every cycle so one stale RUNNING row cannot block the
        # single-worker queue indefinitely.  Unknown execution is abandoned,
        # never silently retried.
        recovered = self.recover_expired_jobs(at_utc=at_utc)
        admitted = self.schedule_due(at_utc=at_utc)
        claimed = self.claim_next_job(worker_id)
        if claimed is None:
            return {"recovered_expired": recovered, "admitted": admitted, "executed": None}
        return {
            "recovered_expired": recovered, "admitted": admitted,
            "executed": self.run_job(claimed["job_id"], worker_id=worker_id),
            "job_id": claimed["job_id"],
        }

    def recover_expired_jobs(self, *, at_utc: str | None = None) -> list[str]:
        moment = parse_utc(at_utc or utc_now()).isoformat()
        with self._db() as db:
            rows = db.execute("SELECT job_id FROM jobs WHERE status='RUNNING' AND lease_expires_at<?", (moment,)).fetchall()
            ids = [row[0] for row in rows]
            for job_id in ids:
                db.execute(
                    "UPDATE jobs SET status='ABANDONED_RECONCILIATION_REQUIRED',error_code='EXPIRED_LEASE_UNKNOWN_EXECUTION',updated_at=? WHERE job_id=?",
                    (utc_now(), job_id),
                )
        return ids

    def register_worker(self, worker_id: str, *, pid: int | None = None) -> None:
        moment = utc_now()
        with self._db() as db:
            db.execute("INSERT OR REPLACE INTO worker_state VALUES(?,?,?,?,?,?)", (worker_id, "RUNNING", pid, moment, moment, None))

    def heartbeat_worker(self, worker_id: str) -> None:
        with self._db() as db:
            db.execute("UPDATE worker_state SET state='RUNNING',heartbeat_at=? WHERE worker_id=?", (utc_now(), worker_id))

    def stop_worker(self, worker_id: str) -> None:
        with self._db() as db:
            db.execute("UPDATE worker_state SET state='STOPPED',stopped_at=?,heartbeat_at=? WHERE worker_id=?", (utc_now(), utc_now(), worker_id))

    def dashboard(self) -> dict[str, Any]:
        base = self.product.dashboard()
        with self._db() as db:
            policy_count = db.execute("SELECT COUNT(*) FROM monitoring_policies WHERE enabled=1").fetchone()[0]
            open_count = db.execute("SELECT COUNT(*) FROM incidents WHERE lifecycle_state!='RESOLVED'").fetchone()[0]
            resolved_count = db.execute("SELECT COUNT(*) FROM incidents WHERE lifecycle_state='RESOLVED'").fetchone()[0]
            verified_count = db.execute("SELECT COUNT(*) FROM incidents WHERE causal_verdict='VERIFIED_IN_SCOPE'").fetchone()[0]
            unread_count = db.execute("SELECT COUNT(*) FROM notifications WHERE read_state='UNREAD'").fetchone()[0]
            check_count = db.execute("SELECT COUNT(*) FROM checks").fetchone()[0]
            next_run = db.execute("SELECT MIN(next_run_utc) FROM monitoring_policies WHERE enabled=1").fetchone()[0]
            workers = [dict(row) for row in db.execute("SELECT * FROM worker_state ORDER BY started_at DESC LIMIT 5")]
        return {
            **base,
            "monitoring": {
                "active_policies": policy_count, "total_checks": check_count,
                "open_incidents": open_count, "resolved_incidents": resolved_count,
                "verified_cause_incidents": verified_count, "unread_notifications": unread_count,
                "next_scheduled_execution_utc": next_run, "workers": workers,
            },
        }

    def incidents(self) -> list[dict[str, Any]]:
        with self._db() as db:
            rows = db.execute("SELECT * FROM incidents ORDER BY last_detected_at DESC").fetchall()
        result: list[dict[str, Any]] = []
        for row in rows:
            current = json.loads(row["current_result_json"])
            policy = self._policy(row["policy_key"])
            metric = str(policy.get("metric_id") or "chỉ số dữ liệu")
            state = str(current.get("detection_state", ""))
            title = (
                "Sai lệch " + metric if self._is_discrepant(state)
                else "Chưa thể kiểm tra " + metric if state in {"INVALID_COMPARISON", "INSUFFICIENT_EVIDENCE", "CHECK_TIMED_OUT"}
                else "Cập nhật " + metric
            )
            result.append({**dict(row), "title": title, "current_result": current})
        return result

    def policies(self) -> list[dict[str, Any]]:
        with self._db() as db:
            rows = db.execute("SELECT policy_key,enabled,document_json,next_run_utc,updated_at FROM monitoring_policies ORDER BY updated_at DESC").fetchall()
        return [{
            "policy_key": row[0], "enabled": bool(row[1]), "document": json.loads(row[2]),
            "next_run_utc": row[3], "updated_at": row[4],
        } for row in rows]

    def references(self) -> list[dict[str, Any]]:
        with self._db() as db:
            rows = db.execute("SELECT reference_key,source_id,contract_id,contract_version,type,status,commitment,created_at FROM reference_policies ORDER BY created_at DESC").fetchall()
        return [dict(row) for row in rows]

    def checks(self) -> list[dict[str, Any]]:
        with self._db() as db:
            rows = db.execute("SELECT * FROM checks ORDER BY created_at DESC LIMIT 200").fetchall()
        return [{**dict(row), "result": json.loads(row["result_json"])} for row in rows]

    def jobs(self) -> list[dict[str, Any]]:
        with self._db() as db:
            return [dict(row) for row in db.execute("SELECT * FROM jobs ORDER BY created_at DESC")]

    def accounting(self) -> dict[str, Any]:
        with self._db() as db:
            row = db.execute(
                "SELECT COUNT(*),SUM(CASE WHEN reservation_state='RECONCILED_CONSUMED' THEN 1 ELSE 0 END),"
                "SUM(CASE WHEN reservation_state='RESERVED_PRE_DISPATCH' THEN 1 ELSE 0 END) FROM dispatch_ledger"
            ).fetchone()
            by_source = {item[0]: item[1] for item in db.execute("SELECT source_id,COUNT(*) FROM dispatch_ledger GROUP BY source_id")}
            job_bound = db.execute("SELECT COUNT(*) FROM dispatch_ledger WHERE job_id IS NOT NULL").fetchone()[0]
            job_unreconciled = db.execute(
                "SELECT COUNT(*) FROM dispatch_ledger WHERE job_id IS NOT NULL AND reservation_state='RESERVED_PRE_DISPATCH'"
            ).fetchone()[0]
        return {
            "per_dispatch_reservations": int(row[0] or 0),
            "reconciled_consumed": int(row[1] or 0),
            "unreconciled_conservative": int(row[2] or 0),
            "job_bound_reservations": int(job_bound or 0),
            "job_bound_unreconciled": int(job_unreconciled or 0),
            "unscoped_or_non_job_reservations": int(row[0] or 0) - int(job_bound or 0),
            "by_source": by_source,
            "coverage": "ADAPTER_BOUNDARY_PRE_DISPATCH_HOOK;PRODUCT_STATE_SQL_SEPARATE_NOT_SOURCE_SQL",
            "physical_exactly_once_claim": False,
        }
