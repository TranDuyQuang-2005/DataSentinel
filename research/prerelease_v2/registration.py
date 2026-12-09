"""Strict local registration and live-scan primitives for pre-release v2.

Only an allowlisted local JSON file may carry registered SELECT text and a
broker-private credential reference.  Public/API registration requests carry
one opaque registration identifier and can never supply SQL or credentials.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from hashlib import sha256
import hmac
import json
from pathlib import Path
import re
from typing import Any, Callable, Mapping, Sequence

import sqlglot
from sqlglot import exp

from .typed_detection import (
    DetectionResult,
    DetectionState,
    canonical_bytes,
    classify_detection,
    cohort_digest,
    digest,
    document_digest,
    validate_result_document,
    VerifiedExceptionBinding,
)


IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")
HANDLE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
REFERENCE_ISSUER = "DATASENTINEL_LOCAL_REFERENCE_AUTHORITY"
EXCEPTION_ISSUER = "DATASENTINEL_LOCAL_EXCEPTION_AUTHORITY"
FORBIDDEN_LOCAL_KEYS = {
    "password", "dsn", "connection_string", "credential", "secret",
    "private_label", "gold_label", "reference_sql", "correct_sql",
}
UNSAFE_FUNCTIONS = {
    "dblink", "lo_export", "lo_import", "pg_ls_dir", "pg_read_binary_file",
    "pg_read_file", "pg_sleep", "pg_terminate_backend", "set_config",
}


class RegistrationError(ValueError):
    pass


class CatalogValidationError(RegistrationError):
    pass


class PlanValidationError(RegistrationError):
    pass


class ReferenceValidationError(RegistrationError):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class ExceptionValidationError(RegistrationError):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _handle(value: Any, field: str) -> str:
    text = str(value or "")
    if not HANDLE.fullmatch(text):
        raise RegistrationError(field + ":HANDLE_INVALID")
    return text


def _identifier(value: Any, field: str) -> str:
    text = str(value or "")
    if not IDENTIFIER.fullmatch(text):
        raise RegistrationError(field + ":IDENTIFIER_INVALID")
    return text


def _utc(value: Any, field: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError as exc:
        raise ReferenceValidationError(field + ":UTC_TIMESTAMP_INVALID") from exc
    if parsed.tzinfo is None:
        raise ReferenceValidationError(field + ":UTC_TIMESTAMP_INVALID")
    return parsed.astimezone(timezone.utc)


def _walk_forbidden(value: Any, prefix: str = "") -> list[str]:
    found: list[str] = []
    if isinstance(value, Mapping):
        for key, child in value.items():
            name = str(key).lower()
            path = f"{prefix}.{name}" if prefix else name
            if name in FORBIDDEN_LOCAL_KEYS:
                found.append(path)
            found.extend(_walk_forbidden(child, path))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            found.extend(_walk_forbidden(child, f"{prefix}[{index}]"))
    return found


@dataclass(frozen=True)
class ConnectorRegistration:
    connector_id: str
    source_type: str
    schema: str
    credential_ref: str
    read_only: bool

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "ConnectorRegistration":
        required = {"connector_id", "source_type", "schema", "credential_ref", "read_only"}
        if not isinstance(value, Mapping) or set(value) != required:
            raise RegistrationError("CONNECTOR_FIELDS_INVALID")
        source_type = str(value["source_type"])
        if source_type not in {"SYNTHETIC_LOCAL", "AUTHORIZED_LOCAL"}:
            raise RegistrationError("CONNECTOR_SOURCE_TYPE_INVALID")
        if value["read_only"] is not True:
            raise RegistrationError("CONNECTOR_MUST_BE_READ_ONLY")
        return cls(
            _handle(value["connector_id"], "connector_id"), source_type,
            _identifier(value["schema"], "schema"),
            _handle(value["credential_ref"], "credential_ref"), True,
        )

    def public_dict(self) -> dict[str, Any]:
        return {
            "connector_id": self.connector_id,
            "source_type": self.source_type,
            "schema": self.schema,
            "read_only": self.read_only,
            "credentials_exposed": False,
        }


@dataclass(frozen=True)
class ContractDefinition:
    contract_id: str
    version: str
    connector_id: str
    target_metric_id: str
    protected_metric_ids: tuple[str, ...]
    result_key_columns: tuple[str, ...]
    metrics: tuple[dict[str, Any], ...]
    observed_plan_id: str
    reference_plan_id: str
    report_plan_ids: tuple[str, ...]
    commitment_sha256: str

    def detection_contract(self) -> dict[str, Any]:
        return {
            "contract_id": self.contract_id,
            "contract_version": self.version,
            "target_metric_id": self.target_metric_id,
            "protected_metric_ids": list(self.protected_metric_ids),
            "result_key_columns": list(self.result_key_columns),
            "metrics": [dict(row) for row in self.metrics],
        }


@dataclass(frozen=True)
class SelectPlan:
    plan_id: str
    role: str
    connector_id: str
    contract_id: str
    contract_version: str
    statement: str
    query_digest: str
    result_columns: tuple[str, ...]
    max_rows: int
    timeout_ms: int
    tables: tuple[str, ...]


@dataclass(frozen=True)
class LiveScanResult:
    scan_id: str
    incident_id: str
    registration_commitment_sha256: str
    connector_id: str
    contract_id: str
    contract_version: str
    observed_plan_id: str
    source_snapshot_id: str
    observation_receipt_id: str
    detection: DetectionResult

    def public_dict(self) -> dict[str, Any]:
        value = asdict(self)
        value["detection"] = self.detection.public_dict()
        return value


def validate_public_registration_request(value: Mapping[str, Any]) -> str:
    """Accept only an opaque local-registration handle from an API caller."""

    if not isinstance(value, Mapping) or set(value) != {"registration_id"}:
        raise RegistrationError("PUBLIC_REGISTRATION_REQUEST_FIELDS_INVALID")
    return _handle(value["registration_id"], "registration_id")


def load_allowlisted_registration(path: str | Path, allowlisted_root: str | Path) -> dict[str, Any]:
    root = Path(allowlisted_root).resolve()
    candidate = Path(path).resolve()
    if root != candidate.parent and root not in candidate.parents:
        raise RegistrationError("REGISTRATION_PATH_OUTSIDE_ALLOWLIST")
    if candidate.suffix.lower() != ".json" or candidate.is_symlink() or not candidate.is_file():
        raise RegistrationError("REGISTRATION_FILE_INVALID")
    if candidate.stat().st_size > 1024 * 1024:
        raise RegistrationError("REGISTRATION_FILE_TOO_LARGE")
    try:
        value = json.loads(candidate.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RegistrationError("REGISTRATION_JSON_INVALID") from exc
    if not isinstance(value, dict):
        raise RegistrationError("REGISTRATION_ROOT_OBJECT_REQUIRED")
    bad = _walk_forbidden(value)
    if bad:
        raise RegistrationError("REGISTRATION_SECRET_OR_GOLD_FIELD:" + ",".join(sorted(bad)))
    return value


def validate_catalog(
    connector: ConnectorRegistration,
    expected: Mapping[str, Any],
    observed: Mapping[str, Any],
) -> dict[str, Any]:
    """Validate table, column type, key and bounded-cardinality expectations."""

    if not isinstance(expected, Mapping) or set(expected) != {"schema", "tables"}:
        raise CatalogValidationError("CATALOG_EXPECTATION_FIELDS_INVALID")
    if not isinstance(observed, Mapping) or set(observed) != {"schema", "tables"}:
        raise CatalogValidationError("CATALOG_OBSERVATION_FIELDS_INVALID")
    if expected["schema"] != connector.schema or observed["schema"] != connector.schema:
        raise CatalogValidationError("CATALOG_SCHEMA_MISMATCH")
    expected_tables = expected["tables"]
    observed_tables = observed["tables"]
    if not isinstance(expected_tables, Mapping) or not isinstance(observed_tables, Mapping):
        raise CatalogValidationError("CATALOG_TABLES_INVALID")
    validated: dict[str, Any] = {}
    for raw_name, spec in expected_tables.items():
        name = _identifier(raw_name, "table")
        if not isinstance(spec, Mapping) or set(spec) != {
            "columns", "key_columns", "cardinality"
        }:
            raise CatalogValidationError("CATALOG_TABLE_EXPECTATION_INVALID:" + name)
        actual = observed_tables.get(name)
        if not isinstance(actual, Mapping) or set(actual) != {
            "columns", "key_columns", "row_count"
        }:
            raise CatalogValidationError("CATALOG_TABLE_MISSING:" + name)
        expected_columns = spec["columns"]
        actual_columns = actual["columns"]
        if not isinstance(expected_columns, Mapping) or not isinstance(actual_columns, Mapping):
            raise CatalogValidationError("CATALOG_COLUMNS_INVALID:" + name)
        for raw_column, raw_type in expected_columns.items():
            column = _identifier(raw_column, "column")
            if str(actual_columns.get(column, "")).lower() != str(raw_type).lower():
                raise CatalogValidationError(f"CATALOG_COLUMN_TYPE_MISMATCH:{name}.{column}")
        expected_keys = tuple(map(str, spec["key_columns"]))
        actual_keys = tuple(map(str, actual["key_columns"]))
        if not expected_keys or expected_keys != actual_keys:
            raise CatalogValidationError("CATALOG_KEY_MISMATCH:" + name)
        bounds = spec["cardinality"]
        if not isinstance(bounds, Mapping) or set(bounds) != {"min", "max"}:
            raise CatalogValidationError("CATALOG_CARDINALITY_INVALID:" + name)
        count = actual["row_count"]
        if not isinstance(count, int) or isinstance(count, bool) or not (
            int(bounds["min"]) <= count <= int(bounds["max"])
        ):
            raise CatalogValidationError("CATALOG_CARDINALITY_OUT_OF_RANGE:" + name)
        validated[name] = {
            "columns": dict(actual_columns), "key_columns": list(actual_keys),
            "row_count": count,
        }
    return {
        "connector_id": connector.connector_id,
        "schema": connector.schema,
        "tables": validated,
        "catalog_commitment_sha256": digest(validated),
    }


def validate_contract_definition(
    value: Mapping[str, Any], connector: ConnectorRegistration,
) -> ContractDefinition:
    required = {
        "contract_id", "version", "connector_id", "target_metric_id",
        "protected_metric_ids", "result_key_columns", "metrics",
        "observed_plan_id", "reference_plan_id", "report_plan_ids",
    }
    if not isinstance(value, Mapping) or set(value) != required:
        raise RegistrationError("CONTRACT_DEFINITION_FIELDS_INVALID")
    if value["connector_id"] != connector.connector_id:
        raise RegistrationError("CONTRACT_CONNECTOR_MISMATCH")
    metrics = value["metrics"]
    if not isinstance(metrics, list) or not metrics:
        raise RegistrationError("CONTRACT_METRICS_REQUIRED")
    normalized_metrics: list[dict[str, Any]] = []
    metric_ids: set[str] = set()
    result_columns: set[str] = set()
    for row in metrics:
        if not isinstance(row, Mapping) or set(row) - {
            "metric_id", "result_column", "unit", "comparison"
        } or not {"metric_id", "result_column", "unit"} <= set(row):
            raise RegistrationError("CONTRACT_METRIC_FIELDS_INVALID")
        metric_id = _handle(row["metric_id"], "metric_id")
        result_column = _identifier(row["result_column"], "result_column")
        if metric_id in metric_ids or result_column in result_columns:
            raise RegistrationError("CONTRACT_METRIC_DUPLICATE")
        metric_ids.add(metric_id)
        result_columns.add(result_column)
        normalized_metrics.append({
            "metric_id": metric_id, "result_column": result_column,
            "unit": str(row["unit"]), "comparison": dict(row.get("comparison", {})),
        })
    target = _handle(value["target_metric_id"], "target_metric_id")
    protected = tuple(map(str, value["protected_metric_ids"]))
    if target not in metric_ids or target in protected or not set(protected) <= metric_ids:
        raise RegistrationError("CONTRACT_METRIC_ROLE_INVALID")
    keys = tuple(_identifier(item, "result_key_column") for item in value["result_key_columns"])
    if not keys or len(keys) != len(set(keys)) or set(keys) & result_columns:
        raise RegistrationError("CONTRACT_RESULT_KEY_COLUMNS_INVALID")
    normalized = {
        "contract_id": _handle(value["contract_id"], "contract_id"),
        "version": _handle(value["version"], "version"),
        "connector_id": connector.connector_id,
        "target_metric_id": target,
        "protected_metric_ids": list(protected),
        "result_key_columns": list(keys),
        "metrics": normalized_metrics,
        "observed_plan_id": _handle(value["observed_plan_id"], "observed_plan_id"),
        "reference_plan_id": _handle(value["reference_plan_id"], "reference_plan_id"),
        "report_plan_ids": [
            _handle(item, "report_plan_id") for item in value["report_plan_ids"]
        ],
    }
    return ContractDefinition(
        normalized["contract_id"], normalized["version"], connector.connector_id,
        target, protected, keys, tuple(normalized_metrics),
        normalized["observed_plan_id"], normalized["reference_plan_id"],
        tuple(normalized["report_plan_ids"]), digest(normalized),
    )


def _normalized_select(statement: str) -> exp.Select:
    try:
        parsed = sqlglot.parse(statement, read="postgres")
    except Exception as exc:
        raise PlanValidationError("REGISTERED_SELECT_PARSE_ERROR") from exc
    if len(parsed) != 1 or not isinstance(parsed[0], exp.Select):
        raise PlanValidationError("EXACTLY_ONE_PLAIN_SELECT_REQUIRED")
    tree = parsed[0]
    if tree.args.get("into") is not None or tree.find(exp.Lock) is not None:
        raise PlanValidationError("SELECT_SIDE_EFFECT_OR_LOCK_UNSUPPORTED")
    if tree.find(exp.Subquery) is not None or tree.args.get("with") is not None:
        raise PlanValidationError("SELECT_SUBQUERY_OR_CTE_UNSUPPORTED")
    for projection in tree.expressions:
        if isinstance(projection, exp.Star) or (
            isinstance(projection, exp.Column) and isinstance(projection.this, exp.Star)
        ):
            raise PlanValidationError("SELECT_STAR_UNSUPPORTED")
    for function in tree.find_all(exp.Func):
        names: set[str] = set()
        try:
            names.add(str(function.sql_name()).lower())
        except Exception:
            pass
        # sqlglot represents PostgreSQL extension functions such as pg_sleep as
        # Anonymous: sql_name() is then only the node type, while ``name`` (or
        # ``this`` on older releases) carries the callable identifier.  Check
        # all representations so a parser-version detail cannot bypass the
        # denylist.
        names.add(str(getattr(function, "name", "")).lower())
        names.add(str(getattr(function, "this", "")).lower())
        denied = sorted(names.intersection(UNSAFE_FUNCTIONS))
        if denied:
            raise PlanValidationError("UNSAFE_FUNCTION:" + denied[0])
    return tree


def validate_select_plan(
    value: Mapping[str, Any], connector: ConnectorRegistration,
    contract: ContractDefinition, catalog: Mapping[str, Any],
) -> SelectPlan:
    required = {
        "plan_id", "role", "connector_id", "contract_id", "contract_version",
        "statement", "result_columns", "max_rows", "timeout_ms",
    }
    if not isinstance(value, Mapping) or set(value) != required:
        raise PlanValidationError("SELECT_PLAN_FIELDS_INVALID")
    if (
        value["connector_id"] != connector.connector_id
        or value["contract_id"] != contract.contract_id
        or value["contract_version"] != contract.version
    ):
        raise PlanValidationError("SELECT_PLAN_BINDING_MISMATCH")
    role = str(value["role"])
    if role not in {
        "OBSERVED", "REFERENCE", "REPORT_BASELINE", "REPORT_COUNTERFACTUAL"
    }:
        raise PlanValidationError("SELECT_PLAN_ROLE_INVALID")
    max_rows = value["max_rows"]
    timeout_ms = value["timeout_ms"]
    if (
        not isinstance(max_rows, int) or isinstance(max_rows, bool) or not 1 <= max_rows <= 1000
        or not isinstance(timeout_ms, int) or isinstance(timeout_ms, bool)
        or not 50 <= timeout_ms <= 10000
    ):
        raise PlanValidationError("SELECT_PLAN_RESOURCE_CAP_INVALID")
    statement = str(value["statement"])
    tree = _normalized_select(statement)
    catalog_tables = catalog.get("tables", {})
    if not isinstance(catalog_tables, Mapping):
        raise PlanValidationError("VALIDATED_CATALOG_REQUIRED")
    aliases: dict[str, str] = {}
    tables: list[str] = []
    for table in tree.find_all(exp.Table):
        name = _identifier(table.name, "sql_table")
        schema = str(table.db or "")
        if schema != connector.schema or name not in catalog_tables:
            raise PlanValidationError("SELECT_TABLE_OUTSIDE_REGISTERED_CATALOG")
        aliases[str(table.alias_or_name)] = name
        tables.append(name)
    if not tables:
        raise PlanValidationError("SELECT_TABLE_REQUIRED")
    projection_aliases = {
        str(item.alias_or_name) for item in tree.expressions if item.alias_or_name
    }
    for column in tree.find_all(exp.Column):
        if isinstance(column.this, exp.Star):
            continue
        name = _identifier(column.name, "sql_column")
        qualifier = str(column.table or "")
        if qualifier:
            table_name = aliases.get(qualifier)
            if table_name is None or name not in catalog_tables[table_name]["columns"]:
                raise PlanValidationError("SELECT_COLUMN_OUTSIDE_REGISTERED_CATALOG")
        else:
            matches = [
                table_name for table_name in set(tables)
                if name in catalog_tables[table_name]["columns"]
            ]
            if not matches and name not in projection_aliases:
                raise PlanValidationError("SELECT_COLUMN_OUTSIDE_REGISTERED_CATALOG")
            if len(matches) > 1:
                raise PlanValidationError("SELECT_COLUMN_AMBIGUOUS")
    declared_columns = tuple(map(str, value["result_columns"]))
    projected = tuple(str(item.alias_or_name) for item in tree.expressions)
    if (
        not declared_columns or len(declared_columns) != len(set(declared_columns))
        or declared_columns != projected
    ):
        raise PlanValidationError("SELECT_RESULT_SCHEMA_MISMATCH")
    normalized = tree.sql(dialect="postgres", normalize=True, pretty=False)
    return SelectPlan(
        _handle(value["plan_id"], "plan_id"), role, connector.connector_id,
        contract.contract_id, contract.version, normalized,
        sha256(normalized.encode("utf-8")).hexdigest(), declared_columns,
        max_rows, timeout_ms, tuple(sorted(set(tables))),
    )


def approve_reference(
    value: Mapping[str, Any], authority_key: bytes,
) -> dict[str, Any]:
    """Create a server approval over an authorized reference record."""

    required = {
        "reference_id", "issuer", "authorization_id", "connector_id",
        "snapshot_id", "contract_id", "contract_version", "plan_id",
        "issued_at_utc", "expires_at_utc", "reference_document",
    }
    if not isinstance(value, Mapping) or set(value) != required:
        raise ReferenceValidationError("REFERENCE_FIELDS_INVALID")
    if not isinstance(authority_key, bytes) or len(authority_key) < 32:
        raise ReferenceValidationError("REFERENCE_AUTHORITY_KEY_INVALID")
    if value["issuer"] != REFERENCE_ISSUER:
        raise ReferenceValidationError("REFERENCE_ISSUER_INVALID")
    document = validate_result_document(value["reference_document"])
    body = {
        **dict(value), "reference_document": document,
        "content_commitment_sha256": document_digest(document),
    }
    for field in (
        "reference_id", "authorization_id", "connector_id", "snapshot_id",
        "contract_id", "contract_version", "plan_id",
    ):
        _handle(body[field], field)
    issued = _utc(body["issued_at_utc"], "issued_at_utc")
    expires = _utc(body["expires_at_utc"], "expires_at_utc")
    if expires <= issued:
        raise ReferenceValidationError("REFERENCE_VALIDITY_WINDOW_INVALID")
    body["approval_hmac_sha256"] = hmac.new(
        authority_key, canonical_bytes(body), sha256,
    ).hexdigest()
    return body


def validate_reference_record(
    value: Mapping[str, Any], authority_key: bytes,
    expected_binding: Mapping[str, str], *, now: datetime,
) -> dict[str, Any]:
    required = {
        "reference_id", "issuer", "authorization_id", "connector_id",
        "snapshot_id", "contract_id", "contract_version", "plan_id",
        "issued_at_utc", "expires_at_utc", "reference_document",
        "content_commitment_sha256", "approval_hmac_sha256",
    }
    if not isinstance(value, Mapping) or set(value) != required:
        raise ReferenceValidationError("REFERENCE_FIELDS_INVALID")
    if not isinstance(authority_key, bytes) or len(authority_key) < 32:
        raise ReferenceValidationError("REFERENCE_AUTHORITY_KEY_INVALID")
    unsigned = dict(value)
    signature = str(unsigned.pop("approval_hmac_sha256"))
    expected_signature = hmac.new(authority_key, canonical_bytes(unsigned), sha256).hexdigest()
    if not hmac.compare_digest(signature, expected_signature):
        raise ReferenceValidationError("REFERENCE_APPROVAL_HMAC_INVALID")
    if value["issuer"] != REFERENCE_ISSUER:
        raise ReferenceValidationError("REFERENCE_ISSUER_INVALID")
    document = validate_result_document(value["reference_document"])
    if value["content_commitment_sha256"] != document_digest(document):
        raise ReferenceValidationError("REFERENCE_CONTENT_COMMITMENT_INVALID")
    for field in (
        "issuer", "authorization_id", "connector_id", "snapshot_id",
        "contract_id", "contract_version", "plan_id",
    ):
        if field not in expected_binding or value[field] != expected_binding[field]:
            code = "REFERENCE_SNAPSHOT_MISMATCH" if field == "snapshot_id" else "REFERENCE_BINDING_MISMATCH:" + field.upper()
            raise ReferenceValidationError(code)
    issued = _utc(value["issued_at_utc"], "issued_at_utc")
    expires = _utc(value["expires_at_utc"], "expires_at_utc")
    current = now.astimezone(timezone.utc)
    if expires <= issued or current < issued or current >= expires:
        raise ReferenceValidationError("REFERENCE_EXPIRED_OR_NOT_YET_VALID")
    return dict(value)


def approve_exception(
    value: Mapping[str, Any], authority_key: bytes,
) -> dict[str, Any]:
    """Sign a metric-local exception authorization on the trusted side."""

    required = {
        "exception_id", "issuer", "authorization_id", "policy_id",
        "connector_id", "snapshot_id", "contract_id", "contract_version",
        "metric_id", "cohort_digest", "issued_at_utc", "expires_at_utc",
    }
    if not isinstance(value, Mapping) or set(value) != required:
        raise ExceptionValidationError("EXCEPTION_FIELDS_INVALID")
    if not isinstance(authority_key, bytes) or len(authority_key) < 32:
        raise ExceptionValidationError("EXCEPTION_AUTHORITY_KEY_INVALID")
    if value["issuer"] != EXCEPTION_ISSUER:
        raise ExceptionValidationError("EXCEPTION_ISSUER_INVALID")
    body = dict(value)
    for field in (
        "exception_id", "authorization_id", "policy_id", "connector_id",
        "snapshot_id", "contract_id", "contract_version", "metric_id",
    ):
        _handle(body[field], field)
    if not SHA256.fullmatch(str(body["cohort_digest"])):
        raise ExceptionValidationError("EXCEPTION_COHORT_DIGEST_INVALID")
    issued = _utc(body["issued_at_utc"], "issued_at_utc")
    expires = _utc(body["expires_at_utc"], "expires_at_utc")
    if expires <= issued:
        raise ExceptionValidationError("EXCEPTION_VALIDITY_WINDOW_INVALID")
    body["approval_hmac_sha256"] = hmac.new(
        authority_key, canonical_bytes(body), sha256,
    ).hexdigest()
    return body


def validate_exception_record(
    value: Mapping[str, Any], authority_key: bytes,
    expected_binding: Mapping[str, str], *, now: datetime,
) -> VerifiedExceptionBinding:
    required = {
        "exception_id", "issuer", "authorization_id", "policy_id",
        "connector_id", "snapshot_id", "contract_id", "contract_version",
        "metric_id", "cohort_digest", "issued_at_utc", "expires_at_utc",
        "approval_hmac_sha256",
    }
    if not isinstance(value, Mapping) or set(value) != required:
        raise ExceptionValidationError("EXCEPTION_FIELDS_INVALID")
    if not isinstance(authority_key, bytes) or len(authority_key) < 32:
        raise ExceptionValidationError("EXCEPTION_AUTHORITY_KEY_INVALID")
    unsigned = dict(value)
    signature = str(unsigned.pop("approval_hmac_sha256"))
    expected_signature = hmac.new(
        authority_key, canonical_bytes(unsigned), sha256,
    ).hexdigest()
    if not hmac.compare_digest(signature, expected_signature):
        raise ExceptionValidationError("EXCEPTION_APPROVAL_HMAC_INVALID")
    if value["issuer"] != EXCEPTION_ISSUER:
        raise ExceptionValidationError("EXCEPTION_ISSUER_INVALID")
    for field in (
        "issuer", "authorization_id", "connector_id", "snapshot_id",
        "contract_id", "contract_version", "cohort_digest",
    ):
        if field not in expected_binding or value[field] != expected_binding[field]:
            raise ExceptionValidationError(
                "EXCEPTION_BINDING_MISMATCH:" + field.upper()
            )
    issued = _utc(value["issued_at_utc"], "issued_at_utc")
    expires = _utc(value["expires_at_utc"], "expires_at_utc")
    current = now.astimezone(timezone.utc)
    if expires <= issued or current < issued or current >= expires:
        raise ExceptionValidationError("EXCEPTION_EXPIRED_OR_NOT_YET_VALID")
    return VerifiedExceptionBinding(
        evidence_id=str(value["exception_id"]),
        issuer=str(value["issuer"]),
        authorization_id=str(value["authorization_id"]),
        policy_id=str(value["policy_id"]),
        contract_id=str(value["contract_id"]),
        contract_version=str(value["contract_version"]),
        metric_id=str(value["metric_id"]),
        cohort_digest=str(value["cohort_digest"]),
        snapshot_id=str(value["snapshot_id"]),
    )


def _observation(value: Mapping[str, Any], plan: SelectPlan) -> dict[str, Any]:
    required = {"plan_id", "query_digest", "snapshot_id", "receipt_id", "document"}
    if not isinstance(value, Mapping) or set(value) != required:
        raise RegistrationError("OBSERVATION_EVIDENCE_FIELDS_INVALID")
    if value["plan_id"] != plan.plan_id or value["query_digest"] != plan.query_digest:
        raise RegistrationError("OBSERVATION_PLAN_BINDING_INVALID")
    _handle(value["snapshot_id"], "snapshot_id")
    _handle(value["receipt_id"], "receipt_id")
    document = validate_result_document(value["document"])
    if tuple(document["columns"]) != plan.result_columns:
        raise RegistrationError("OBSERVATION_RESULT_SCHEMA_INVALID")
    if len(document["rows"]) > plan.max_rows:
        raise RegistrationError("OBSERVATION_RESULT_CAP_EXCEEDED")
    return {**dict(value), "document": document}


def live_scan(
    *, registration_commitment_sha256: str,
    connector: ConnectorRegistration,
    contract: ContractDefinition,
    observed_plan: SelectPlan,
    reference_record: Mapping[str, Any],
    reference_authority_key: bytes,
    reference_authorization_id: str,
    executor: Callable[[SelectPlan], Mapping[str, Any]],
    now: datetime,
    exception_record: Mapping[str, Any] | None = None,
    exception_authority_key: bytes | None = None,
    exception_authorization_id: str | None = None,
) -> LiveScanResult:
    """Execute one registered observation and derive an incident commitment."""

    if not SHA256.fullmatch(registration_commitment_sha256):
        raise RegistrationError("REGISTRATION_COMMITMENT_INVALID")
    if (
        observed_plan.role != "OBSERVED"
        or observed_plan.connector_id != connector.connector_id
        or observed_plan.contract_id != contract.contract_id
        or observed_plan.plan_id != contract.observed_plan_id
    ):
        raise RegistrationError("LIVE_SCAN_PLAN_BINDING_INVALID")
    observation = _observation(executor(observed_plan), observed_plan)
    expected_binding = {
        "issuer": REFERENCE_ISSUER,
        "authorization_id": reference_authorization_id,
        "connector_id": connector.connector_id,
        "snapshot_id": str(observation["snapshot_id"]),
        "contract_id": contract.contract_id,
        "contract_version": contract.version,
        "plan_id": contract.reference_plan_id,
    }
    reference_authorized = True
    snapshot_matches = True
    try:
        validated_reference = validate_reference_record(
            reference_record, reference_authority_key, expected_binding, now=now,
        )
    except ReferenceValidationError as exc:
        if exc.code not in {
            "REFERENCE_EXPIRED_OR_NOT_YET_VALID", "REFERENCE_SNAPSHOT_MISMATCH"
        }:
            raise
        reference_authorized = exc.code != "REFERENCE_EXPIRED_OR_NOT_YET_VALID"
        snapshot_matches = exc.code != "REFERENCE_SNAPSHOT_MISMATCH"
        validated_reference = dict(reference_record)
    reference_document = validate_result_document(validated_reference["reference_document"])
    exception_binding: VerifiedExceptionBinding | None = None
    if exception_record is not None:
        if exception_authority_key is None or exception_authorization_id is None:
            raise ExceptionValidationError("EXCEPTION_AUTHORITY_BINDING_REQUIRED")
        expected_exception_binding = {
            "issuer": EXCEPTION_ISSUER,
            "authorization_id": exception_authorization_id,
            "connector_id": connector.connector_id,
            "snapshot_id": str(observation["snapshot_id"]),
            "contract_id": contract.contract_id,
            "contract_version": contract.version,
            "cohort_digest": cohort_digest(
                observation["document"], contract.result_key_columns,
            ),
        }
        exception_binding = validate_exception_record(
            exception_record, exception_authority_key,
            expected_exception_binding, now=now,
        )
    detection = classify_detection(
        observation["document"], reference_document, contract.detection_contract(),
        snapshot_matches=snapshot_matches,
        reference_authorized=reference_authorized,
        snapshot_id=str(observation["snapshot_id"]),
        exception_binding=exception_binding,
    )
    commitment = {
        "registration": registration_commitment_sha256,
        "connector": connector.connector_id,
        "snapshot": observation["snapshot_id"],
        "contract": contract.commitment_sha256,
        "observed_plan": observed_plan.query_digest,
        "observation": document_digest(observation["document"]),
        "reference": str(reference_record.get("content_commitment_sha256")),
        "state": detection.state.value,
    }
    token = digest(commitment).upper()
    return LiveScanResult(
        "PRC2-SCAN-" + token[:24], "PRC2-INC-" + token[:24],
        registration_commitment_sha256, connector.connector_id,
        contract.contract_id, contract.version, observed_plan.plan_id,
        str(observation["snapshot_id"]), str(observation["receipt_id"]), detection,
    )
