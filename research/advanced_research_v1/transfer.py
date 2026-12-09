"""Configuration-only product transfer primitives for exposed engineering lanes.

The configuration is trusted, local and explicitly not a benchmark.  This
module validates structure and produces the same public incident contract used
by the canonical independent engine; it contains no pipeline-specific branch.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import re
from typing import Any, Mapping, Sequence

import sqlglot
from sqlglot import exp

from research.independent_engine_v1.public import digest, validate_public_incident


IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")
HANDLE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
ALLOWED_TYPES = {"integer", "bigint", "text", "boolean", "date", "timestamp"}
ALLOWED_FAMILIES = {"F01", "F02", "F03", "F04", "F05"}
REQUIRED_V1 = {
    "schema_version", "classification", "pipeline_id", "pipeline_family",
    "registration_id", "connector_id", "schema", "source_type", "tables",
    "observed_sql", "contract", "authorized_evidence", "allowed_families",
    "target_metric", "expected_exact_family", "expected_document", "reports",
}
REQUIRED_V2 = REQUIRED_V1 - {"expected_exact_family"}


class TransferConfigurationError(ValueError):
    """A transfer configuration is malformed, unsafe or not self-contained."""


@dataclass(frozen=True)
class TransferRegistration:
    path: Path
    value: Mapping[str, Any]
    raw_sha256: str
    byte_count: int
    nonempty_line_count: int


def _handle(value: Any, field: str) -> str:
    text = str(value or "")
    if not HANDLE.fullmatch(text):
        raise TransferConfigurationError(field + ":HANDLE_INVALID")
    return text


def _identifier(value: Any, field: str) -> str:
    text = str(value or "")
    if not IDENTIFIER.fullmatch(text):
        raise TransferConfigurationError(field + ":IDENTIFIER_INVALID")
    return text


def _select(statement: Any, schema: str, table_names: set[str], field: str) -> str:
    try:
        parsed = sqlglot.parse(str(statement), read="postgres")
    except Exception as exc:
        raise TransferConfigurationError(field + ":SQL_PARSE_ERROR") from exc
    if len(parsed) != 1 or parsed[0].find(exp.Select) is None:
        raise TransferConfigurationError(field + ":ONE_SELECT_REQUIRED")
    tree = parsed[0]
    if any(isinstance(node, (exp.Insert, exp.Update, exp.Delete, exp.Create, exp.Drop, exp.Command)) for node in tree.walk()):
        raise TransferConfigurationError(field + ":READ_ONLY_REQUIRED")
    tables = list(tree.find_all(exp.Table))
    if not tables or any(str(table.db or "") != schema or table.name not in table_names for table in tables):
        raise TransferConfigurationError(field + ":OUTSIDE_REGISTERED_CATALOG")
    return tree.sql(dialect="postgres")


def validate_transfer_configuration(value: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(value, Mapping) or frozenset(value) not in {frozenset(REQUIRED_V1), frozenset(REQUIRED_V2)}:
        raise TransferConfigurationError("TRANSFER_CONFIGURATION_FIELDS_INVALID")
    if value["schema_version"] not in {
        "datasentinel-transfer-registration-1.0.0",
        "datasentinel-transfer-registration-2.0.0",
    }:
        raise TransferConfigurationError("TRANSFER_CONFIGURATION_VERSION_INVALID")
    if value["schema_version"] == "datasentinel-transfer-registration-2.0.0" and "expected_exact_family" in value:
        raise TransferConfigurationError("TRANSFER_V2_PUBLIC_EXACT_CAUSE_FORBIDDEN")
    if value["classification"] != "EXPOSED_SYNTHETIC_ENGINEERING_CONFIGURATION_NOT_BENCHMARK":
        raise TransferConfigurationError("TRANSFER_CLASSIFICATION_INVALID")
    schema = _identifier(value["schema"], "schema")
    if value["source_type"] != "SYNTHETIC_LOCAL":
        raise TransferConfigurationError("TRANSFER_SOURCE_TYPE_INVALID")
    normalized = dict(value)
    for field in ("pipeline_id", "pipeline_family", "registration_id", "connector_id", "target_metric"):
        normalized[field] = _handle(value[field], field)
    tables = value["tables"]
    if not isinstance(tables, list) or not tables:
        raise TransferConfigurationError("TRANSFER_TABLES_REQUIRED")
    names: set[str] = set()
    normalized_tables: list[dict[str, Any]] = []
    for table in tables:
        if not isinstance(table, Mapping) or set(table) != {"name", "columns", "primary_key", "rows"}:
            raise TransferConfigurationError("TRANSFER_TABLE_FIELDS_INVALID")
        name = _identifier(table["name"], "table")
        if name in names:
            raise TransferConfigurationError("TRANSFER_TABLE_DUPLICATE")
        names.add(name)
        columns = table["columns"]
        if not isinstance(columns, list) or not columns:
            raise TransferConfigurationError("TRANSFER_COLUMNS_REQUIRED")
        normalized_columns: list[list[str]] = []
        column_names: list[str] = []
        for column in columns:
            if not isinstance(column, list) or len(column) != 2:
                raise TransferConfigurationError("TRANSFER_COLUMN_INVALID")
            column_name = _identifier(column[0], "column")
            column_type = str(column[1]).lower()
            if column_type not in ALLOWED_TYPES or column_name in column_names:
                raise TransferConfigurationError("TRANSFER_COLUMN_TYPE_OR_DUPLICATE_INVALID")
            column_names.append(column_name)
            normalized_columns.append([column_name, column_type])
        primary_key = [_identifier(item, "primary_key") for item in table["primary_key"]]
        if not primary_key or not set(primary_key) <= set(column_names):
            raise TransferConfigurationError("TRANSFER_PRIMARY_KEY_INVALID")
        rows = table["rows"]
        if not isinstance(rows, list) or not rows or any(not isinstance(row, list) or len(row) != len(columns) for row in rows):
            raise TransferConfigurationError("TRANSFER_ROWS_INVALID")
        normalized_tables.append({
            "name": name, "columns": normalized_columns,
            "primary_key": primary_key, "rows": rows,
        })
    normalized["tables"] = normalized_tables
    normalized["observed_sql"] = _select(value["observed_sql"], schema, names, "observed_sql")
    allowed = value["allowed_families"]
    if not isinstance(allowed, list) or not allowed or not set(map(str, allowed)) <= ALLOWED_FAMILIES:
        raise TransferConfigurationError("TRANSFER_ALLOWED_FAMILIES_INVALID")
    if "expected_exact_family" in value and value["expected_exact_family"] not in allowed:
        raise TransferConfigurationError("TRANSFER_EXPECTED_FAMILY_NOT_ALLOWED")
    expected = value["expected_document"]
    if not isinstance(expected, Mapping) or set(expected) != {"columns", "rows"}:
        raise TransferConfigurationError("TRANSFER_EXPECTED_DOCUMENT_INVALID")
    reports = value["reports"]
    if not isinstance(reports, list) or not reports:
        raise TransferConfigurationError("TRANSFER_REPORTS_REQUIRED")
    normalized_reports: list[dict[str, Any]] = []
    report_ids: set[str] = set()
    for report in reports:
        if not isinstance(report, Mapping) or set(report) != {
            "report_id", "baseline_sql", "counterfactual_sql", "key_columns",
            "metric_columns", "unit",
        }:
            raise TransferConfigurationError("TRANSFER_REPORT_FIELDS_INVALID")
        report_id = _handle(report["report_id"], "report_id")
        if report_id in report_ids:
            raise TransferConfigurationError("TRANSFER_REPORT_DUPLICATE")
        report_ids.add(report_id)
        keys = [_identifier(item, "report_key") for item in report["key_columns"]]
        metrics = [_identifier(item, "report_metric") for item in report["metric_columns"]]
        if not keys or not metrics or set(keys) & set(metrics):
            raise TransferConfigurationError("TRANSFER_REPORT_COLUMNS_INVALID")
        normalized_reports.append({
            **dict(report), "report_id": report_id,
            "baseline_sql": _select(report["baseline_sql"], schema, names, "baseline_sql"),
            "counterfactual_sql": _select(report["counterfactual_sql"], schema, names, "counterfactual_sql"),
            "key_columns": keys, "metric_columns": metrics,
        })
    normalized["reports"] = normalized_reports
    return normalized


def load_transfer_registrations(root: str | Path) -> tuple[TransferRegistration, ...]:
    directory = Path(root).resolve()
    paths = sorted(directory.glob("*.json"))
    if len(paths) != 2:
        raise TransferConfigurationError("EXACTLY_TWO_TRANSFER_CONFIGURATIONS_REQUIRED")
    registrations: list[TransferRegistration] = []
    for path in paths:
        if path.is_symlink() or path.stat().st_size > 1024 * 1024:
            raise TransferConfigurationError("TRANSFER_FILE_INVALID")
        raw = path.read_bytes()
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise TransferConfigurationError("TRANSFER_JSON_INVALID") from exc
        normalized = validate_transfer_configuration(parsed)
        registrations.append(TransferRegistration(
            path=path, value=normalized, raw_sha256=__import__("hashlib").sha256(raw).hexdigest(),
            byte_count=len(raw),
            nonempty_line_count=sum(bool(line.strip()) for line in raw.decode("utf-8").splitlines()),
        ))
    if len({row.value["pipeline_family"] for row in registrations}) != 2:
        raise TransferConfigurationError("TRANSFER_PIPELINE_FAMILIES_NOT_DISTINCT")
    return tuple(registrations)


def build_transfer_incident(
    registration: TransferRegistration, *, snapshot_id: str,
    snapshot_digest: str, catalog_digest: str, observed_document: Mapping[str, Any],
) -> dict[str, Any]:
    value = registration.value
    expected = value["expected_document"]
    incident = {
        "incident_id": "AGR-T-" + digest([value["registration_id"], snapshot_id])[:24].upper(),
        "source": {
            "connector_id": value["connector_id"], "snapshot_id": snapshot_id,
            "snapshot_digest": snapshot_digest, "catalog_digest": catalog_digest,
            "source_type": value["source_type"],
        },
        "observed_sql": value["observed_sql"],
        "contract": value["contract"],
        "symptom": {
            "target_metric": value["target_metric"],
            "state": "TARGET_DISCREPANT",
            "observed_result_digest": digest(observed_document),
            "authorized_expected_result": {
                "reference_id": "AGR-T-REF-" + digest(expected)[:20].upper(),
                "provenance": "INDEPENDENT_CONTROL_CALCULATION",
                "columns": expected["columns"], "rows": expected["rows"],
                "digest": digest(expected),
            },
        },
        "authorized_evidence": value["authorized_evidence"],
        "registration": {
            "plan_id": value["registration_id"], "contract_version": "V1",
            "registered_at_utc": "2026-12-08T00:00:00+00:00",
            "allowed_families": value["allowed_families"],
        },
    }
    validate_public_incident(incident)
    return incident


def compare_report_documents(
    before: Mapping[str, Any], after: Mapping[str, Any], *,
    key_columns: Sequence[str], metric_columns: Sequence[str],
) -> dict[str, Any]:
    columns_before = list(before.get("columns", []))
    columns_after = list(after.get("columns", []))
    required = [*key_columns, *metric_columns]
    if columns_before != columns_after or any(item not in columns_before for item in required):
        raise TransferConfigurationError("TRANSFER_REPORT_DOCUMENT_SCHEMA_INVALID")
    indexes = {name: columns_before.index(name) for name in required}

    def mapped(document: Mapping[str, Any]) -> dict[tuple[Any, ...], dict[str, Any]]:
        result: dict[tuple[Any, ...], dict[str, Any]] = {}
        for row in document.get("rows", []):
            key = tuple(row[indexes[name]] for name in key_columns)
            if key in result:
                raise TransferConfigurationError("TRANSFER_REPORT_KEY_DUPLICATE")
            result[key] = {name: row[indexes[name]] for name in metric_columns}
        return result

    left, right = mapped(before), mapped(after)
    deltas: list[dict[str, Any]] = []
    for key in sorted(set(left) | set(right)):
        for metric in metric_columns:
            prior = left.get(key, {}).get(metric)
            current = right.get(key, {}).get(metric)
            deltas.append({
                "key": list(key), "metric": metric, "before": prior,
                "after": current, "changed": prior != current,
            })
    return {
        "affected": any(row["changed"] for row in deltas),
        "deltas": deltas,
        "baseline_digest": digest(before),
        "counterfactual_digest": digest(after),
    }
