"""Public contract validation for the remediation-v2 typed IR.

Validation is intentionally strict.  A missing key, metric lineage or source
mapping is retained as a capability gap; it is never filled from SQL names or
from a benchmark answer.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Sequence


class ContractValidationError(ValueError):
    """The public contract is malformed or internally contradictory."""


@dataclass(frozen=True)
class RelationContract:
    role: str
    table: str
    kind: str
    key_columns: tuple[str, ...]
    event_key_columns: tuple[str, ...]
    parent_key_columns: tuple[str, ...]


@dataclass(frozen=True)
class MetricContract:
    metric_id: str
    unit: str | None
    grain: str | None
    source_roles: tuple[str, ...]
    source_columns: tuple[str, ...]
    aggregation: str | None


@dataclass(frozen=True)
class ValidatedContract:
    contract_id: str
    pipeline: str | None
    relations: tuple[RelationContract, ...]
    metrics: tuple[MetricContract, ...]
    eligible_status: str | None
    status_column: str | None
    cohort_key: str | None
    source_semantics: str | None
    report_mappings: tuple[str, ...]
    warnings: tuple[str, ...]

    @property
    def relation_by_table(self) -> dict[str, RelationContract]:
        return {row.table.lower(): row for row in self.relations}

    @property
    def relation_by_role(self) -> dict[str, RelationContract]:
        return {row.role: row for row in self.relations}


def _strings(value: Any, *, field: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    if not isinstance(value, Sequence) or isinstance(value, (bytes, bytearray)):
        raise ContractValidationError(f"{field}:EXPECTED_STRING_LIST")
    rows = tuple(str(row) for row in value if str(row))
    if len(rows) != len(value):
        raise ContractValidationError(f"{field}:EMPTY_VALUE")
    return rows


def _metric_rows(contract: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    value = contract.get("metrics", [])
    if not isinstance(value, list):
        raise ContractValidationError("metrics:EXPECTED_LIST")
    rows: list[Mapping[str, Any]] = []
    lineage = contract.get("metric_lineage", {})
    if lineage is not None and not isinstance(lineage, Mapping):
        raise ContractValidationError("metric_lineage:EXPECTED_MAPPING")
    for value_row in value:
        if isinstance(value_row, str):
            row: dict[str, Any] = {"metric_id": value_row}
        elif isinstance(value_row, Mapping):
            row = dict(value_row)
        else:
            raise ContractValidationError("metrics:INVALID_ROW")
        metric_id = row.get("metric_id", row.get("id"))
        if not metric_id:
            raise ContractValidationError("metrics:MISSING_ID")
        declared = lineage.get(str(metric_id), {}) if isinstance(lineage, Mapping) else {}
        if isinstance(declared, Mapping):
            for key, item in declared.items():
                row.setdefault(str(key), item)
        rows.append(row)
    return rows


def validate_contract(contract: Mapping[str, Any]) -> ValidatedContract:
    """Validate a public contract without inventing omitted semantics."""

    if not isinstance(contract, Mapping):
        raise ContractValidationError("CONTRACT_MUST_BE_MAPPING")
    raw_relations = contract.get("relations", [])
    if not isinstance(raw_relations, list) or not raw_relations:
        raise ContractValidationError("RELATIONS_REQUIRED")

    relations: list[RelationContract] = []
    roles: set[str] = set()
    tables: set[str] = set()
    warnings: list[str] = []
    for index, raw in enumerate(raw_relations):
        if not isinstance(raw, Mapping):
            raise ContractValidationError(f"relations[{index}]:INVALID_ROW")
        role = str(raw.get("role", "")).strip()
        table = str(raw.get("table", "")).strip()
        kind = str(raw.get("kind", "UNKNOWN")).strip().upper()
        if not role or not table:
            raise ContractValidationError(f"relations[{index}]:ROLE_AND_TABLE_REQUIRED")
        if role in roles or table.lower() in tables:
            raise ContractValidationError(f"relations[{index}]:DUPLICATE_ROLE_OR_TABLE")
        roles.add(role)
        tables.add(table.lower())
        keys = _strings(raw.get("key_columns"), field=f"relations[{index}].key_columns")
        event_keys = _strings(raw.get("event_key_columns"), field=f"relations[{index}].event_key_columns")
        parent_key = raw.get("parent_key_columns", raw.get("parent_key"))
        parent_keys = _strings(parent_key, field=f"relations[{index}].parent_key")
        if not keys and event_keys:
            keys = event_keys
        if not keys:
            warnings.append(f"RELATION_KEYS_UNDECLARED:{role}")
        relations.append(RelationContract(role, table, kind, keys, event_keys, parent_keys))

    metrics: list[MetricContract] = []
    metric_ids: set[str] = set()
    for index, raw in enumerate(_metric_rows(contract)):
        metric_id = str(raw.get("metric_id", raw.get("id")))
        if metric_id.lower() in metric_ids:
            raise ContractValidationError(f"metrics[{index}]:DUPLICATE_ID")
        metric_ids.add(metric_id.lower())
        source_roles = _strings(raw.get("source_roles"), field=f"metrics[{index}].source_roles")
        unknown_roles = sorted(set(source_roles) - roles)
        if unknown_roles:
            raise ContractValidationError(f"metrics[{index}]:UNKNOWN_SOURCE_ROLE:{','.join(unknown_roles)}")
        sources = _strings(raw.get("sources"), field=f"metrics[{index}].sources")
        metrics.append(MetricContract(
            metric_id=metric_id,
            unit=str(raw["unit"]) if raw.get("unit") is not None else None,
            grain=str(raw["grain"]) if raw.get("grain") is not None else None,
            source_roles=source_roles,
            source_columns=sources,
            aggregation=str(raw["aggregation"]).upper() if raw.get("aggregation") else None,
        ))
        if not source_roles and not sources:
            warnings.append(f"METRIC_LINEAGE_UNDECLARED:{metric_id}")

    reports = contract.get("report_mappings", contract.get("reports", ()))
    report_mappings = _strings(reports, field="report_mappings")
    contract_id = str(contract.get("contract_id", contract.get("id", contract.get("contract_set", "UNVERSIONED"))))
    return ValidatedContract(
        contract_id=contract_id,
        pipeline=str(contract["pipeline"]) if contract.get("pipeline") is not None else None,
        relations=tuple(relations),
        metrics=tuple(metrics),
        eligible_status=str(contract["eligible_status"]) if contract.get("eligible_status") is not None else None,
        status_column=str(contract["status_column"]) if contract.get("status_column") is not None else None,
        cohort_key=str(contract.get("cohort_key", contract.get("cohort_column"))) if contract.get("cohort_key", contract.get("cohort_column")) is not None else None,
        source_semantics=str(contract["source_semantics"]) if contract.get("source_semantics") is not None else None,
        report_mappings=report_mappings,
        warnings=tuple(sorted(set(warnings))),
    )
