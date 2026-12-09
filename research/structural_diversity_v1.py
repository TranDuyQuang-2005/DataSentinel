"""Prospective structural-diversity development benchmark for R3 recovery.

The module defines 30 project-authored synthetic development groups arranged
in six dependency components.  Each component is a distinct business world
and contains one incident from every F01-F05 family.  No database work occurs
at import time; callers must lock and attest the protocol before provisioning.

Reference results are calculated from Python records.  They are never passed
to runtime candidate generation and are never used as candidate-local repair
SQL.  PostgreSQL remains the execution boundary for observations, probes and
interventions.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from copy import deepcopy
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

from psycopg import sql

from research.bcrv_v5.identity import canonical_contract_identity, canonical_sql_identity
from research.full_scope_v1.pg_boundary import connect
from research.global_registry_v1 import dependency_components, design_identities, digest as registry_digest
from research.independent_engine_v1.benchmark_readiness import DEFAULT_GATE_B_ACTUAL_ARTIFACT, require_actual_pipeline_b_t_pass
from research.independent_engine_v1.public import derive_public_candidates, digest


RUN_ID = "20261206_structural_diversity_r3_recovery_01"
SCHEMA = "sd_r3_20261206"
CONNECTOR_ID = "SD-R3-DEVELOPMENT-BENCHMARK"
FAMILIES = ("F01", "F02", "F03", "F04", "F05")


@dataclass(frozen=True)
class DomainSpec:
    domain_id: str
    domain_name: str
    split: str
    component_id: str
    key_columns: tuple[str, ...]
    key_values: tuple[str, ...]
    row_key: str
    event_key: str
    dim_a: str
    dim_b: str
    measure: str
    quantity: str
    status_column: str
    required_status: str
    wrong_status: str
    child_specs: tuple[tuple[str, str, str], ...]
    source_semantics: str


DOMAINS: tuple[DomainSpec, ...] = (
    DomainSpec(
        "COMMERCE", "Thanh toan thuong mai", "TRAIN", "SD-TRAIN-COMP-1",
        ("merchant_id",), ("M-01",), "ledger_row_id", "payment_event_id",
        "sales_channel", "settlement_cycle", "gross_amount", "item_units",
        "payment_state", "SETTLED", "PENDING",
        (("invoice_lines", "line_amount", "SUM"), ("usage_events", "usage_units", "COUNT")),
        "AUTHORIZED_SYNTHETIC_COMMERCE_LEDGER",
    ),
    DomainSpec(
        "LOGISTICS", "Van tai va giao nhan", "TRAIN", "SD-TRAIN-COMP-2",
        ("tenant_id", "shipment_id"), ("T-01", "S-100"), "scan_row_id", "scan_event_id",
        "hub_code", "service_level", "declared_weight", "package_units",
        "delivery_state", "DELIVERED", "IN_TRANSIT",
        (("parcel_items", "item_weight", "SUM"), ("route_scans", "scan_seconds", "MAX")),
        "AUTHORIZED_SYNTHETIC_LOGISTICS_EVENTS",
    ),
    DomainSpec(
        "CARE", "Dieu phoi cham soc tong hop", "TRAIN", "SD-TRAIN-COMP-3",
        ("facility_id", "encounter_id"), ("F-01", "E-200"), "claim_row_id", "service_event_id",
        "care_unit", "service_class", "allowed_charge", "service_units",
        "claim_state", "BILLABLE", "VOID",
        (("clinical_services", "service_minutes", "SUM"), ("supply_issues", "supply_units", "SUM"), ("care_notes", "note_id", "COUNT")),
        "AUTHORIZED_SYNTHETIC_CARE_OPERATIONS_NO_PERSON_RECORDS",
    ),
    DomainSpec(
        "ENERGY", "Do luong nang luong", "TRAIN", "SD-TRAIN-COMP-4",
        ("site_id", "meter_id"), ("SITE-7", "MTR-9"), "reading_row_id", "reading_event_id",
        "tariff_band", "reading_interval", "energy_wh", "sample_count",
        "quality_code", "VALID", "ESTIMATED",
        (("interval_energy", "energy_wh", "SUM"), ("quality_events", "quality_weight", "MAX"), ("outage_events", "outage_seconds", "SUM")),
        "AUTHORIZED_SYNTHETIC_METER_TELEMETRY",
    ),
    DomainSpec(
        "MANUFACTURING", "San xuat theo lenh", "VALIDATION", "SD-VALIDATION-COMP-1",
        ("plant_id", "work_order_id"), ("P-3", "WO-42"), "operation_row_id", "operation_event_id",
        "work_center", "shift_code", "accepted_quantity", "labor_minutes",
        "operation_state", "COMPLETE", "SCRAPPED",
        (("material_issues", "material_units", "SUM"), ("inspection_events", "inspection_id", "COUNT")),
        "AUTHORIZED_SYNTHETIC_MANUFACTURING_EXECUTION",
    ),
    DomainSpec(
        "EDUCATION", "Van hanh khoa hoc tong hop", "VALIDATION", "SD-VALIDATION-COMP-2",
        ("campus_id", "course_id"), ("C-2", "COURSE-8"), "activity_row_id", "learning_event_id",
        "delivery_mode", "term_code", "contact_minutes", "activity_units",
        "activity_state", "ELIGIBLE", "WITHDRAWN",
        (("enrollment_events", "credit_units", "SUM"), ("assessment_events", "assessment_id", "COUNT"), ("support_events", "support_minutes", "MAX")),
        "AUTHORIZED_SYNTHETIC_EDUCATION_OPERATIONS_NO_STUDENT_RECORDS",
    ),
)


@dataclass(frozen=True)
class TableSpec:
    name: str
    columns: tuple[tuple[str, str], ...]
    rows: tuple[tuple[Any, ...], ...]
    primary_key: tuple[str, ...]
    constraints: tuple[str, ...] = ()


@dataclass(frozen=True)
class DiversityCase:
    group_id: str
    incident_id: str
    blueprint_id: str
    parent_world_id: str
    recipe_id: str
    split: str
    dependency_component_id: str
    family: str
    tables: tuple[TableSpec, ...]
    observed_sql: str
    contract: dict[str, Any]
    authorized_evidence: dict[str, Any]
    reference_result: dict[str, Any]
    target_metric: str
    protected_metrics: tuple[str, ...]
    design_structural_fingerprint: str
    actual_structural_fingerprint: str
    business_structure: dict[str, Any]


def _aggregate(kind: str, values: Sequence[Any]) -> int:
    if kind == "COUNT":
        return len(values)
    numbers = [int(value) for value in values]
    if kind == "SUM":
        return sum(numbers)
    if kind == "MAX":
        return max(numbers)
    if kind == "MIN":
        return min(numbers)
    raise ValueError("AGGREGATE_UNSUPPORTED:" + kind)


def _metric_sql(kind: str, column: str, alias: str) -> str:
    if kind == "COUNT":
        return f"COUNT({column})::bigint AS {alias}"
    return f"{kind}({column})::bigint AS {alias}"


def _group_result(
    rows: Sequence[Mapping[str, Any]],
    groups: Sequence[str],
    metrics: Sequence[tuple[str, str, str]],
    predicate: Callable[[Mapping[str, Any]], bool] | None = None,
    aliases: Sequence[str] | None = None,
) -> dict[str, Any]:
    buckets: dict[tuple[Any, ...], list[Mapping[str, Any]]] = defaultdict(list)
    for row in rows:
        if predicate is None or predicate(row):
            buckets[tuple(row[name] for name in groups)].append(row)
    output: list[list[Any]] = []
    for key in sorted(buckets, key=lambda item: tuple(map(str, item))):
        values: list[Any] = list(key)
        for kind, source, _alias in metrics:
            values.append(_aggregate(kind, [row[source] for row in buckets[key]]))
        output.append(values)
    return {
        "columns": list(aliases or groups) + [alias for _kind, _source, alias in metrics],
        "rows": output,
    }


def _base_contract(
    spec: DomainSpec,
    family: str,
    relations: list[dict[str, Any]],
    metrics: Sequence[tuple[str, str, str, str]],
    required_group_by: list[str],
    required_predicates: list[dict[str, Any]],
    protected: Sequence[str],
) -> dict[str, Any]:
    return {
        "contract_id": f"SDR3-{spec.domain_id}-{family}-V1",
        "hypothesis_scope_id": f"SDR3-{spec.domain_id}-{family}-VISIBLE-SCOPE",
        "pipeline": f"SDR3_{spec.domain_id}_{family}",
        "cohort_scope": "ALL_REGISTERED_SYNTHETIC_ROWS",
        "source_semantics": spec.source_semantics,
        "relations": relations,
        "metrics": [{
            "metric_id": output,
            "unit": "INTEGER_UNITS",
            "grain": "_".join(item.replace(".", "_") for item in required_group_by) or "ROOT",
            "aggregation": kind,
            "source_roles": [role],
            "sources": [source],
        } for kind, source, output, role in metrics],
        "protected_metrics": list(protected),
        "required_group_by": required_group_by,
        "required_predicates": required_predicates,
        "candidate_scope_complete": True,
        "report_mappings": [f"SDR3:{spec.domain_id}:{family}:DOWNSTREAM"],
    }


def _table_shape(table: TableSpec) -> dict[str, Any]:
    return {
        "column_names": [name for name, _kind in table.columns],
        "column_types": [kind for _name, kind in table.columns],
        "primary_key": list(table.primary_key),
        "constraints": list(table.constraints),
        "row_count": len(table.rows),
    }


def _finish(
    spec: DomainSpec,
    family: str,
    tables: Sequence[TableSpec],
    observed_sql: str,
    contract: dict[str, Any],
    evidence: dict[str, Any],
    reference: dict[str, Any],
    target: str,
    protected: Sequence[str],
    mechanism: str,
    competing_controls: Sequence[str],
) -> DiversityCase:
    blueprint_id = f"SDR3-BP-{spec.domain_id}-{family}"
    parent_world_id = f"SDR3-WORLD-{spec.domain_id}"
    recipe_id = f"SDR3-RECIPE-{spec.domain_id}-{family}-{mechanism}"
    design_document = {
        "domain": spec.domain_name,
        "family": family,
        "mechanism": mechanism,
        "source_semantics": spec.source_semantics,
        "key_arity": len(spec.key_columns),
        "table_shapes": [_table_shape(table) for table in tables],
        "contract_shape": {
            "relations": [
                {
                    "kind": row.get("kind"),
                    "key_arity": len(row.get("key_columns", [])),
                    "parent_key_arity": len(row.get("parent_key_columns", [])),
                }
                for row in contract["relations"]
            ],
            "metrics": [
                (row["aggregation"], tuple(row["source_roles"]))
                for row in contract["metrics"]
            ],
            "required_group_by": list(contract["required_group_by"]),
            "required_predicates": [row["predicate_sql"] for row in contract["required_predicates"]],
        },
    }
    design_fingerprint = digest(design_document)
    actual_fingerprint = digest({
        "design": design_document,
        "sql_ast": canonical_sql_identity(observed_sql, contract),
        "contract": canonical_contract_identity(contract),
        "ddl": [_table_shape(table) for table in tables],
        "evidence_shape": {
            "inventories": len(evidence.get("role_inventories", [])),
            "removal": any(row.get("removal_authorized") is True for row in evidence.get("role_inventories", [])),
            "insertion": any(row.get("insertion_authorized") is True for row in evidence.get("role_inventories", [])),
        },
    })
    group_id = "SDR3-G-" + digest([blueprint_id, design_fingerprint])[:20].upper()
    incident_id = "SDR3-I-" + digest([group_id, contract])[:20].upper()
    return DiversityCase(
        group_id=group_id,
        incident_id=incident_id,
        blueprint_id=blueprint_id,
        parent_world_id=parent_world_id,
        recipe_id=recipe_id,
        split=spec.split,
        dependency_component_id=spec.component_id,
        family=family,
        tables=tuple(tables),
        observed_sql=observed_sql,
        contract=contract,
        authorized_evidence=evidence,
        reference_result=reference,
        target_metric=target,
        protected_metrics=tuple(protected),
        design_structural_fingerprint=design_fingerprint,
        actual_structural_fingerprint=actual_fingerprint,
        business_structure={
            "domain": spec.domain_name,
            "mechanism": mechanism,
            "source_semantics": spec.source_semantics,
            "ddl_constraints": [constraint for table in tables for constraint in table.constraints],
            "competing_controls": list(competing_controls),
            "reference_calculation": "PYTHON_RECORD_CALCULATION_INDEPENDENT_OF_RUNTIME_SQL",
            "candidate_local_proof": "POSTGRESQL_SAME_SNAPSHOT_BASELINE_INTERVENTION_AND_ALTERNATIVE_CONTROLS",
        },
    )


def _event_rows(spec: DomainSpec, prefix: str) -> list[dict[str, Any]]:
    a_values = (f"{spec.dim_a.upper()}-A", f"{spec.dim_a.upper()}-B")
    b_values = (f"{spec.dim_b.upper()}-1", f"{spec.dim_b.upper()}-2")
    rows: list[dict[str, Any]] = []
    for index in range(4):
        row: dict[str, Any] = {
            spec.row_key: f"{prefix}-ROW-{index + 1}",
            spec.event_key: f"{prefix}-EVENT-{index + 1}",
            spec.dim_a: a_values[index % 2],
            spec.dim_b: b_values[(index // 2) % 2],
            spec.measure: 11 * (index + 1),
            spec.quantity: index + 1,
            spec.status_column: spec.required_status if index != 3 else spec.wrong_status,
        }
        row.update(dict(zip(spec.key_columns, spec.key_values)))
        rows.append(row)
    return rows


def _event_case(spec: DomainSpec, family: str) -> DiversityCase:
    prefix = "DUP" if family == "F01" else "MISS"
    clean = _event_rows(spec, prefix)
    observed = [dict(row) for row in clean]
    role = "authorized_events" if family == "F01" else "expected_contributions"
    table_name = f"{spec.domain_id.lower()}_{role}"
    if family == "F01":
        duplicate = dict(clean[1])
        duplicate[spec.row_key] = f"{prefix}-ROW-X"
        observed.append(duplicate)
        mutation = "AUTHORIZED_DUPLICATE_EVENT_ROW"
    else:
        missing = clean[2]
        observed = [row for row in observed if row[spec.row_key] != missing[spec.row_key]]
        mutation = "AUTHORIZED_MISSING_EVENT_ROW"

    groups = [spec.dim_a] if len(spec.key_columns) == 1 else [spec.dim_a, spec.dim_b]
    metric_options = {
        "COMMERCE": (("SUM", spec.measure, "amount_total"), ("COUNT", spec.event_key, "event_count")),
        "LOGISTICS": (("SUM", spec.measure, "weight_total"), ("MAX", spec.quantity, "package_peak")),
        "CARE": (("COUNT", spec.event_key, "service_count"), ("SUM", spec.measure, "charge_total")),
        "ENERGY": (("SUM", spec.measure, "energy_total"), ("MIN", spec.quantity, "sample_min")),
        "MANUFACTURING": (("SUM", spec.quantity, "accepted_total"), ("COUNT", spec.event_key, "operation_count")),
        "EDUCATION": (("SUM", spec.measure, "contact_total"), ("MAX", spec.quantity, "activity_peak")),
    }
    metrics = metric_options[spec.domain_id]
    group_sql = ", ".join(f"e.{name}" for name in groups)
    projection = [f"e.{name}" for name in groups] + [
        _metric_sql(kind, f"e.{source}", alias) for kind, source, alias in metrics
    ]
    observed_sql = (
        f"SELECT {', '.join(projection)} FROM {SCHEMA}.{table_name} e "
        f"GROUP BY {group_sql} ORDER BY {group_sql}"
    )
    reference = _group_result(clean, groups, metrics)
    columns = (
        ((spec.row_key, "text"), (spec.event_key, "text"))
        + tuple((name, "text") for name in spec.key_columns)
        + ((spec.dim_a, "text"), (spec.dim_b, "text"), (spec.measure, "bigint"),
           (spec.quantity, "bigint"), (spec.status_column, "text"))
    )
    order = [name for name, _kind in columns]
    table = TableSpec(
        table_name,
        columns,
        tuple(tuple(row[name] for name in order) for row in observed),
        (spec.row_key,),
        (f"CHECK ({spec.measure} >= 0)", f"CHECK ({spec.quantity} >= 0)"),
    )
    inventory: dict[str, Any] = {
        "role": role,
        "complete": True,
        "expected_columns": [spec.event_key, "multiplicity"],
        "expected_rows": [[row[spec.event_key], 1] for row in clean],
    }
    inventory["expected_digest"] = digest({
        "columns": inventory["expected_columns"], "rows": inventory["expected_rows"],
    })
    if family == "F01":
        inventory.update({
            "removal_authorized": True,
            "extra_row_locator": {spec.row_key: duplicate[spec.row_key]},
        })
    else:
        inventory.update({
            "insertion_authorized": True,
            "missing_row": dict(missing),
            "row_columns": order,
        })
    inventory["declaration_id"] = "SDR3-INV-" + digest([spec.domain_id, family, inventory])[:20].upper()
    metric_contract = [(kind, source, alias, role) for kind, source, alias in metrics]
    protected = (metrics[1][2],)
    contract = _base_contract(
        spec,
        family,
        [{
            "role": role,
            "table": table_name,
            "kind": "EVENT_FACT",
            "key_columns": [spec.row_key],
            "event_key_columns": [spec.event_key],
            "parent_key_columns": [],
        }],
        metric_contract,
        [f"e.{name}" for name in groups],
        [],
        protected,
    )
    return _finish(
        spec, family, (table,), observed_sql, contract, {"role_inventories": [inventory]},
        reference, metrics[0][2], protected, mutation,
        ("LEGITIMATE_REPEATED_EVENT", "FILTER_SCOPE", "GRAIN_MISMATCH", "JOIN_FANOUT"),
    )


def _fanout_case(spec: DomainSpec) -> DiversityCase:
    family = "F03"
    parent_name = f"{spec.domain_id.lower()}_parent_scope"
    parent_columns = tuple((name, "text") for name in spec.key_columns) + ((spec.status_column, "text"),)
    parent = TableSpec(
        parent_name,
        parent_columns,
        (spec.key_values + (spec.required_status,),),
        spec.key_columns,
        (),
    )
    tables: list[TableSpec] = [parent]
    relations: list[dict[str, Any]] = [{
        "role": "parent_scope", "table": parent_name, "kind": "COMPOSITE_PARENT" if len(spec.key_columns) > 1 else "PARENT",
        "key_columns": list(spec.key_columns), "event_key_columns": [], "parent_key_columns": [],
    }]
    joins: list[str] = []
    metric_specs: list[tuple[str, str, str, str]] = []
    expected: list[Any] = list(spec.key_values)
    aliases = ("a", "b", "c")
    for index, (role, value_column, aggregation) in enumerate(spec.child_specs):
        child_name = f"{spec.domain_id.lower()}_{role}"
        child_id = role.rstrip("s") + "_id"
        columns = ((child_id, "text"),) + tuple((name, "text") for name in spec.key_columns) + ((value_column, "bigint"),)
        rows = tuple(
            (f"{role.upper()}-{row_index}",) + spec.key_values + (10 * (index + 1) + row_index,)
            for row_index in (1, 2)
        )
        fk = (
            f"FOREIGN KEY ({', '.join(spec.key_columns)}) REFERENCES {SCHEMA}.{parent_name} ({', '.join(spec.key_columns)})",
            f"CHECK ({value_column} >= 0)",
        )
        tables.append(TableSpec(child_name, columns, rows, (child_id,), fk))
        relations.append({
            "role": role, "table": child_name, "kind": "CHILD",
            "key_columns": [child_id], "event_key_columns": [], "parent_key_columns": list(spec.key_columns),
        })
        alias = aliases[index]
        condition = " AND ".join(f"{alias}.{key} = p.{key}" for key in spec.key_columns)
        joins.append(f"JOIN {SCHEMA}.{child_name} {alias} ON {condition}")
        output = f"{role}_metric"
        metric_specs.append((aggregation, value_column, output, role))
        values = [10 * (index + 1) + row_index for row_index in (1, 2)]
        expected.append(_aggregate(aggregation, values))
    key_projection = [f"p.{name}" for name in spec.key_columns]
    projections = key_projection + [
        _metric_sql(kind, f"{aliases[index]}.{source}", output)
        for index, (kind, source, output, _role) in enumerate(metric_specs)
    ]
    group_sql = ", ".join(key_projection)
    observed_sql = (
        f"SELECT {', '.join(projections)} FROM {SCHEMA}.{parent_name} p {' '.join(joins)} "
        f"WHERE p.{spec.status_column} = '{spec.required_status}' GROUP BY {group_sql} ORDER BY {group_sql}"
    )
    reference = {
        "columns": list(spec.key_columns) + [row[2] for row in metric_specs],
        "rows": [expected],
    }
    protected = tuple(row[2] for row in metric_specs[1:])
    contract = _base_contract(
        spec,
        family,
        relations,
        metric_specs,
        [f"p.{name}" for name in spec.key_columns],
        [{
            "policy_id": f"SDR3-{spec.domain_id}-ACTIVE-SCOPE",
            "predicate_sql": f"p.{spec.status_column} = '{spec.required_status}'",
            "scope": "query/root",
        }],
        protected,
    )
    return _finish(
        spec, family, tables, observed_sql, contract, {"role_inventories": []},
        reference, metric_specs[0][2], protected, "DIRECT_MULTI_CHILD_JOIN_FANOUT",
        ("DUPLICATE_CHILD_EVENT", "WRONG_FILTER", "WRONG_GRAIN", "LEGITIMATE_CROSS_PRODUCT"),
    )


def _filter_rows(spec: DomainSpec) -> list[dict[str, Any]]:
    rows = []
    for index in range(6):
        row: dict[str, Any] = {
            spec.row_key: f"FLT-{spec.domain_id}-{index + 1}",
            spec.dim_a: f"{spec.dim_a.upper()}-{index % 2 + 1}",
            spec.dim_b: f"{spec.dim_b.upper()}-{index % 3 + 1}",
            spec.measure: 7 * (index + 1),
            spec.quantity: index + 1,
            spec.status_column: spec.required_status if index % 2 == 0 else spec.wrong_status,
        }
        row.update(dict(zip(spec.key_columns, spec.key_values)))
        rows.append(row)
    return rows


def _filter_case(spec: DomainSpec) -> DiversityCase:
    family = "F04"
    table_name = f"{spec.domain_id.lower()}_filter_scope"
    rows = _filter_rows(spec)
    groups = [spec.dim_a] if spec.domain_id in {"COMMERCE", "CARE", "MANUFACTURING"} else [spec.dim_b]
    metric_options = {
        "COMMERCE": (("SUM", spec.measure, "settled_amount"), ("COUNT", spec.row_key, "settled_rows")),
        "LOGISTICS": (("COUNT", spec.row_key, "delivered_rows"), ("SUM", spec.measure, "delivered_weight")),
        "CARE": (("SUM", spec.quantity, "billable_units"), ("MAX", spec.measure, "charge_peak")),
        "ENERGY": (("SUM", spec.measure, "valid_energy"), ("MIN", spec.quantity, "sample_floor")),
        "MANUFACTURING": (("SUM", spec.quantity, "complete_quantity"), ("COUNT", spec.row_key, "complete_rows")),
        "EDUCATION": (("COUNT", spec.row_key, "eligible_rows"), ("SUM", spec.measure, "eligible_minutes")),
    }
    metrics = metric_options[spec.domain_id]
    group_sql = ", ".join(f"d.{name}" for name in groups)
    projection = [f"d.{name}" for name in groups] + [
        _metric_sql(kind, f"d.{source}", output) for kind, source, output in metrics
    ]
    observed_sql = (
        f"SELECT {', '.join(projection)} FROM {SCHEMA}.{table_name} d "
        f"WHERE d.{spec.status_column} = '{spec.wrong_status}' "
        f"GROUP BY {group_sql} ORDER BY {group_sql}"
    )
    reference = _group_result(
        rows, groups, metrics,
        predicate=lambda row: row[spec.status_column] == spec.required_status,
    )
    columns = (
        ((spec.row_key, "text"),)
        + tuple((name, "text") for name in spec.key_columns)
        + ((spec.dim_a, "text"), (spec.dim_b, "text"), (spec.measure, "bigint"),
           (spec.quantity, "bigint"), (spec.status_column, "text"))
    )
    order = [name for name, _kind in columns]
    table = TableSpec(
        table_name, columns, tuple(tuple(row[name] for name in order) for row in rows),
        (spec.row_key,), (f"CHECK ({spec.measure} >= 0)",),
    )
    protected = (metrics[1][2],)
    contract = _base_contract(
        spec,
        family,
        [{
            "role": "filter_facts", "table": table_name, "kind": "PARENT",
            "key_columns": [spec.row_key], "event_key_columns": [], "parent_key_columns": [],
        }],
        [(kind, source, output, "filter_facts") for kind, source, output in metrics],
        [f"d.{name}" for name in groups],
        [{
            "policy_id": f"SDR3-{spec.domain_id}-STATUS-POLICY",
            "predicate_sql": f"d.{spec.status_column} = '{spec.required_status}'",
            "scope": "query/root",
        }],
        protected,
    )
    return _finish(
        spec, family, (table,), observed_sql, contract, {"role_inventories": []},
        reference, metrics[0][2], protected, "WRONG_BUSINESS_STATUS_PREDICATE",
        ("SOURCE_OMISSION", "DUPLICATE_EVENT", "GRAIN_COLLAPSE", "STATUS_MAPPING_CHANGE"),
    )


def _grain_case(spec: DomainSpec) -> DiversityCase:
    family = "F05"
    table_name = f"{spec.domain_id.lower()}_grain_scope"
    rows = _filter_rows(spec)
    required = spec.dim_a
    observed = spec.dim_b
    metric_options = {
        "COMMERCE": (("SUM", spec.measure, "amount_total"), ("COUNT", spec.row_key, "record_count")),
        "LOGISTICS": (("SUM", spec.measure, "weight_total"), ("MAX", spec.quantity, "package_peak")),
        "CARE": (("COUNT", spec.row_key, "service_count"), ("SUM", spec.measure, "charge_total")),
        "ENERGY": (("SUM", spec.measure, "energy_total"), ("MIN", spec.quantity, "sample_floor")),
        "MANUFACTURING": (("SUM", spec.quantity, "accepted_total"), ("COUNT", spec.row_key, "operation_count")),
        "EDUCATION": (("SUM", spec.measure, "contact_total"), ("MAX", spec.quantity, "activity_peak")),
    }
    metrics = metric_options[spec.domain_id]
    projection = [f"d.{observed} AS grain_key"] + [
        _metric_sql(kind, f"d.{source}", output) for kind, source, output in metrics
    ]
    observed_sql = (
        f"SELECT {', '.join(projection)} FROM {SCHEMA}.{table_name} d "
        f"WHERE d.{spec.measure} >= 0 GROUP BY d.{observed} ORDER BY d.{observed}"
    )
    reference = _group_result(rows, [required], metrics, aliases=["grain_key"])
    columns = (
        ((spec.row_key, "text"),)
        + tuple((name, "text") for name in spec.key_columns)
        + ((spec.dim_a, "text"), (spec.dim_b, "text"), (spec.measure, "bigint"),
           (spec.quantity, "bigint"), (spec.status_column, "text"))
    )
    order = [name for name, _kind in columns]
    table = TableSpec(
        table_name, columns, tuple(tuple(row[name] for name in order) for row in rows),
        (spec.row_key,), (f"CHECK ({spec.measure} >= 0)",),
    )
    protected = (metrics[1][2],)
    contract = _base_contract(
        spec,
        family,
        [{
            "role": "grain_facts", "table": table_name, "kind": "PARENT",
            "key_columns": [spec.row_key], "event_key_columns": [], "parent_key_columns": [],
        }],
        [(kind, source, output, "grain_facts") for kind, source, output in metrics],
        [f"d.{required}"],
        [{
            "policy_id": f"SDR3-{spec.domain_id}-NONNEGATIVE",
            "predicate_sql": f"d.{spec.measure} >= 0",
            "scope": "query/root",
        }],
        protected,
    )
    return _finish(
        spec, family, (table,), observed_sql, contract, {"role_inventories": []},
        reference, metrics[0][2], protected, "DECLARED_GRAIN_REPLACED_BY_DIFFERENT_BUSINESS_DIMENSION",
        ("FILTER_SCOPE", "DUPLICATE_EVENT", "JOIN_FANOUT", "INTENTIONAL_DRILLDOWN"),
    )


def diversity_cases() -> list[DiversityCase]:
    cases: list[DiversityCase] = []
    for spec in DOMAINS:
        cases.extend((
            _event_case(spec, "F01"),
            _event_case(spec, "F02"),
            _fanout_case(spec),
            _filter_case(spec),
            _grain_case(spec),
        ))
    ids = [case.group_id for case in cases]
    actual = [case.actual_structural_fingerprint for case in cases]
    if len(cases) != 30 or len(ids) != len(set(ids)) or len(actual) != len(set(actual)):
        raise RuntimeError("STRUCTURAL_DIVERSITY_DESIGN_COLLISION")
    return cases


def static_concordance(
    registry_rows: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    cases = diversity_cases()
    new_records: list[dict[str, Any]] = []
    registry_signatures = {
        str(row.get("identities", {}).get("structural_signature_sha256"))
        for row in registry_rows
        if isinstance(row.get("identities"), Mapping)
        and row.get("identities", {}).get("structural_signature_sha256")
    }
    registry_identity_counts = Counter(
        str(row.get("identities", {}).get("identity_status", "UNKNOWN"))
        if isinstance(row.get("identities"), Mapping) else "UNKNOWN"
        for row in registry_rows
    )
    historical_unknown = sum(
        count for status, count in registry_identity_counts.items()
        if status != "COMPLETE_STRUCTURAL_IDENTITY"
    )
    overlaps: list[dict[str, Any]] = []
    for case in cases:
        identities = design_identities(case.observed_sql, case.contract)
        signature = identities.get("structural_signature_sha256")
        if signature in registry_signatures:
            overlaps.append({"group_id": case.group_id, "structural_signature_sha256": signature})
        new_records.append({
            "registry_design_id": "SDR3-DESIGN-" + case.group_id,
            "primary_source_path": "research/protocol/structural_diversity_r3_recovery_01.json",
            "identities": identities,
            "dependency_tokens": {
                "parent": [case.parent_world_id],
                "recipe": [case.recipe_id],
                "declared_component": [case.dependency_component_id],
            },
            "split": case.split,
            "family": case.family,
            "group_id": case.group_id,
        })
    edges, components = dependency_components(new_records)
    split_components = {
        split: sorted({components[row["registry_design_id"]] for row in new_records if row["split"] == split})
        for split in ("TRAIN", "VALIDATION")
    }
    component_overlap = sorted(set(split_components["TRAIN"]) & set(split_components["VALIDATION"]))
    family_split_counts = {
        family: {
            split: sum(case.family == family and case.split == split for case in cases)
            for split in ("TRAIN", "VALIDATION")
        }
        for family in FAMILIES
    }
    positive_control = cases[0]
    renamed_sql = positive_control.observed_sql.replace(SCHEMA + ".", "renamed_schema.").replace(" e ", " z ")
    renamed_contract = deepcopy(positive_control.contract)
    for relation in renamed_contract["relations"]:
        relation["table"] = "renamed_" + str(relation["table"])
    # Alias-only equivalence is evaluated separately because physical catalog
    # renaming is provenance, not semantic equivalence under this normalizer.
    alias_sql = positive_control.observed_sql.replace("e.", "z.").replace(" e ", " z ")
    original_identity = design_identities(positive_control.observed_sql, positive_control.contract)
    alias_identity = design_identities(alias_sql, positive_control.contract)
    negative_sql = positive_control.observed_sql.replace("SUM(", "MAX(", 1)
    negative_identity = design_identities(negative_sql, positive_control.contract)
    normalizer_controls = {
        "positive_alias_equivalence": original_identity.get("structural_signature_sha256") == alias_identity.get("structural_signature_sha256"),
        "negative_operator_separation": original_identity.get("structural_signature_sha256") != negative_identity.get("structural_signature_sha256"),
        "physical_rename_is_not_silently_equated": design_identities(renamed_sql, renamed_contract).get("structural_signature_sha256") != original_identity.get("structural_signature_sha256"),
    }
    reasons: list[str] = []
    if overlaps:
        reasons.append("CURRENT_REGISTRY_STRUCTURAL_SIGNATURE_OVERLAP")
    if component_overlap:
        reasons.append("PROJECTED_COMPONENT_SPLIT_OVERLAP")
    if len(split_components["TRAIN"]) != 4 or len(split_components["VALIDATION"]) != 2:
        reasons.append("PROJECTED_NEW_COMPONENT_TARGET_NOT_MET")
    if not all(normalizer_controls.values()):
        reasons.append("NORMALIZER_EQUIVALENCE_CONTROL_FAILED")
    return {
        "schema_version": "datasentinel-structural-diversity-static-concordance-1.0.0",
        "claim_status": "MEASURED",
        "status": "PASS" if not reasons else "FAIL",
        "reasons": reasons,
        "registry_records_checked": len(registry_rows),
        "registry_identity_status_counts": dict(sorted(registry_identity_counts.items())),
        "historical_incomplete_or_unknown_records": historical_unknown,
        "global_zero_overlap_claim": (
            "NOT_VERIFIED_HISTORICAL_IDENTITY_GAPS"
            if historical_unknown else "MEASURED_NO_STRUCTURAL_SIGNATURE_MATCH"
        ),
        "new_group_count": len(cases),
        "new_split_counts": dict(sorted(Counter(case.split for case in cases).items())),
        "family_split_counts": family_split_counts,
        "unique_design_structural_fingerprints": len({case.design_structural_fingerprint for case in cases}),
        "unique_actual_structural_fingerprints": len({case.actual_structural_fingerprint for case in cases}),
        "current_registry_structural_signature_overlaps": overlaps,
        "normalizer_controls": normalizer_controls,
        "projected_dependency_graph": {
            "edge_count": len(edges),
            "edge_relation_counts": dict(sorted(Counter(row["relation"] for row in edges).items())),
            "TRAIN_components": split_components["TRAIN"],
            "VALIDATION_components": split_components["VALIDATION"],
            "component_overlap": component_overlap,
        },
        "worlds_materialized": 0,
        "models_fitted": 0,
        "pilot_groups_opened": 0,
    }


def provision_development(root: Path, cases: Sequence[DiversityCase]) -> dict[str, Any]:
    require_actual_pipeline_b_t_pass(DEFAULT_GATE_B_ACTUAL_ARTIFACT)
    statements = 0
    rows_written = 0
    with connect(root) as connection:
        with connection.cursor() as cursor:
            cursor.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(SCHEMA)))
            cursor.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(SCHEMA)))
            statements += 2
            for case in cases:
                for table in case.tables:
                    definitions = [
                        sql.SQL("{} {}").format(sql.Identifier(name), sql.SQL(kind))
                        for name, kind in table.columns
                    ]
                    definitions.append(sql.SQL("PRIMARY KEY ({})").format(
                        sql.SQL(",").join(sql.Identifier(name) for name in table.primary_key)
                    ))
                    definitions.extend(sql.SQL(item) for item in table.constraints)
                    cursor.execute(sql.SQL("CREATE TABLE {}.{} ({})").format(
                        sql.Identifier(SCHEMA), sql.Identifier(table.name), sql.SQL(",").join(definitions)
                    ))
                    statements += 1
                    columns = sql.SQL(",").join(sql.Identifier(name) for name, _kind in table.columns)
                    placeholders = sql.SQL(",").join(sql.Placeholder() for _ in table.columns)
                    cursor.executemany(sql.SQL("INSERT INTO {}.{} ({}) VALUES ({})").format(
                        sql.Identifier(SCHEMA), sql.Identifier(table.name), columns, placeholders,
                    ), table.rows)
                    statements += len(table.rows)
                    rows_written += len(table.rows)
        connection.commit()
    return {
        "claim_status": "MEASURED",
        "backend": "POSTGRESQL",
        "schema": SCHEMA,
        "group_count": len(cases),
        "table_count": sum(len(case.tables) for case in cases),
        "driver_statements": statements,
        "rows_written": rows_written,
        "sandbox_only": True,
        "source_database_written": False,
    }


def snapshot_attestation(root: Path, cases: Sequence[DiversityCase]) -> dict[str, Any]:
    table_names = sorted({table.name for case in cases for table in case.tables})
    content: dict[str, Any] = {}
    with connect(root) as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT table_name,column_name,data_type,ordinal_position "
                "FROM information_schema.columns WHERE table_schema=%s "
                "ORDER BY table_name,ordinal_position", (SCHEMA,),
            )
            catalog = [list(row) for row in cursor.fetchall()]
            for table in table_names:
                cursor.execute(sql.SQL("SELECT * FROM {}.{} ORDER BY 1").format(
                    sql.Identifier(SCHEMA), sql.Identifier(table),
                ))
                content[table] = {
                    "columns": [str(item.name) for item in cursor.description or ()],
                    "rows": [list(row) for row in cursor.fetchall()],
                }
    return {
        "snapshot_id": "SDR3-SNAPSHOT-" + digest(content)[:20].upper(),
        "snapshot_digest": digest(content),
        "catalog_digest": digest(catalog),
        "table_count": len(table_names),
    }


def _execute(root: Path, statement: str) -> tuple[list[str], list[list[Any]]]:
    with connect(root) as connection:
        with connection.cursor() as cursor:
            cursor.execute("BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            cursor.execute("SET LOCAL statement_timeout='6000ms'")
            cursor.execute(statement)
            columns = [str(item.name) for item in cursor.description or ()]
            rows = [
                [int(value) if isinstance(value, Decimal) and value == value.to_integral() else value for value in row]
                for row in cursor.fetchall()
            ]
            cursor.execute("ROLLBACK")
    return columns, rows


def public_incidents(
    root: Path,
    cases: Sequence[DiversityCase],
    attestation: Mapping[str, Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    runtime: list[dict[str, Any]] = []
    broker: list[dict[str, Any]] = []
    for case in cases:
        columns, rows = _execute(root, case.observed_sql)
        observed_document = {"columns": columns, "rows": rows}
        if observed_document == case.reference_result:
            raise RuntimeError("DIVERSITY_CASE_NOT_DISCREPANT:" + case.group_id)
        common = {
            "incident_id": case.incident_id,
            "source": {
                "connector_id": CONNECTOR_ID,
                "snapshot_id": attestation["snapshot_id"],
                "snapshot_digest": attestation["snapshot_digest"],
                "catalog_digest": attestation["catalog_digest"],
                "source_type": "SYNTHETIC_LOCAL",
            },
            "observed_sql": case.observed_sql,
            "contract": deepcopy(case.contract),
            "symptom": {
                "target_metric": case.target_metric,
                "state": "TARGET_DISCREPANT",
                "observed_result_digest": digest(observed_document),
                "authorized_expected_result": None,
            },
            "authorized_evidence": deepcopy(case.authorized_evidence),
            "registration": {
                "plan_id": "PLAN-" + case.incident_id,
                "contract_version": str(case.contract["contract_id"]),
                "registered_at_utc": "2026-12-06T00:00:00+00:00",
                "allowed_families": list(FAMILIES),
            },
        }
        runtime.append(common)
        trusted = deepcopy(common)
        trusted["symptom"]["authorized_expected_result"] = {
            "reference_id": "REF-" + case.group_id,
            "provenance": "INDEPENDENT_CONTROL_CALCULATION",
            **deepcopy(case.reference_result),
            "digest": digest(case.reference_result),
        }
        broker.append(trusted)
        if [row["candidate_id"] for row in derive_public_candidates(common)] != [
            row["candidate_id"] for row in derive_public_candidates(trusted)
        ]:
            raise RuntimeError("REFERENCE_AFFECTED_CANDIDATE_GENERATION:" + case.group_id)
    return runtime, broker


def case_manifest(cases: Iterable[DiversityCase]) -> list[dict[str, Any]]:
    return [{
        "group_id": case.group_id,
        "incident_id": case.incident_id,
        "blueprint_id": case.blueprint_id,
        "parent_world_id": case.parent_world_id,
        "recipe_id": case.recipe_id,
        "split": case.split,
        "dependency_component_id": case.dependency_component_id,
        "family": case.family,
        "design_structural_fingerprint": case.design_structural_fingerprint,
        "actual_structural_fingerprint": case.actual_structural_fingerprint,
        "business_structure": deepcopy(case.business_structure),
        "table_count": len(case.tables),
        "row_count": sum(len(table.rows) for table in case.tables),
        "reference_calculation": "PYTHON_RECORD_CALCULATION_NO_REFERENCE_SQL_REPAIR",
    } for case in cases]
