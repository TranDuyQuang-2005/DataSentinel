"""Broker-private routing and plan construction without incident answers."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import sqlglot
from sqlglot import exp

from .candidates import CandidateV4, derive_candidates, structural_artifact_sha256
from .event_evidence import evaluate_event_evidence
from .models import ActionSpec, CandidateAssessment, EvidenceProof, MetricSpec, ReceiptPlan, plan_identity
from .patches import generate_scoped_join_patch


def _public_incident_sha256(value: dict[str, Any]) -> str:
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    return hashlib.sha256(payload).hexdigest()


def _hash_sql(sql: str) -> str:
    normalized = sqlglot.parse_one(sql, read="postgres").sql(dialect="postgres", normalize=True, pretty=False)
    return hashlib.sha256(normalized.encode()).hexdigest()


def load_public_bundle(path: str | Path) -> dict[str, dict[str, Any]]:
    value = json.loads(Path(path).read_text(encoding="utf-8"))
    return {row["incident_handle"]: row for row in value["incidents"]}


def load_broker_registry(path: str | Path) -> dict[str, dict[str, Any]]:
    value = json.loads(Path(path).read_text(encoding="utf-8"))
    return {row["incident_handle"]: row for row in value["bindings"]}


@dataclass(frozen=True)
class BrokerPlan:
    plan: ReceiptPlan
    schema: str
    db_role: str
    action_sql: dict[str, str]


def _relation_maps(contract: dict[str, Any]) -> tuple[dict[str, dict[str, Any]], str, list[str]]:
    relations = {str(row["role"]): row for row in contract["relations"]}
    parents = [role for role, row in relations.items() if row.get("kind") == "PARENT"]
    children = [role for role, row in relations.items() if row.get("kind") == "CHILD"]
    if len(parents) != 1 or len(children) < 2:
        raise ValueError("UNSUPPORTED_CONTRACT_RELATIONS")
    return relations, parents[0], children


def _reference_sql(contract: dict[str, Any]) -> dict[str, str]:
    relations, parent_role, child_roles = _relation_maps(contract)
    parent = relations[parent_role]
    parent_table = parent["table"]
    parent_key = parent["parent_key"]
    date_column = contract["cohort_date_column"]
    status_column = contract["status_column"]
    status_value = str(contract["eligible_status"]).replace("'", "''")
    cohort = f"to_char(o.{date_column},'YYYY-MM')"
    orders = (
        f"SELECT {cohort} AS cohort,count(*)::bigint AS m01 "
        f"FROM incident.{parent_table} o WHERE o.{status_column}='{status_value}' "
        "GROUP BY cohort ORDER BY cohort"
    )
    result = {"CHECK_ORDERS": orders}
    role_to_action = {"ITEM": "CHECK_ITEMS", "PAYMENT": "CHECK_PAYMENTS"}
    for role in child_roles:
        row = relations[role]
        action = role_to_action.get(role)
        if action is None:
            raise ValueError("UNSUPPORTED_CHILD_ROLE")
        alias = "i" if role == "ITEM" else "p"
        metrics = []
        for metric, definition in row["metrics"].items():
            if definition["kind"] == "SUM":
                expression = sqlglot.parse_one(definition["expression"], read="postgres")
                for column in expression.find_all(exp.Column):
                    column.set("table", exp.to_identifier(alias))
                metrics.append(f"coalesce(sum({expression.sql(dialect='postgres')}),0)::bigint AS {metric}")
            elif definition["kind"] == "COUNT_ROWS":
                metrics.append(f"count({alias}.*)::bigint AS {metric}")
            else:
                raise ValueError("UNSUPPORTED_CHILD_METRIC_KIND")
        result[action] = (
            f"SELECT {cohort} AS cohort,{','.join(metrics)} "
            f"FROM incident.{parent_table} o LEFT JOIN incident.{row['table']} {alias} "
            f"ON {alias}.{row['parent_key']}=o.{parent_key} "
            f"WHERE o.{status_column}='{status_value}' GROUP BY cohort ORDER BY cohort"
        )
    return result


def _event_inventory_sql(public_incident: dict[str, Any], role: str) -> str:
    """Build a fixed key/cohort/multiplicity probe from the authorized contract."""
    contract = public_incident["contract"]
    relations = {str(row["role"]): row for row in contract["relations"]}
    target = relations[role]
    parent = next(row for row in relations.values() if row.get("kind") == "PARENT")
    identifier = lambda value: '"' + str(value).replace('"', '""') + '"'
    parent_table = identifier(parent["table"])
    parent_key = identifier(parent["parent_key"])
    date_col = identifier(contract["cohort_date_column"])
    status_col = identifier(contract["status_column"])
    status_value = str(contract["eligible_status"]).replace("'", "''")
    cohorts = public_incident["authorized_cohorts"]
    if not isinstance(cohorts, list) or len(set(cohorts)) != len(cohorts):
        raise ValueError("INVALID_EVENT_INVENTORY_COHORTS")
    if any(not isinstance(value, str) or not value for value in cohorts):
        raise ValueError("INVALID_EVENT_INVENTORY_COHORTS")
    cohort_values = ",".join("'" + value.replace("'", "''") + "'" for value in cohorts)
    cohort_filter = f"to_char(ep.{date_col},'YYYY-MM') IN ({cohort_values})" if cohorts else "FALSE"
    parent_filter = f"ep.{status_col}='{status_value}' AND {cohort_filter}"
    columns = [identifier(value) for value in target["event_key_columns"]]
    key_projection = ",".join(f"ev.{column}::text AS {column}" for column in columns)
    key_group = ",".join(f"ev.{column}" for column in columns)
    cohort_expr = f"to_char(ep.{date_col},'YYYY-MM')"
    if target.get("kind") == "PARENT":
        from_sql = f"FROM incident.{parent['table']} ev"
        parent_filter = f"ev.{status_col}='{status_value}' AND to_char(ev.{date_col},'YYYY-MM') IN ({cohort_values})" if cohorts else "FALSE"
        cohort_expr = f"to_char(ev.{date_col},'YYYY-MM')"
        key_projection = ",".join(f"ev.{column}::text AS {column}" for column in columns)
        key_group = ",".join(f"ev.{column}" for column in columns)
    else:
        child_table = identifier(target["table"])
        child_parent_key = identifier(target["parent_key"])
        from_sql = (
            f"FROM incident.{parent['table']} ep JOIN incident.{target['table']} ev "
            f"ON ev.{child_parent_key}=ep.{parent_key}"
        )
    query = (
        f"SELECT {key_projection},{cohort_expr} AS cohort,count(*)::bigint AS physical_count "
        f"{from_sql} WHERE {parent_filter} GROUP BY {key_group},cohort "
        f"ORDER BY cohort,{key_group}"
    )
    return query


def _event_inventory_actions(public_incident: dict[str, Any]) -> tuple[dict[str, str], tuple[ActionSpec, ...]]:
    if (public_incident.get("evidence_scope") != "FULL_RELATIONAL"
            or not all(row.get("event_key_columns") for row in public_incident["contract"]["relations"])):
        return {}, ()
    sql_by_id: dict[str, str] = {}
    specs: list[ActionSpec] = []
    for relation in public_incident["contract"]["relations"]:
        role = str(relation["role"])
        action_id = f"EVENT_INVENTORY_{role}"
        statement = _event_inventory_sql(public_incident, role)
        sql_by_id[action_id] = statement
        specs.append(ActionSpec(action_id, action_id, _hash_sql(statement)))
    return sql_by_id, tuple(specs)


def _harmful_target_only_sql(observed_sql: str, contract: dict[str, Any]) -> str:
    tree = sqlglot.parse_one(observed_sql, read="postgres")
    relations, _, _ = _relation_maps(contract)
    item = relations["ITEM"]
    item_alias = next(
        table.alias_or_name for table in tree.find_all(exp.Table)
        if table.name.lower() == str(item["table"]).lower()
    )
    definition = item["metrics"]["m02"]
    expression = sqlglot.parse_one(definition["expression"], read="postgres")
    for column in expression.find_all(exp.Column):
        column.set("table", exp.to_identifier(item_alias))
    replacement = sqlglot.parse_one(
        f"coalesce(sum(DISTINCT {expression.sql(dialect='postgres')}),0)::bigint AS m02",
        read="postgres",
    )
    projections = []
    for projection in tree.expressions:
        projections.append(replacement if projection.alias_or_name == "m02" else projection)
    tree.set("expressions", projections)
    return tree.sql(dialect="postgres", pretty=False)


def _contract_sha256(contract: dict[str, Any]) -> str:
    payload = json.dumps(contract, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(payload).hexdigest()


def _assess_alternatives(
    candidates: list[CandidateV4], selected: CandidateV4, contract: dict[str, Any],
    public_incident: dict[str, Any], event_integrity: dict[str, Any] | None = None,
) -> tuple[tuple[CandidateAssessment, ...], tuple[EvidenceProof, ...]]:
    """Derive proof inventory from public AST/contract and signed actions only."""
    assessments: list[CandidateAssessment] = []
    proofs: list[EvidenceProof] = []
    contract_hash = _contract_sha256(contract)
    event_integrity = event_integrity or evaluate_event_evidence(public_incident)
    trusted_inventory = (
        event_integrity.get("status") in {"NO_EVENT_DISCREPANCY_IN_SCOPE", "EVENT_INTEGRITY_DISCREPANCY"}
        and event_integrity.get("business_event_integrity_established") is True
        and isinstance(event_integrity.get("source_ledger_sha256"), str)
        and isinstance(event_integrity.get("inventory_sha256"), str)
        and bool(event_integrity.get("receipt_ids"))
    )
    event_action_ids = tuple(sorted(event_integrity.get("action_ids", ())))
    for row in candidates:
        if row.candidate_id == selected.candidate_id:
            continue
        evidence_id = "EV4-" + hashlib.sha256(
            f"{selected.structural_artifact_sha256}|{contract_hash}|{row.candidate_id}".encode()
        ).hexdigest()[:20].upper()
        if row.mechanism == "SINGLE_JOIN_CARDINALITY":
            proofs.append(EvidenceProof(
                evidence_id, row.candidate_id, "SIGNED_ACTION_COMPARISON",
                selected.structural_artifact_sha256, contract_hash,
                ("OBSERVE", "CHECK_ITEMS", "CHECK_PAYMENTS"),
            ))
            assessments.append(CandidateAssessment(
                row.candidate_id, "LOGICALLY_EXCLUDED", (evidence_id,),
                "Both child metric families are discrepant; this one-operator subset cannot explain the complete signed observation.",
            ))
        elif row.mechanism == "FILTER_MISMATCH" and "CHECKED_FILTER_MATCHES_CONTRACT" in row.reasons:
            proofs.append(EvidenceProof(
                evidence_id, row.candidate_id, "STATIC_AST_CONTRACT",
                selected.structural_artifact_sha256, contract_hash, ("OBSERVE",),
            ))
            assessments.append(CandidateAssessment(
                row.candidate_id, "LOGICALLY_EXCLUDED", (evidence_id,),
                "The exact supported eligibility predicate equals the public contract.",
            ))
        elif row.mechanism == "GRAIN_MISMATCH" and "CHECKED_GROUP_MATCHES_DECLARED_GRAIN" in row.reasons:
            proofs.append(EvidenceProof(
                evidence_id, row.candidate_id, "STATIC_AST_CONTRACT",
                selected.structural_artifact_sha256, contract_hash, ("OBSERVE",),
            ))
            assessments.append(CandidateAssessment(
                row.candidate_id, "LOGICALLY_EXCLUDED", (evidence_id,),
                "The exact supported cohort expression equals the public contract.",
            ))
        elif row.mechanism in {"DATA_DUPLICATE_OR_EXTRA", "DATA_MISSING"} and trusted_inventory:
            delta_mechanism = event_integrity.get("supported_mechanism")
            status = "CONTRADICTED" if event_integrity["status"] == "NO_EVENT_DISCREPANCY_IN_SCOPE" or row.mechanism != delta_mechanism else "SUPPORTED"
            proofs.append(EvidenceProof(
                evidence_id, row.candidate_id, "SYNTHETIC_LEDGER_PG_INVENTORY",
                selected.structural_artifact_sha256, contract_hash, event_action_ids,
                event_integrity["source_ledger_sha256"], event_integrity["inventory_sha256"],
                tuple(event_integrity["receipt_ids"]), event_integrity["plan_id"],
                event_integrity["snapshot_sha256"],
            ))
            assessments.append(CandidateAssessment(
                row.candidate_id, status, (evidence_id,),
                "Broker-only sealed synthetic source ledger was compared with receipt-bound PostgreSQL event keys, cohorts, and multiplicities in the authorized scope.",
            ))
        else:
            assessments.append(CandidateAssessment(
                row.candidate_id, "UNTESTED", (), "No discriminating evidence was executed."
            ))
    return tuple(assessments), tuple(proofs)

def _observation_plan(
    public_incident: dict[str, Any], binding: dict[str, Any],
) -> BrokerPlan:
    handle = public_incident["incident_handle"]
    event_sql, event_specs = _event_inventory_actions(public_incident)
    action_sql = {"OBSERVE": public_incident["observed_sql"], **_reference_sql(public_incident["contract"]), **event_sql}
    specs = (
        ActionSpec("OBSERVE", "OBSERVED", _hash_sql(action_sql["OBSERVE"])),
        ActionSpec("CHECK_ORDERS", "INVARIANT_ORDERS", _hash_sql(action_sql["CHECK_ORDERS"])),
        ActionSpec("CHECK_ITEMS", "INVARIANT_ITEMS", _hash_sql(action_sql["CHECK_ITEMS"])),
        ActionSpec("CHECK_PAYMENTS", "INVARIANT_PAYMENTS", _hash_sql(action_sql["CHECK_PAYMENTS"])),
    ) + event_specs
    limits = public_incident["resource_limits"]
    metric_specs = tuple(MetricSpec(**row) for row in public_incident["contract"]["metric_specs"])
    plan = ReceiptPlan(
        "", "4.0.0", handle, "DETECTION_ONLY", public_incident["evidence_scope"],
        ("cohort",), tuple((value,) for value in public_incident["authorized_cohorts"]),
        tuple(public_incident["contract"]["target_metrics"]), metric_specs, specs, (),
        "NOT_VALIDATED", int(limits["max_sql_executions"]), int(limits["max_wall_ms"]),
        int(limits["max_result_rows"]), ("DETECTION_ONLY",), (),
    )
    plan = replace(plan, plan_id=plan_identity(plan))
    return BrokerPlan(plan, binding["schema"], binding["db_role"], action_sql)

def broker_plan(
    public_incident: dict[str, Any], candidate_id: str, registry: dict[str, dict[str, Any]],
    *, event_integrity: dict[str, Any] | None = None,
) -> BrokerPlan:
    handle = public_incident["incident_handle"]
    binding = registry.get(handle)
    if binding is None:
        raise KeyError("UNAUTHORIZED_INCIDENT")
    expected_public_hash = binding.get("public_incident_sha256")
    if expected_public_hash is not None and _public_incident_sha256(public_incident) != expected_public_hash:
        raise PermissionError("PUBLIC_INCIDENT_BUNDLE_HASH_MISMATCH")
    artifact = structural_artifact_sha256(public_incident["observed_sql"], public_incident["contract"])
    if artifact != binding["public_artifact_sha256"]:
        raise PermissionError("PUBLIC_ARTIFACT_HASH_MISMATCH")
    if candidate_id == "DETECTION_ONLY":
        return _observation_plan(public_incident, binding)
    candidates = derive_candidates(public_incident, event_integrity=event_integrity)
    supported = next((row for row in candidates if row.candidate_id == candidate_id), None)
    if supported is None or supported.patch_plan_id != "PATCH4-O-JOIN-PREAGG":
        raise PermissionError("CANDIDATE_NOT_BOUND_TO_SUPPORTED_PLAN")
    safe_sql, patch_metadata = generate_scoped_join_patch(
        public_incident["observed_sql"], public_incident["contract"], supported,
    )
    harmful_sql = _harmful_target_only_sql(public_incident["observed_sql"], public_incident["contract"])
    event_sql, event_specs = _event_inventory_actions(public_incident)
    action_sql = {
        "OBSERVE": public_incident["observed_sql"],
        "PATCH_SAFE": safe_sql,
        "PATCH_HARMFUL": harmful_sql,
        "PATCH_NOOP": public_incident["observed_sql"],
        **_reference_sql(public_incident["contract"]),
        **event_sql,
    }
    patch_hash = hashlib.sha256(json.dumps(patch_metadata, sort_keys=True).encode()).hexdigest()
    specs = (
        ActionSpec("OBSERVE", "OBSERVED", _hash_sql(action_sql["OBSERVE"])),
        ActionSpec("PATCH_SAFE", "INTERVENTION_SAFE", _hash_sql(safe_sql), patch_sha256=patch_hash),
        ActionSpec("PATCH_HARMFUL", "INTERVENTION_HARMFUL_CONTROL", _hash_sql(harmful_sql), patch_sha256=_hash_sql(harmful_sql)),
        ActionSpec("PATCH_NOOP", "INTERVENTION_NOOP_CONTROL", _hash_sql(action_sql["PATCH_NOOP"]), patch_sha256=hashlib.sha256(b"NOOP").hexdigest()),
        ActionSpec("CHECK_ORDERS", "INVARIANT_ORDERS", _hash_sql(action_sql["CHECK_ORDERS"])),
        ActionSpec("CHECK_ITEMS", "INVARIANT_ITEMS", _hash_sql(action_sql["CHECK_ITEMS"])),
        ActionSpec("CHECK_PAYMENTS", "INVARIANT_PAYMENTS", _hash_sql(action_sql["CHECK_PAYMENTS"])),
    ) + event_specs
    metric_specs = tuple(MetricSpec(**row) for row in public_incident["contract"]["metric_specs"])
    limits = public_incident["resource_limits"]
    assessments, evidence = _assess_alternatives(
        candidates, supported, public_incident["contract"], public_incident, event_integrity,
    )
    plan = ReceiptPlan(
        "", "4.0.0", handle, candidate_id, public_incident["evidence_scope"],
        ("cohort",), tuple((value,) for value in public_incident["authorized_cohorts"]),
        tuple(public_incident["contract"]["target_metrics"]), metric_specs, specs,
        assessments, "EXACT_LOCAL_VALIDATED",
        int(limits["max_sql_executions"]), int(limits["max_wall_ms"]), int(limits["max_result_rows"]),
        tuple(row.candidate_id for row in candidates), evidence,
    )
    plan = replace(plan, plan_id=plan_identity(plan))
    return BrokerPlan(plan, binding["schema"], binding["db_role"], action_sql)
