"""Exact topology and F01-F05 capability semantics for the typed IR."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Mapping

from .contracts import ValidatedContract, validate_contract
from .ir import TypedQueryIR


@dataclass(frozen=True)
class TopologyCapability:
    topology: str
    observed: bool
    status: str
    reason_codes: tuple[str, ...]


@dataclass(frozen=True)
class FamilyCapability:
    family: str
    detection: str
    diagnosis: str
    verification: str
    auto_repair_authorized: bool
    reason_codes: tuple[str, ...]


def _topology(topology: str, observed: bool, resolved: bool, *reasons: str) -> TopologyCapability:
    if not observed:
        return TopologyCapability(topology, False, "NOT_OBSERVED", tuple(reasons) or ("QUERY_DOES_NOT_USE_TOPOLOGY",))
    return TopologyCapability(topology, True, "SUPPORTED_OBSERVED" if resolved else "UNSUPPORTED_OBSERVED", tuple(reasons))


def build_capability_manifest(ir: TypedQueryIR) -> dict[str, Any]:
    """Report support only for grammar observed and resolved in this query."""

    root_relations = [row for row in ir.relations if row.scope_path == "query/root"]
    direct_observed = any(row.source_type == "PHYSICAL" for row in root_relations)
    composite = [row for row in ir.joins if row.composite_key]
    bridge = [row for row in ir.joins if row.touches_bridge]
    unresolved_join = any(row.unresolved_predicates for row in ir.joins)
    rows = (
        _topology("DIRECT_SELECT", direct_observed, direct_observed and not ir.unknown_edges, "ALL_PUBLIC_RELATIONS_AND_COLUMNS_MUST_RESOLVE"),
        _topology("CTE_DERIVED", ir.has_cte, ir.has_cte and not ir.has_recursive_cte and not ir.unknown_edges, "RECURSIVE_CTE_UNSUPPORTED" if ir.has_recursive_cte else "CTE_OUTPUT_LINEAGE_RESOLVED"),
        _topology("SUBQUERY_DERIVED", ir.has_subquery, ir.has_subquery and not ir.unknown_edges, "SUBQUERY_OUTPUT_LINEAGE_MUST_RESOLVE"),
        _topology("COMPOSITE_EQUI_JOIN", bool(composite), bool(composite) and not unresolved_join, "TWO_OR_MORE_RESOLVED_EQUI_KEYS"),
        _topology("BRIDGE_MULTI_STAGE", bool(bridge), bool(bridge) and not unresolved_join, "DECLARED_BRIDGE_ROLE_AND_KEYS_REQUIRED"),
        TopologyCapability(
            "WINDOW_DEDUP",
            ir.has_window,
            "UNSUPPORTED_OBSERVED" if ir.has_window else "NOT_OBSERVED",
            ("SAFE_WINDOW_DEDUP_SEMANTICS_NOT_ESTABLISHED",),
        ),
    )
    global_reasons: list[str] = []
    if ir.statement_type != "SELECT":
        global_reasons.append("ROOT_NOT_PLAIN_SELECT")
    if ir.has_set_operation:
        global_reasons.append("SET_OPERATION_UNSUPPORTED")
    if ir.unknown_edges:
        global_reasons.append("UNRESOLVED_LINEAGE_EDGES")
    if ir.contract_warnings:
        global_reasons.append("CONTRACT_SEMANTICS_INCOMPLETE")
    return {
        "schema_version": "remediation-v2-capability-manifest-1.0.0",
        "claim_status": "PROJECT_DESIGN",
        "sql_identity_sha256": ir.sql_identity_sha256,
        "status": "ANALYZED" if not global_reasons else "ANALYZED_WITH_ABSTENTIONS",
        "topologies": [asdict(row) for row in rows],
        "unknown_edges": list(ir.unknown_edges),
        "contract_warnings": list(ir.contract_warnings),
        "global_reason_codes": global_reasons,
        "arbitrary_dynamic_sql_supported": False,
    }


def _proof_valid(proof: Mapping[str, Any] | None) -> bool:
    if not isinstance(proof, Mapping):
        return False
    return all(proof.get(field) is True for field in (
        "exact_candidate_identity",
        "bound_receipt_graph",
        "candidate_local_intervention",
        "independent_protected_controls",
        "alternatives_excluded_within_declared_scope",
    ))


def _event_evidence_valid(evidence: Mapping[str, Any] | None) -> bool:
    if not isinstance(evidence, Mapping):
        return False
    return all(evidence.get(field) is True for field in (
        "authorized",
        "exact_key_multiset",
        "provenance_bound",
        "snapshot_bound",
        "coverage_complete",
        "ttl_valid",
    ))


def _family(
    family: str,
    detection: str,
    diagnosis: str,
    proof: Mapping[str, Any] | None,
    *reasons: str,
) -> FamilyCapability:
    verification = "VERIFIED_IN_SCOPE" if _proof_valid(proof) and diagnosis == "EXACT_OPERATOR_LOCALIZED" else "NOT_VERIFIED"
    proof_reasons = () if verification == "VERIFIED_IN_SCOPE" else ("BOUND_CANDIDATE_LOCAL_UNIQUENESS_PROOF_REQUIRED",)
    return FamilyCapability(family, detection, diagnosis, verification, False, tuple(dict.fromkeys((*reasons, *proof_reasons))))


def build_fault_family_matrix(
    ir: TypedQueryIR,
    contract_value: Mapping[str, Any],
    *,
    event_evidence: Mapping[str, Any] | None = None,
    candidate_proofs: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build F01-F05 stages without converting static risk into a verdict."""

    contract: ValidatedContract = validate_contract(contract_value)
    candidate_proofs = candidate_proofs or {}
    rows: list[FamilyCapability] = []
    event_ok = _event_evidence_valid(event_evidence)
    for family, field in (("F01", "duplicate_keys"), ("F02", "missing_keys")):
        if not event_ok:
            rows.append(_family(
                family,
                "EVIDENCE_REQUIRED",
                "NOT_LOCALIZED",
                candidate_proofs.get(family),
                "AUTHORIZED_EXACT_KEY_MULTISET_REQUIRED",
                "COUNT_ONLY_IS_NOT_IDENTITY_EVIDENCE",
            ))
            continue
        keys = event_evidence.get(field, ()) if isinstance(event_evidence, Mapping) else ()
        detected = bool(keys)
        rows.append(_family(
            family,
            "DISCREPANCY_DETECTED" if detected else "CLEAN_CONTROL_WITHIN_BOUND_INVENTORY",
            "EXACT_OPERATOR_LOCALIZED" if detected else "NO_CAUSE_TO_LOCALIZE",
            candidate_proofs.get(family),
            "EXACT_KEY_MULTIPLICITY_BOUND",
            "SOURCE_DATA_REPAIR_NOT_AUTHORIZED",
        ))

    root = next(scope for scope in ir.scopes if scope.path == "query/root")
    root_metric_roles = [set(origin.role for origin in row.origins) for row in ir.metric_lineage if row.aggregate]
    aggregate_branches = set().union(*root_metric_roles) if root_metric_roles else set()
    direct_many_roles = {
        row.role for row in ir.relations
        if row.scope_path == "query/root" and row.kind in {"CHILD", "EVENT_FACT", "RESERVATION_FACT", "BRIDGE", "FACT", "PAYMENT_FACT", "ADJUSTMENT_FACT"}
    }
    risky_joins = [row for row in ir.joins if row.scope_path == "query/root" and not row.unresolved_predicates]
    f03_risk = len(aggregate_branches & direct_many_roles) >= 2 and len(risky_joins) >= 2
    rows.append(_family(
        "F03",
        "STRUCTURAL_FANOUT_RISK" if f03_risk else "NO_STATIC_FANOUT_RISK_ESTABLISHED",
        "EXACT_OPERATOR_LOCALIZED" if f03_risk else "NOT_LOCALIZED",
        candidate_proofs.get("F03"),
        "STATIC_RISK_IS_NOT_OBSERVED_FAULT",
        "ACTUAL_POSTGRESQL_COUNTEREXAMPLE_AND_CONTROLS_REQUIRED",
    ))

    if contract.eligible_status is None or contract.status_column is None:
        rows.append(_family(
            "F04", "CONTRACT_INCOMPLETE", "NOT_LOCALIZED", candidate_proofs.get("F04"),
            "ELIGIBLE_STATUS_AND_STATUS_COLUMN_REQUIRED",
        ))
    else:
        status_origins = [origin for origin in root.filter_origins if origin.column.lower() == contract.status_column.lower()]
        rows.append(_family(
            "F04",
            "FILTER_OPERATOR_OBSERVED" if status_origins else "REQUIRED_FILTER_NOT_OBSERVED",
            "EXACT_OPERATOR_LOCALIZED" if status_origins else "NOT_LOCALIZED",
            candidate_proofs.get("F04"),
            "LITERAL_AND_EXCEPTION_SEMANTICS_REQUIRE_CONTRACT_COMPARISON",
        ))

    if contract.cohort_key is None:
        rows.append(_family(
            "F05", "CONTRACT_INCOMPLETE", "NOT_LOCALIZED", candidate_proofs.get("F05"),
            "DECLARED_COHORT_OR_GROUP_GRAIN_REQUIRED",
        ))
    else:
        cohort_output = next((row for row in root.output_lineage if row.output_name.lower() == contract.cohort_key.lower()), None)
        group_matches = bool(cohort_output and set(cohort_output.origins) == set(root.group_origins) and root.group_origins)
        rows.append(_family(
            "F05",
            "DECLARED_GROUP_GRAIN_OBSERVED" if group_matches else "GROUP_GRAIN_MISMATCH_OR_UNRESOLVED",
            "EXACT_OPERATOR_LOCALIZED" if root.group_origins else "NOT_LOCALIZED",
            candidate_proofs.get("F05"),
            "EXTRANEOUS_GROUP_KEYS_ARE_NOT_EQUIVALENT",
            "AGGREGATE_SEMANTICS_REQUIRE_INDEPENDENT_REFERENCE",
        ))

    return {
        "schema_version": "remediation-v2-fault-family-matrix-1.0.0",
        "claim_status": "PROJECT_DESIGN",
        "sql_identity_sha256": ir.sql_identity_sha256,
        "families": [asdict(row) for row in rows],
        "runtime_hidden_gold_required": False,
        "verification_decided_by_ranker": False,
    }
