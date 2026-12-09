from __future__ import annotations

from copy import deepcopy
from pathlib import Path

import pytest

from research.advanced_research_v1.business_ranking import (
    BusinessRankingError,
    rank_business_aware,
    rank_technical,
    score_business_context,
)
from research.advanced_research_v1.design_audit import audit_locked_design_inventory
from research.independent_engine_v1.public import derive_public_candidates, digest


ROOT = Path(__file__).resolve().parents[1]


def _incident() -> dict:
    contract = {
        "contract_id": "AGR-BUSINESS-RANK-V1",
        "pipeline": "SUBSCRIPTION_BILLING",
        "cohort_scope": "ACTIVE_CYCLES",
        "relations": [
            {"role": "cycles", "table": "billing_cycles", "kind": "PARENT", "key_columns": ["cycle_id"], "event_key_columns": [], "parent_key_columns": []},
            {"role": "charges", "table": "charges", "kind": "EVENT_FACT", "key_columns": ["row_id"], "event_key_columns": ["charge_key"], "parent_key_columns": ["cycle_id"]},
        ],
        "metrics": [
            {"metric_id": "charge_total", "unit": "CENTS", "grain": "plan_tier", "aggregation": "SUM", "source_roles": ["charges"], "sources": ["amount"]},
            {"metric_id": "charge_count", "unit": "EVENTS", "grain": "plan_tier", "aggregation": "COUNT", "source_roles": ["charges"], "sources": ["charge_key"]},
        ],
        "protected_metrics": ["charge_count"],
        "required_group_by": ["b.plan_tier"],
        "required_predicates": [{"policy_id": "POSTED", "predicate_sql": "c.status = 'POSTED'", "scope": "query/root"}],
        "candidate_scope_complete": True,
        "report_mappings": ["BILLING_REPORT"],
    }
    sql = "SELECT b.region, SUM(c.amount)::bigint AS charge_total, COUNT(c.charge_key)::bigint AS charge_count FROM agr.billing_cycles b JOIN agr.charges c ON c.cycle_id=b.cycle_id WHERE c.status <> 'POSTED' GROUP BY b.region ORDER BY b.region"
    observed = {"columns": ["region", "charge_total", "charge_count"], "rows": [["N", 10, 1]]}
    inventory = {
        "role": "charges", "complete": True, "declaration_id": "AGR-INV-CHARGES",
        "expected_columns": ["charge_key", "multiplicity"],
        "expected_rows": [["C1", 1]],
    }
    return {
        "incident_id": "AGR-BUSINESS-RANK-INCIDENT",
        "source": {
            "connector_id": "AGR-CONNECTOR", "snapshot_id": "AGR-SNAPSHOT",
            "snapshot_digest": "1" * 64, "catalog_digest": "2" * 64,
            "source_type": "SYNTHETIC_LOCAL",
        },
        "observed_sql": sql,
        "contract": contract,
        "symptom": {
            "target_metric": "charge_total", "state": "TARGET_DISCREPANT",
            "observed_result_digest": digest(observed), "authorized_expected_result": None,
        },
        "authorized_evidence": {"role_inventories": [inventory]},
        "registration": {
            "plan_id": "AGR-BUSINESS-PLAN", "contract_version": "AGR-BUSINESS-RANK-V1",
            "registered_at_utc": "2026-12-08T00:00:00Z",
            "allowed_families": ["F01", "F02", "F03", "F04", "F05"],
        },
    }


def test_business_ranker_uses_contract_mismatch_and_inventory_not_family_prior() -> None:
    incident = _incident()
    candidates = derive_public_candidates(incident)
    scored = score_business_context(incident, candidates)
    by_family = {next(row["family"] for row in candidates if row["candidate_id"] == score.candidate_id): score for score in scored}
    assert by_family["F04"].business_score > 0
    assert by_family["F05"].business_score > 0
    assert by_family["F01"].business_score == by_family["F02"].business_score
    assert all(row.can_set_verdict is False for row in [rank_business_aware(incident, candidates)])


def test_business_ranker_retains_every_candidate_and_explains_unresolved_context() -> None:
    incident = _incident()
    candidates = derive_public_candidates(incident)
    modified = deepcopy(candidates)
    modified[0]["relation_roles"] = ["undeclared"]
    result = rank_business_aware(incident, modified)
    assert set(result.ordered_candidate_ids) == {row["candidate_id"] for row in modified}
    affected = next(row for row in result.scores if row.candidate_id == modified[0]["candidate_id"])
    assert "UNDECLARED_RELATION_ROLE" in affected.unresolved_context
    assert result.role == "RANKING_ONLY"


def test_business_ranker_is_invariant_to_candidate_input_order() -> None:
    incident = _incident()
    candidates = derive_public_candidates(incident)
    assert rank_business_aware(incident, candidates).ordered_candidate_ids == rank_business_aware(incident, list(reversed(candidates))).ordered_candidate_ids


def test_technical_baseline_is_separate_and_validates_inventory() -> None:
    candidates = derive_public_candidates(_incident())
    assert set(rank_technical(candidates)) == {row["candidate_id"] for row in candidates}
    with pytest.raises(BusinessRankingError, match="CANDIDATE_INVENTORY_INVALID"):
        rank_technical([candidates[0], candidates[0]])


def test_hidden_answer_field_is_rejected_before_business_scoring() -> None:
    incident = _incident()
    incident["gold_label"] = "F04"
    with pytest.raises(Exception, match="PUBLIC_INCIDENT_FIELDS_INVALID"):
        score_business_context(incident, [{"candidate_id": "x", "technical_score": 1}])


def test_filter_and_grain_candidates_bind_scoped_physical_object_identity() -> None:
    candidates = derive_public_candidates(_incident())
    by_family = {row["family"]: row for row in candidates}
    assert by_family["F04"]["resolved_objects"] == ["charges@c.status"]
    assert by_family["F04"]["relation_roles"] == ["charges"]
    assert by_family["F04"]["details"]["unresolved_columns"] == []
    assert by_family["F05"]["resolved_objects"] == ["billing_cycles@b.plan_tier"]
    assert by_family["F05"]["relation_roles"] == ["cycles"]


def test_business_ranking_projects_scoped_object_to_declared_physical_table() -> None:
    incident = _incident()
    candidates = derive_public_candidates(incident)
    result = rank_business_aware(incident, candidates)
    f04 = next(row for row in result.scores if next(
        candidate for candidate in candidates if candidate["candidate_id"] == row.candidate_id
    )["family"] == "F04")
    coverage = next(row for row in f04.contributions if row["feature"] == "declared_object_coverage")
    assert coverage["value"] > 0


def test_locked_design_inventory_matches_exact_quota_and_does_not_claim_global_zero_overlap() -> None:
    result = audit_locked_design_inventory(
        ROOT / "research/protocol/advanced_generalization_limitations_01.json",
        global_registry_path=ROOT / "runs/20261206_archival_registry_closure_01/GLOBAL_BENCHMARK_REGISTRY.json",
        prior_public_design_path=ROOT / "docs/research/post_gate_e_completion_next/PROSPECTIVE_PUBLIC_DESIGN_REGISTRY.json",
    )
    assert result["status"] == "PASS_STATIC_ONLY"
    assert result["design_count"] == 30
    assert result["class_counts"]["F01"] == 4
    assert result["class_counts"]["MULTI_FAULT"] == 2
    assert result["global_registry"]["identity_unknown_count"] == 120
    assert result["global_registry"]["global_zero_overlap_claim_permitted"] is False
    assert result["post_materialization_audits_required"]
