from __future__ import annotations

import json
from pathlib import Path

import pytest

import mvp.remediation_v2_broker as product_broker
from mvp.remediation_v2_app import ApiError, validate_diagnose
from research.remediation_v2_candidates import derive_candidates
from research.remediation_v2_development import _plan
from research.remediation_v2_evidence_validity import (
    audit_duplicate_pilot,
    reclassify_development_labels,
)
from research.remediation_v2_n4_n6 import _n6_outcome_from_actual_result
from research.remediation_v2_pg_engineering import _case_sql
from research.remediation_v2_pilot_evaluator import _order_metrics


ROOT = Path(__file__).resolve().parents[1]
SOURCE_RUN = ROOT / "runs" / "20261204_full_scope_remediation_v2_01"


def _json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def test_all_pilot_incidents_duplicate_exposed_development_after_normalization() -> None:
    development = _json(SOURCE_RUN / "development_public_incidents.json")["incidents"]
    pilot = _json(SOURCE_RUN / "pilot_public_incidents.json")["incidents"]
    audit, pairs = audit_duplicate_pilot(development, pilot)
    assert audit["classification"] == "EXPOSED_DUPLICATE_PILOT_NOT_INDEPENDENT"
    assert audit["duplicate_incidents"] == audit["pilot_incidents"] == 60
    assert len(pairs) == 60


def test_label_reaudit_keeps_unproved_sql_candidates_unknown() -> None:
    development = _json(SOURCE_RUN / "development_public_incidents.json")["incidents"]
    labels = _json(ROOT / ".state/remediation_v2/development/candidate_labels.json")["labels"]
    plan, _ = _plan()
    mapping = {
        str(plan[index]["group_id"]): str(development[index]["incident_handle"])
        for index in range(len(plan))
    }
    audit, corrected = reclassify_development_labels(development, labels, mapping)
    assert audit["corrected_label_counts"] == {
        "UNKNOWN": 356, "VERIFIED_NEGATIVE": 800, "VERIFIED_POSITIVE": 36,
    }
    assert audit["strict_usable_groups_after_correction"] == 36
    assert audit["g_ml_data"] == "FAIL_LABEL_VALIDITY_R3_REOPENED"
    assert all(
        row["corrected_label_status"] == "UNKNOWN"
        for row in corrected
        if row["correction_reason"] == "NO_CANDIDATE_LOCAL_CAUSAL_PROOF"
    )


def test_pilot_rank_position_is_recall_not_verification() -> None:
    groups = [{"positive_candidate_id": "C2", "P0": ["C1", "C2"], "P2": ["C2", "C1"]}]
    metrics = _order_metrics(groups, "P0")
    assert metrics["label_recall_at_3"] == 1.0
    assert metrics["final_verification_success"] == "NOT_MEASURED"
    assert metrics["false_verification_rate"] == "NOT_MEASURED"
    assert "exact_final_diagnostic_success_at_budget_3" not in metrics


def test_product_uses_registered_actual_probes_instead_of_non_join_noops() -> None:
    schema = "rv2_probe"
    case = next(row for row in _case_sql(schema) if row.incident_id == "ENG-F03-P2P")
    contract = product_broker._contract(schema)
    candidates = derive_candidates({
        "observed_sql": case.buggy_sql,
        "contract": contract,
        "authorized_event_evidence": product_broker._registered_evidence_declaration(),
    })
    for candidate in candidates:
        probe_kind, query = product_broker._candidate_probe_query(
            candidate, contract, schema, case.buggy_sql, case.candidate_sql,
        )
        if candidate["mechanism"] != "JOIN_INTERACTION_FANOUT":
            assert query != case.buggy_sql
            assert probe_kind != "CANDIDATE_LOCAL_INTERVENTION"
    assert product_broker._scope_signature(case.buggy_sql) == product_broker._scope_signature(case.candidate_sql)


def test_p2_is_fail_closed_in_main_product_after_label_gate_reopens() -> None:
    with pytest.raises(ApiError, match="RANKING_MODE_INVALID"):
        validate_diagnose({
            "scenario_handle": "RV2-P2P-F03-REGISTERED",
            "ranking_mode": "P2_DEVELOPMENT_RANKING_ONLY",
        })


def test_n6_event_probe_outcome_changes_with_actual_query_rows() -> None:
    incident = {"contract": {"relations": [], "cohort_key": "cohort", "eligible_status": "APPROVED"}}
    assert _n6_outcome_from_actual_result(
        "EVENT_EXTRA", ["role", "multiplicity"], [["LINE", 1]], incident,
    )[0] == "MISS"
    assert _n6_outcome_from_actual_result(
        "EVENT_EXTRA", ["role", "multiplicity"], [["LINE", 2]], incident,
    )[0] == "HIT"
    assert _n6_outcome_from_actual_result(
        "EVENT_MISSING", ["role", "multiplicity"], [["LINE", 1]], incident,
    )[0] == "UNKNOWN"


def test_n6_join_probe_reads_postgresql_plan_payload() -> None:
    incident = {"contract": {
        "relations": [
            {"kind": "PARENT", "table": "parent"},
            {"kind": "CHILD", "table": "left_child"},
            {"kind": "CHILD", "table": "right_child"},
        ],
        "cohort_key": "cohort", "eligible_status": "APPROVED",
    }}
    plan = [[[{"Plan": {
        "Node Type": "Hash Join",
        "Plans": [
            {"Node Type": "Hash Join", "Plans": [
                {"Node Type": "Seq Scan", "Relation Name": "left_child"},
                {"Node Type": "Seq Scan", "Relation Name": "parent"},
            ]},
            {"Node Type": "Seq Scan", "Relation Name": "right_child"},
        ],
    }}]]]
    assert _n6_outcome_from_actual_result("JOIN_SHAPE", ["QUERY PLAN"], plan, incident)[0] == "HIT"


def test_n6_grain_probe_does_not_convert_insufficient_actual_rows_to_negative() -> None:
    incident = {"contract": {"relations": [], "cohort_key": "cohort", "eligible_status": "APPROVED"}}
    assert _n6_outcome_from_actual_result("GRAIN_SHAPE", ["cohort", "m"], [["A", 1]], incident)[0] == "UNKNOWN"
    assert _n6_outcome_from_actual_result("GRAIN_SHAPE", ["wrong", "m"], [["A", 1]], incident)[0] == "HIT"
