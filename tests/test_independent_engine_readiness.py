from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path

import pytest

from research.independent_engine_v1.engineering import engineering_cases
from research.independent_engine_v1.readiness import (
    ReadinessError,
    build_actual_n6_observations,
    build_impact_readiness,
    build_n4_assessment,
    build_n6_readiness,
    build_readiness_bundle,
    canonical_digest,
)


ROOT = Path(__file__).resolve().parents[1]
RUN = ROOT / "runs/20261204_independent_engine_v1_01"
PACKET_DIR = ROOT / "docs/research/reviewer_packets/independent_engine_v1_stage1"


def _json(path: Path) -> dict:
    value = json.loads(path.read_text(encoding="utf-8"))
    assert isinstance(value, dict)
    return value


@pytest.fixture
def gate_a() -> dict:
    return _json(RUN / "gate_a_engineering.json")


def test_n4_exercises_ambiguous_equivalent_control_and_stays_partial(gate_a: dict) -> None:
    result = build_n4_assessment(gate_a, engineering_cases())
    assert result["control_classes_exercised"] == result["control_classes_required"] == 5
    assert result["development_control_matrix"] == "COMPLETE"
    assert result["status"] == "PARTIAL"
    assert result["universal_causal_equivalence_established"] is False
    ambiguous = next(
        row for row in result["controls"] if row["control_class"] == "AMBIGUOUS_EQUIVALENT_PAIR"
    )
    assert ambiguous["actually_exercised"] is True
    assert ambiguous["runtime_failed_closed"] is True
    assert ambiguous["causal_equivalence_established"] is False
    assert len({row["mechanism"] for row in ambiguous["hypotheses"]}) == 2
    assert len({row["public_observation_commitment_sha256"] for row in ambiguous["hypotheses"]}) == 1
    assert all(row["candidate_local_discriminator"] is None for row in ambiguous["hypotheses"])


def test_n4_ambiguous_control_rejects_runtime_verification(gate_a: dict) -> None:
    changed = deepcopy(gate_a)
    row = next(row for row in changed["cases"] if row["case_id"] == "ENG-UNSUPPORTED-BRIDGE")
    row["observed_verdict"] = "VERIFIED_IN_SCOPE"
    with pytest.raises(ReadinessError, match="N4_CONTROL_VERDICT_UNEXPECTED"):
        build_n4_assessment(changed, engineering_cases())


def test_n6_inventory_is_common_but_not_training_or_product_data(gate_a: dict) -> None:
    result = build_n6_readiness(gate_a, engineering_cases(), "BLOCKED_NO_INDEPENDENT_CUSTODIAN")
    assert result["claim_status"] == "BLOCKED"
    assert result["product_enabled"] is False
    assert result["policy_fit_count"] == result["n6_execution_count"] == 0
    inventory = result["common_probe_inventory"]
    dataset = result["cost_utility_dataset"]
    assert inventory["incident_group_count"] == dataset["incident_group_count"] == gate_a["case_count"]
    assert inventory["row_count"] == dataset["row_count"] > gate_a["case_count"]
    assert inventory["eligible_as_independent_benchmark"] is False
    assert dataset["training_eligible_row_count"] == 0
    assert all(row["contains_sql"] is False for row in inventory["rows"])
    assert all(row["contains_reference_or_gold"] is False for row in inventory["rows"])
    assert all(row["causal_label_status"] == "UNKNOWN" for row in dataset["rows"])
    assert all(row["per_probe_physical_sql_executions"] is None for row in dataset["rows"])
    assert all(row["causal_utility_target"] is None for row in dataset["rows"])
    assert not any(row["eligible_for_n6_training"] for row in dataset["rows"])


def test_actual_n6_cost_rows_keep_only_valid_causal_targets() -> None:
    profile = next(row for row in engineering_cases() if row.case_id == "ENG-F01-DUPLICATE")
    receipt_template = {
        "issuer": "DATASENTINEL_REMEDIATION_V2_BROKER",
        "execution_backend": "POSTGRESQL",
        "execution_status": "EXECUTED_SUCCESS",
        "transaction_read_only": True,
        "transaction_isolation": "repeatable read",
        "transaction_snapshot_id": "100:100:",
        "transaction_snapshot_digest": "1" * 64,
        "query_digest": "2" * 64,
        "result_columns": ["x"],
        "result_rows": [[1]],
        "result_digest": "3" * 64,
        "result_row_count": 1,
        "sql_executions": 1,
        "wall_ms": 2,
    }

    def receipt(receipt_id: str, candidate_id: str, role: str) -> dict:
        return {
            **receipt_template,
            "receipt_id": receipt_id,
            "candidate_id": candidate_id,
            "action_id": "A-" + receipt_id,
            "role": role,
        }

    positive = {
        "candidate_id": "C-POS",
        "assessment": "SUPPORTED",
        "receipt_ids": ["R-POS"],
        "constraint_checks": [{"constraint_id": "KEY_COHORT_INVENTORY", "passed": True}],
        **{
            key: True
            for key in (
                "exact_identity",
                "candidate_local_edit",
                "unaffected_ast_paths_preserved",
                "target_was_discrepant",
                "target_recovered",
                "intervention_changed",
                "independent_reference",
                "protected_controls_passed",
                "upstream_evidence_complete",
                "all_alternatives_resolved",
            )
        },
    }
    negative = {
        "candidate_id": "C-NEG",
        "assessment": "EXCLUDED",
        "receipt_ids": ["R-NEG"],
        "exact_identity": True,
        "inventory_comparison": {
            "status": "MATCH",
            "extra_multiplicity": 0,
            "missing_multiplicity": 0,
        },
    }
    unknown = {
        "candidate_id": "C-UNKNOWN",
        "assessment": "EXCLUDED",
        "receipt_ids": ["R-UNKNOWN"],
        "exact_identity": True,
        "compile_reason": "INTERVENTION_DID_NOT_RECOVER",
    }
    outcome = {
        "incident_id": profile.case_id,
        "verdict": "VERIFIED_IN_SCOPE",
        "selected_candidate_id": "C-POS",
        "candidates": [
            {"candidate_id": "C-POS", "family": "F01"},
            {"candidate_id": "C-NEG", "family": "F01"},
            {"candidate_id": "C-UNKNOWN", "family": "F03"},
        ],
        "proofs": [positive, negative, unknown],
        "receipts": [
            receipt("R-BASE", "__INCIDENT__", "OBSERVED_BASELINE"),
            receipt("R-POS", "C-POS", "CANDIDATE_LOCAL_INTERVENTION"),
            receipt("R-NEG", "C-NEG", "CANDIDATE_LOCAL_PROBE"),
            receipt("R-UNKNOWN", "C-UNKNOWN", "CANDIDATE_LOCAL_INTERVENTION"),
        ],
        "receipt_graph": {
            "valid": True,
            "verified_receipt_ids": ["R-BASE", "R-POS", "R-NEG", "R-UNKNOWN"],
        },
    }
    result = build_actual_n6_observations(
        [{"incident_id": profile.case_id, "outcome": outcome}],
        [profile],
        "BLOCKED_NO_INDEPENDENT_CUSTODIAN",
    )
    dataset = result["cost_utility_dataset"]
    assert dataset["actual_sql_executions"] == 4
    assert dataset["actual_wall_ms"] == 8
    assert dataset["valid_causal_target_counts"] == {"positive": 1, "negative": 1, "unknown": 2}
    by_candidate = {row["candidate_id"]: row for row in dataset["rows"]}
    assert by_candidate["C-POS"]["causal_target"] == 1
    assert by_candidate["C-NEG"]["causal_target"] == 0
    assert by_candidate["C-UNKNOWN"]["causal_target"] is None
    assert by_candidate[None]["causal_target"] is None
    assert not any(row["eligible_for_n6_training"] for row in dataset["rows"])
    assert result["policy_fit_count"] == result["n6_execution_count"] == 0


def test_impact_analysis_never_promotes_mapping_to_measured_effect(gate_a: dict) -> None:
    result = build_impact_readiness(gate_a, engineering_cases())
    assert result["incident_count"] == gate_a["case_count"]
    assert result["production_impact_claimed"] is False
    assert all(row["potential_report_mappings"] for row in result["rows"])
    assert all(row["observed_downstream_change"] is None for row in result["rows"])
    assert all(row["production_impact_measured"] is False for row in result["rows"])


def test_readiness_bundle_validates_stage1_without_creating_human_response(gate_a: dict) -> None:
    bundle = build_readiness_bundle(
        gate_a,
        _json(RUN / "preflight.json"),
        engineering_cases(),
        _json(PACKET_DIR / "packet.json"),
        PACKET_DIR / "blank_response_form.md",
    )
    stage1 = bundle["reviewer_stage1"]
    assert stage1["status"] == "STAGE1_EVIDENCE_PACKET_READY_NO_HUMAN_RESPONSE"
    assert stage1["blind_case_count"] == 8
    assert stage1["human_reviewer_count"] == 0
    assert stage1["response_recorded"] is False
    assert stage1["public_forbidden_key_hits"] == []
    assert bundle["guardrails"] == {
        "claim_status": "MEASURED",
        "benchmark_groups_created": 0,
        "model_fit_count": 0,
        "sealed_pilot_opened": False,
        "r4_opened": False,
        "human_response_created": False,
        "n6_product_enabled": False,
    }
    committed = dict(bundle)
    digest = committed.pop("bundle_commitment_sha256")
    assert digest == canonical_digest(committed)


def test_onboarding_states_local_limits_and_browser_plan() -> None:
    onboarding = _json(ROOT / "mvp/independent_engine_v1_onboarding.json")
    assert onboarding["language"] == "vi"
    assert onboarding["scope_notice"]["p0_decision_authority"] is True
    assert onboarding["scope_notice"]["p2_enabled"] is False
    assert onboarding["scope_notice"]["n6_enabled"] is False
    assert onboarding["scope_notice"]["human_reviewer_count"] == 0
    assert onboarding["impact_analysis"]["potential_mapping_is_measured_impact"] is False
    assert onboarding["reviewer_stage1"]["response_recorded"] is False
    assert onboarding["browser_e2e"]["external_service_required"] is False
    assert onboarding["browser_e2e"]["status"] == "BLOCKED_BROWSER_ACCESS_HOST_UNAVAILABLE"
    assert onboarding["browser_e2e"]["readiness_status"] == "READY_TO_EXECUTE_ON_LOOPBACK_NOT_YET_MEASURED"
    assert onboarding["browser_e2e"]["adverse_attempt_preserved"] is True
