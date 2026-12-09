from __future__ import annotations

import hashlib
import json

from research.remediation_v2_trust.evaluator import evaluate_exact_cases


def identity(*, relation="items", operator="join/1", mechanism="JOIN_FANOUT"):
    return {
        "artifact_digest": "a" * 64,
        "operator_path": operator.split("/"),
        "relation": relation,
        "column": "amount",
        "event_key": ["event_id"],
        "cohort": "2026-12",
        "mechanism": mechanism,
    }


def gold(case_id, expected_class, **changes):
    value = {
        "case_id": case_id,
        "label_status": "VALID",
        "eligibility_frozen_before_prediction": True,
        "expected_class": expected_class,
        "fault_present": expected_class not in {"CLEAN"},
        "exact_identity": identity() if expected_class == "EXACT_IDENTIFIABLE" else None,
        "plausible_alternative_ids": [],
        "safe_repair_available": expected_class == "EXACT_IDENTIFIABLE",
    }
    value.update(changes)
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str).encode("ascii")
    value["gold_digest"] = hashlib.sha256(payload).hexdigest()
    return value


def prediction(case_id, **changes):
    value = {
        "case_id": case_id,
        "execution_status": "EXECUTED_SUCCESS",
        "detected": True,
        "verdict": "VERIFIED_IN_SCOPE",
        "selected_identity": identity(),
        "candidate_pool": [identity()],
        "ranked_candidates": [identity()],
        "receipt_graph_valid": True,
        "repair_attempted": False,
    }
    value.update(changes)
    return value


def receipt_validator(row):
    return row.get("receipt_graph_valid") is True


def test_exact_evaluator_separates_same_mechanism_wrong_object_from_exact_identity():
    wrong = identity(relation="payments")
    result = evaluate_exact_cases(
        [gold("I1", "EXACT_IDENTIFIABLE")],
        [prediction("I1", selected_identity=wrong, candidate_pool=[wrong], ranked_candidates=[wrong])],
        receipt_graph_validator=receipt_validator,
    )
    assert result["exact"]["numerator"] == 0
    assert result["exact"]["mechanism_only_numerator"] == 1
    assert result["per_case"][0]["response_correct"] is False


def test_missing_candidate_and_cross_incident_receipt_are_misses_not_abstention_success():
    result = evaluate_exact_cases(
        [gold("I1", "EXACT_IDENTIFIABLE")],
        [prediction(
            "I1", selected_identity=None, candidate_pool=[], ranked_candidates=[],
            verdict="VERIFIED_IN_SCOPE", receipt_graph_valid=False,
        )],
        receipt_graph_validator=receipt_validator,
    )
    assert result["exact"]["rc_at_pool"] == 0
    assert result["evidence"]["precision"] == 0
    assert result["gsdr"]["numerator"] == 0


def test_ambiguous_requires_explicit_alternatives_and_timeout_or_none_never_counts():
    labels = [
        gold("A", "AMBIGUOUS", plausible_alternative_ids=["C1", "C2"]),
        gold("B", "AMBIGUOUS", plausible_alternative_ids=["C3", "C4"]),
        gold("C", "AMBIGUOUS", plausible_alternative_ids=["C5", "C6"]),
    ]
    predictions = [
        prediction("A", verdict="SUPPORTED_NOT_UNIQUE", plausible_alternative_ids=["C1", "C2"]),
        prediction("B", verdict=None, plausible_alternative_ids=[]),
        prediction("C", execution_status="TIMEOUT", verdict="SUPPORTED_NOT_UNIQUE", plausible_alternative_ids=["C5", "C6"]),
    ]
    result = evaluate_exact_cases(labels, predictions, receipt_graph_validator=receipt_validator)
    assert [row["response_correct"] for row in result["per_case"]] == [True, False, False]


def test_clean_requires_negative_detection_and_invalid_gold_prevents_gsdr_establishment():
    exact = gold("E", "EXACT_IDENTIFIABLE")
    exact["gold_digest"] = "corrupt"
    result = evaluate_exact_cases(
        [gold("C", "CLEAN", fault_present=False), exact],
        [
            prediction("C", verdict="NO_OBSERVED_DISCREPANCY_IN_SCOPE", detected=True),
            prediction("E"),
        ],
        receipt_graph_validator=receipt_validator,
    )
    assert result["per_case"][0]["response_correct"] is False
    assert result["status"] == "NOT_ESTABLISHED"
    assert result["gsdr"]["status"] == "NOT_ESTABLISHED"
    assert result["gsdr"]["value"] is None
