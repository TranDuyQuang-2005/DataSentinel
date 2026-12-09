"""Prediction-independent exact-identity evaluator for remediation v2."""
from __future__ import annotations

import hashlib
import json
import math
from typing import Any, Callable, Iterable, Mapping


_IDENTITY_FIELDS = (
    "artifact_digest", "operator_path", "relation", "column", "event_key",
    "cohort", "mechanism",
)
_CLASSES = {
    "EXACT_IDENTIFIABLE", "AMBIGUOUS", "INSUFFICIENT_EVIDENCE", "CLEAN",
    "TARGET_CLEAN_OTHER", "UNOBSERVABLE", "UNSUPPORTED", "ERROR",
}


def _digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str,
    ).encode("ascii")).hexdigest()


def _identity(value: Any) -> tuple[Any, ...] | None:
    if not isinstance(value, Mapping) or any(field not in value for field in _IDENTITY_FIELDS):
        return None
    result = []
    for field in _IDENTITY_FIELDS:
        item = value[field]
        if field in {"operator_path", "event_key"}:
            if not isinstance(item, list):
                return None
            item = tuple(item)
        result.append(item)
    return tuple(result)


def _ratio(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


def evaluate_exact_cases(
    gold_cases: Iterable[Mapping[str, Any]],
    predictions: Iterable[Mapping[str, Any]],
    *,
    receipt_graph_validator: Callable[[Mapping[str, Any]], bool],
) -> dict[str, Any]:
    """Score exact object/operator/cause identity and explicit response classes."""

    gold = [dict(row) for row in gold_cases]
    predicted = [dict(row) for row in predictions]
    gold_by = {str(row.get("case_id")): row for row in gold}
    prediction_by = {str(row.get("case_id")): row for row in predicted}
    if len(gold_by) != len(gold) or len(prediction_by) != len(predicted):
        raise ValueError("DUPLICATE_CASE_ID")
    if set(gold_by) != set(prediction_by):
        raise ValueError("PREDICTION_DENOMINATOR_MISMATCH")
    rows: list[dict[str, Any]] = []
    detection_tp = detection_fp = detection_fn = detection_tn = 0
    exact_denominator = exact_correct = mechanism_correct = 0
    pool_hit = top1 = top3 = 0
    reciprocal_rank = ndcg1 = ndcg3 = ndcg5 = 0.0
    verified_predictions = verified_exact = 0
    safe_repairs = unsafe_repairs = 0
    correct_abstentions = false_abstentions = 0
    selected_responses = selected_correct = 0
    observed_gold: set[str] = set()
    observed_predicted: set[str] = set()
    potential_gold: set[str] = set()
    potential_predicted: set[str] = set()
    labels_sufficient = True
    for case_id in sorted(gold_by):
        label = gold_by[case_id]
        prediction = prediction_by[case_id]
        expected_class = label.get("expected_class")
        if expected_class not in _CLASSES:
            raise ValueError("EXPECTED_CLASS_INVALID")
        unsigned = {key: value for key, value in label.items() if key != "gold_digest"}
        label_valid = (
            label.get("label_status") == "VALID"
            and label.get("eligibility_frozen_before_prediction") is True
            and label.get("gold_digest") == _digest(unsigned)
        )
        if not label_valid:
            labels_sufficient = False
        timeout_or_error = prediction.get("execution_status") in {"TIMEOUT", "ERROR"}
        verdict = prediction.get("verdict")
        receipt_valid = bool(receipt_graph_validator(prediction))
        detected = prediction.get("detected") is True
        fault_present = label.get("fault_present") is True
        if detected and fault_present:
            detection_tp += 1
        elif detected and not fault_present:
            detection_fp += 1
        elif not detected and fault_present:
            detection_fn += 1
        else:
            detection_tn += 1
        gold_identity = _identity(label.get("exact_identity"))
        selected_identity = _identity(prediction.get("selected_identity"))
        exact_match = gold_identity is not None and selected_identity == gold_identity
        mechanism_match = bool(
            gold_identity is not None and selected_identity is not None
            and selected_identity[-1] == gold_identity[-1]
        )
        pool = [_identity(value) for value in prediction.get("candidate_pool", [])]
        ranked = [_identity(value) for value in prediction.get("ranked_candidates", [])]
        if expected_class == "EXACT_IDENTIFIABLE" and label_valid:
            exact_denominator += 1
            pool_rank = next((index + 1 for index, value in enumerate(ranked) if value == gold_identity), None)
            pool_hit += int(gold_identity in pool)
            top1 += int(pool_rank == 1)
            top3 += int(pool_rank is not None and pool_rank <= 3)
            if pool_rank:
                reciprocal_rank += 1 / pool_rank
                ndcg1 += 1.0 if pool_rank <= 1 else 0.0
                ndcg3 += 1 / math.log2(pool_rank + 1) if pool_rank <= 3 else 0.0
                ndcg5 += 1 / math.log2(pool_rank + 1) if pool_rank <= 5 else 0.0
            mechanism_correct += int(mechanism_match)
        response_correct = False
        scorable_execution = not timeout_or_error or (
            expected_class == "ERROR" and prediction.get("execution_status") == "ERROR"
        )
        if scorable_execution and label_valid:
            if expected_class == "EXACT_IDENTIFIABLE":
                response_correct = verdict == "VERIFIED_IN_SCOPE" and exact_match and receipt_valid
            elif expected_class == "AMBIGUOUS":
                alternatives = set(label.get("plausible_alternative_ids", []))
                reported = set(prediction.get("plausible_alternative_ids", []))
                response_correct = verdict == "SUPPORTED_NOT_UNIQUE" and bool(alternatives) and alternatives <= reported and receipt_valid
            elif expected_class == "INSUFFICIENT_EVIDENCE":
                response_correct = verdict == "INSUFFICIENT_EVIDENCE"
            elif expected_class == "CLEAN":
                response_correct = verdict == "NO_OBSERVED_DISCREPANCY_IN_SCOPE" and not detected
            elif expected_class == "TARGET_CLEAN_OTHER":
                response_correct = verdict == "TARGET_CLEAN_OTHER_DISCREPANCY"
            elif expected_class == "UNOBSERVABLE":
                response_correct = verdict == "UNKNOWN" and prediction.get("reason") == "UNOBSERVABLE_IN_DECLARED_SCOPE"
            elif expected_class == "UNSUPPORTED":
                response_correct = verdict == "UNSUPPORTED"
            elif expected_class == "ERROR":
                response_correct = verdict == "ERROR"
        if expected_class == "EXACT_IDENTIFIABLE" and response_correct:
            exact_correct += 1
        if verdict == "VERIFIED_IN_SCOPE":
            verified_predictions += 1
            verified_exact += int(expected_class == "EXACT_IDENTIFIABLE" and exact_match and receipt_valid and label_valid)
        if prediction.get("repair_attempted") is True:
            if prediction.get("repair_safe") is True and label.get("safe_repair_available") is True:
                safe_repairs += 1
            else:
                unsafe_repairs += 1
        abstained = verdict in {"SUPPORTED_NOT_UNIQUE", "INSUFFICIENT_EVIDENCE", "UNKNOWN", "UNSUPPORTED"}
        should_abstain = expected_class in {"AMBIGUOUS", "INSUFFICIENT_EVIDENCE", "UNOBSERVABLE", "UNSUPPORTED"}
        correct_abstentions += int(abstained and should_abstain and response_correct)
        false_abstentions += int(abstained and expected_class == "EXACT_IDENTIFIABLE")
        selected_responses += int(not abstained)
        selected_correct += int(not abstained and response_correct)
        if label_valid:
            observed_gold.update(f"{case_id}:{item}" for item in label.get("observed_impact_assets", []))
            observed_predicted.update(f"{case_id}:{item}" for item in prediction.get("observed_impact_assets", []))
            potential_gold.update(f"{case_id}:{item}" for item in label.get("potential_impact_assets", []))
            potential_predicted.update(f"{case_id}:{item}" for item in prediction.get("potential_impact_assets", []))
        rows.append({
            "case_id": case_id,
            "expected_class": expected_class,
            "label_valid": label_valid,
            "receipt_graph_valid": receipt_valid,
            "exact_identity_match": exact_match,
            "mechanism_only_match": mechanism_match,
            "response_correct": response_correct,
            "timeout_or_error": timeout_or_error,
        })
    total = len(rows)
    detection_precision = _ratio(detection_tp, detection_tp + detection_fp)
    detection_recall = _ratio(detection_tp, detection_tp + detection_fn)
    detection_f1 = (
        2 * detection_precision * detection_recall / (detection_precision + detection_recall)
        if detection_precision is not None and detection_recall is not None and detection_precision + detection_recall
        else None
    )
    correct_responses = sum(row["response_correct"] for row in rows)
    gsdr_established = labels_sufficient and exact_denominator > 0
    return {
        "status": "MEASURED" if labels_sufficient else "NOT_ESTABLISHED",
        "population": total,
        "per_case": rows,
        "detection": {
            "tp": detection_tp, "fp": detection_fp, "fn": detection_fn, "tn": detection_tn,
            "precision": detection_precision, "recall": detection_recall, "f1": detection_f1,
            "false_positive_rate": _ratio(detection_fp, detection_fp + detection_tn),
        },
        "exact": {
            "numerator": exact_correct,
            "denominator": exact_denominator,
            "rate": _ratio(exact_correct, exact_denominator),
            "mechanism_only_numerator": mechanism_correct,
            "rc_at_pool": _ratio(pool_hit, exact_denominator),
            "rc_at_1": _ratio(top1, exact_denominator),
            "rc_at_3": _ratio(top3, exact_denominator),
            "mrr": _ratio(reciprocal_rank, exact_denominator),
            "ndcg_at_1": _ratio(ndcg1, exact_denominator),
            "ndcg_at_3": _ratio(ndcg3, exact_denominator),
            "ndcg_at_5": _ratio(ndcg5, exact_denominator),
        },
        "evidence": {
            "verified_predictions": verified_predictions,
            "verified_exact": verified_exact,
            "precision": _ratio(verified_exact, verified_predictions),
            "recall": _ratio(verified_exact, exact_denominator),
        },
        "repair": {"safe": safe_repairs, "unsafe": unsafe_repairs},
        "abstention": {"correct": correct_abstentions, "false": false_abstentions},
        "selective": {
            "coverage": _ratio(selected_responses, total),
            "risk": _ratio(selected_responses - selected_correct, selected_responses),
        },
        "impact": {
            "observed_precision": _ratio(len(observed_gold & observed_predicted), len(observed_predicted)),
            "observed_recall": _ratio(len(observed_gold & observed_predicted), len(observed_gold)),
            "potential_precision": _ratio(len(potential_gold & potential_predicted), len(potential_predicted)),
            "potential_recall": _ratio(len(potential_gold & potential_predicted), len(potential_gold)),
            "undefined_reason": "NO_VALID_IMPACT_LABELS_OR_PREDICTIONS" if not (observed_gold or observed_predicted or potential_gold or potential_predicted) else None,
        },
        "gsdr": {
            "status": "ESTABLISHED_FOR_VALID_EVALUATED_POPULATION" if gsdr_established else "NOT_ESTABLISHED",
            "numerator": exact_correct if gsdr_established else None,
            "denominator": exact_denominator if gsdr_established else None,
            "value": _ratio(exact_correct, exact_denominator) if gsdr_established else None,
            "definition": "exact object/mechanism + sufficient bound evidence + justified verification + independent controls / all valid exact-identifiable incidents",
        },
    }
