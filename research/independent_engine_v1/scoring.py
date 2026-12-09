"""One-way scorer with independent evidence revalidation.

The scorer cannot call the engine or create a verdict. Runtime booleans such
as ``receipt_graph_valid`` and ``protected_controls_passed`` are ignored; the
scorer verifies signed receipt content and recomputes each constraint.
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping

from research.remediation_v2_trust.receipts import ReceiptExpectation

from .public import digest
from .trust import evaluate_reference_constraints, verify_engine_receipts


def verify_prediction_commitment(bundle: Mapping[str, Any]) -> bool:
    commitment = bundle.get("prediction_commitment_sha256")
    body = {key: value for key, value in bundle.items() if key != "prediction_commitment_sha256"}
    return isinstance(commitment, str) and commitment == digest(body)


def private_reference_commitment(reference_rows: Iterable[Mapping[str, Any]]) -> str:
    rows = [dict(row) for row in reference_rows]
    rows.sort(key=lambda row: str(row.get("incident_id")))
    return digest({
        "schema_version": "independent-engine-private-reference-1.0.0",
        "records": rows,
    })


def _graph_for_prediction(
    prediction: Mapping[str, Any],
    expectations: Iterable[ReceiptExpectation] | None,
    signing_key: bytes | None,
) -> dict[str, Any]:
    receipts = prediction.get("receipts")
    if not isinstance(receipts, list) or not all(isinstance(row, Mapping) for row in receipts):
        return {"valid": False, "reasons": ["RECEIPT_CONTENT_MISSING"], "verified_receipt_ids": []}
    expected = list(expectations or ())
    if not expected or not isinstance(signing_key, bytes):
        return {"valid": False, "reasons": ["RECEIPT_VERIFICATION_CONTEXT_MISSING"], "verified_receipt_ids": []}
    return verify_engine_receipts(receipts, expected, signing_key)


def _constraint_evidence(
    prediction: Mapping[str, Any], reference: Mapping[str, Any], graph: Mapping[str, Any],
) -> dict[str, Any]:
    if graph.get("valid") is not True:
        return {
            "valid": False, "target_recovered": False,
            "protected_controls_passed": False, "intervention_changed": False,
            "baseline_target_discrepant": False, "checks": [],
        }
    receipts = prediction.get("receipts", [])
    selected = prediction.get("runtime_selected_candidate_id")
    baseline = next((
        row for row in receipts
        if row.get("role") == "OBSERVED_BASELINE" and row.get("candidate_id") == "__INCIDENT__"
    ), None)
    interventions = [
        row for row in receipts
        if row.get("role") == "CANDIDATE_LOCAL_INTERVENTION" and row.get("candidate_id") == selected
    ]
    expected_document = reference.get("reference_result")
    target_metric = reference.get("target_metric")
    protected_metrics = reference.get("protected_metrics")
    if (
        baseline is None or len(interventions) != 1
        or not isinstance(expected_document, Mapping)
        or not isinstance(target_metric, str)
        or not isinstance(protected_metrics, list)
    ):
        return {
            "valid": False, "target_recovered": False,
            "protected_controls_passed": False, "intervention_changed": False,
            "baseline_target_discrepant": False, "checks": [],
        }
    intervention = interventions[0]
    baseline_document = {"columns": baseline.get("result_columns"), "rows": baseline.get("result_rows")}
    intervention_document = {
        "columns": intervention.get("result_columns"), "rows": intervention.get("result_rows")
    }
    baseline_checks = evaluate_reference_constraints(
        expected_document, baseline_document,
        target_metric=target_metric, protected_metrics=protected_metrics,
    )
    intervention_checks = evaluate_reference_constraints(
        expected_document, intervention_document,
        target_metric=target_metric, protected_metrics=protected_metrics,
    )
    return {
        "valid": baseline_checks.get("valid") is True and intervention_checks.get("valid") is True,
        "target_recovered": intervention_checks.get("target_recovered") is True,
        "protected_controls_passed": intervention_checks.get("protected_controls_passed") is True,
        "intervention_changed": baseline.get("result_digest") != intervention.get("result_digest"),
        "baseline_target_discrepant": baseline_checks.get("target_recovered") is False,
        "checks": intervention_checks.get("checks", []),
    }


def score_locked_outputs(
    prediction_bundle: Mapping[str, Any],
    private_reference: Iterable[Mapping[str, Any]],
    *,
    reference_commitment_sha256: str | None = None,
    receipt_expectations_by_incident: Mapping[str, Iterable[ReceiptExpectation]] | None = None,
    broker_signing_key: bytes | None = None,
) -> dict[str, Any]:
    if not verify_prediction_commitment(prediction_bundle):
        raise ValueError("PREDICTION_COMMITMENT_INVALID")
    predictions = prediction_bundle.get("records")
    if not isinstance(predictions, list):
        raise ValueError("PREDICTION_RECORDS_INVALID")
    reference_rows = [dict(row) for row in private_reference]
    reference_by = {str(row.get("incident_id")): row for row in reference_rows}
    if len(reference_by) != len(reference_rows):
        raise ValueError("DUPLICATE_REFERENCE_INCIDENT")
    prediction_by = {str(row.get("incident_id")): row for row in predictions if isinstance(row, Mapping)}
    if len(prediction_by) != len(predictions):
        raise ValueError("DUPLICATE_OR_INVALID_PREDICTION_INCIDENT")

    computed_reference_commitment = private_reference_commitment(reference_rows)
    reference_commitment_valid = (
        isinstance(reference_commitment_sha256, str)
        and reference_commitment_sha256 == computed_reference_commitment
    )
    expectation_map = receipt_expectations_by_incident or {}
    records: list[dict[str, Any]] = []
    identifiable = 0
    gsdr_success = 0
    rank1 = 0
    rank3 = 0
    missing = 0
    taxonomy_counts = {
        "VERIFIED_CAUSAL": 0,
        "FALSE_VERIFICATION": 0,
        "UNSUPPORTED_VERIFICATION": 0,
        "INVALID_EVIDENCE": 0,
        "ABSTENTION": 0,
        "MISSING_OUTPUT": 0,
    }
    non_identifiable_controls = 0
    non_identifiable_false_accepts = 0
    for incident_id, reference in sorted(reference_by.items()):
        prediction = prediction_by.get(incident_id)
        is_identifiable = reference.get("independently_identifiable") is True
        if is_identifiable:
            identifiable += 1
        else:
            non_identifiable_controls += 1
        if prediction is None:
            missing += 1
            taxonomy_counts["MISSING_OUTPUT"] += 1
            records.append({
                "incident_id": incident_id, "status": "MISSING_OUTPUT",
                "verification_class": "MISSING_OUTPUT", "gsdr_success": False,
            })
            continue
        ranking = prediction.get("ranked_candidate_ids")
        if not isinstance(ranking, list) or not all(isinstance(item, str) for item in ranking):
            ranking = []
        gold_candidate = reference.get("exact_candidate_id")
        top1 = bool(ranking and ranking[0] == gold_candidate)
        top3 = gold_candidate in ranking[:3]
        rank1 += int(top1 and is_identifiable)
        rank3 += int(top3 and is_identifiable)
        verdict = prediction.get("runtime_verdict")
        selected = prediction.get("runtime_selected_candidate_id")
        verified = verdict == "VERIFIED_IN_SCOPE"
        exact = selected == gold_candidate
        proof_complete = (
            reference.get("l2_proof_complete") is True
            and reference.get("gsdr_denominator_admitted_before_prediction") is True
        )
        graph = _graph_for_prediction(
            prediction, expectation_map.get(incident_id), broker_signing_key,
        )
        constraints = _constraint_evidence(prediction, reference, graph)
        causal_evidence_complete = (
            graph.get("valid") is True
            and constraints.get("valid") is True
            and constraints.get("baseline_target_discrepant") is True
            and constraints.get("intervention_changed") is True
            and constraints.get("target_recovered") is True
            and constraints.get("protected_controls_passed") is True
        )
        success = bool(
            reference_commitment_valid and is_identifiable and proof_complete
            and verified and exact and causal_evidence_complete
        )
        gsdr_success += int(success)

        if not verified:
            verification_class = "ABSTENTION"
        elif not reference_commitment_valid or graph.get("valid") is not True:
            verification_class = "INVALID_EVIDENCE"
        elif not is_identifiable or not exact:
            verification_class = "FALSE_VERIFICATION"
        elif not proof_complete or not causal_evidence_complete:
            verification_class = "UNSUPPORTED_VERIFICATION"
        else:
            verification_class = "VERIFIED_CAUSAL"
        taxonomy_counts[verification_class] += 1
        if not is_identifiable and verified:
            non_identifiable_false_accepts += 1
        records.append({
            "incident_id": incident_id,
            "status": "SCORED",
            "top1": top1,
            "top3": top3,
            "runtime_verdict": verdict if isinstance(verdict, str) else "MISSING_RUNTIME_VERDICT",
            "verification_class": verification_class,
            "gsdr_success": success,
            "receipt_graph_revalidated": True,
            "receipt_graph_valid": graph.get("valid") is True,
            "receipt_graph_reasons": graph.get("reasons", []),
            "reference_commitment_valid": reference_commitment_valid,
            "constraint_checks": constraints.get("checks", []),
        })
    denominators_pre_admitted = identifiable > 0 and all(
        row.get("gsdr_denominator_admitted_before_prediction") is True
        for row in reference_rows if row.get("independently_identifiable") is True
    )
    return {
        "schema_version": "independent-engine-one-way-scoring-2.0.0",
        "claim_status": "MEASURED",
        "prediction_bundle_sha256": digest(prediction_bundle),
        "reference_commitment_sha256": computed_reference_commitment,
        "reference_commitment_valid": reference_commitment_valid,
        "reference_incidents": len(reference_rows),
        "independently_identifiable_denominator": identifiable,
        "non_identifiable_control_denominator": non_identifiable_controls,
        "non_identifiable_false_accepts": non_identifiable_false_accepts,
        "missing_outputs": missing,
        "rc_at_1_numerator": rank1,
        "rc_at_3_numerator": rank3,
        "gsdr_numerator": gsdr_success,
        "gsdr_status": "MEASURED_IN_SCOPE" if reference_commitment_valid and denominators_pre_admitted else "NOT_ESTABLISHED",
        "false_verification_count": taxonomy_counts["FALSE_VERIFICATION"],
        "unsupported_verification_count": taxonomy_counts["UNSUPPORTED_VERIFICATION"],
        "invalid_evidence_count": taxonomy_counts["INVALID_EVIDENCE"],
        "abstention_count": taxonomy_counts["ABSTENTION"],
        "verification_taxonomy_counts": taxonomy_counts,
        "records": records,
        "scorer_created_or_replaced_verdict": False,
        "runtime_called": False,
        "caller_receipt_graph_flags_ignored": True,
        "caller_protected_control_flags_ignored": True,
    }
