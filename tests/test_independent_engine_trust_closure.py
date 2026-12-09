from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timedelta, timezone

from research.independent_engine_v1.admission import (
    CAUSAL_PROOF_ISSUER,
    admit_candidate_label,
    issue_causal_proof,
)
from research.independent_engine_v1.public import digest
from research.independent_engine_v1.scoring import (
    private_reference_commitment,
    score_locked_outputs,
)
from research.independent_engine_v1.trust import verify_engine_receipts
from research.remediation_v2_trust.receipts import (
    ReceiptExpectation,
    digest as receipt_digest,
    issue_receipt,
)


BROKER_KEY = b"b" * 32
EVALUATOR_KEY = b"e" * 32


def _expectation(action_id: str, candidate_id: str, role: str) -> ReceiptExpectation:
    return ReceiptExpectation(
        action_id=action_id,
        plan_id="PLAN-1",
        run_id="RUN-1",
        session_id="SESSION-1",
        incident_id="INC-1",
        candidate_id=candidate_id,
        contract_digest="1" * 64,
        schema_digest="2" * 64,
        cohort_digest="3" * 64,
        metric_digest="4" * 64,
        snapshot_digest="5" * 64,
        template_digest="6" * 64,
        query_digest=("7" if role == "OBSERVED_BASELINE" else "8") * 64,
        ast_edit_digest=("9" if role == "OBSERVED_BASELINE" else "a") * 64,
        role=role,
        result_columns=("cohort", "target", "protected"),
        max_result_rows=2,
    )


def _receipt(
    expectation: ReceiptExpectation,
    rows: list[list[object]],
    *,
    transaction_snapshot_id: str = "900:900:",
    parents: list[str] | None = None,
) -> dict:
    now = datetime.now(timezone.utc)
    transaction_digest = digest({
        "transaction_snapshot_id": transaction_snapshot_id,
        "source_snapshot_digest": expectation.snapshot_digest,
        "run_id": expectation.run_id,
        "session_id": expectation.session_id,
        "incident_id": expectation.incident_id,
    })
    payload = {
        "action_id": expectation.action_id,
        "plan_id": expectation.plan_id,
        "run_id": expectation.run_id,
        "session_id": expectation.session_id,
        "incident_id": expectation.incident_id,
        "candidate_id": expectation.candidate_id,
        "contract_digest": expectation.contract_digest,
        "schema_digest": expectation.schema_digest,
        "cohort_digest": expectation.cohort_digest,
        "metric_digest": expectation.metric_digest,
        "snapshot_digest": expectation.snapshot_digest,
        "template_digest": expectation.template_digest,
        "query_digest": expectation.query_digest,
        "ast_edit_digest": expectation.ast_edit_digest,
        "role": expectation.role,
        "issuer": "DATASENTINEL_REMEDIATION_V2_BROKER",
        "execution_backend": "POSTGRESQL",
        "execution_status": "EXECUTED_SUCCESS",
        "transaction_read_only": True,
        "transaction_isolation": "repeatable read",
        "transaction_snapshot_id": transaction_snapshot_id,
        "transaction_snapshot_digest": transaction_digest,
        "transaction_scope": "SHARED_REPEATABLE_READ_READ_ONLY",
        "issued_at_utc": now.isoformat(),
        "expires_at_utc": (now + timedelta(minutes=5)).isoformat(),
        "result_columns": list(expectation.result_columns),
        "result_rows": rows,
        "result_row_count": len(rows),
        "result_digest": receipt_digest({"columns": list(expectation.result_columns), "rows": rows}),
        "control_result_digests": [],
        "sql_executions": 1,
        "wall_ms": 1,
        "parent_action_ids": list(parents or []),
        "source_write_attempts": 0,
    }
    return issue_receipt(payload, BROKER_KEY)


def _evidence(*, intervention_rows: list[list[object]] | None = None) -> tuple[list[dict], list[ReceiptExpectation]]:
    baseline_expectation = _expectation("ACTION-BASE", "__INCIDENT__", "OBSERVED_BASELINE")
    intervention_expectation = _expectation("ACTION-INT", "CAND-1", "CANDIDATE_LOCAL_INTERVENTION")
    baseline = _receipt(baseline_expectation, [["A", 5, 100]])
    intervention = _receipt(
        intervention_expectation,
        intervention_rows or [["A", 10, 100]],
        parents=[baseline_expectation.action_id],
    )
    return [baseline, intervention], [baseline_expectation, intervention_expectation]


def _admission_record(*, intervention_rows: list[list[object]] | None = None) -> tuple[dict, list[ReceiptExpectation]]:
    receipts, expectations = _evidence(intervention_rows=intervention_rows)
    reference_result = {
        "columns": ["cohort", "target", "protected"],
        "rows": [["A", 10, 100]],
    }
    registration = {
        "incident_id": "INC-1",
        "candidate_id": "CAND-1",
        "plan_id": "PLAN-1",
        "action_ids": ["ACTION-BASE", "ACTION-INT"],
        "registered_at_utc": "2026-12-05T00:00:00+00:00",
        "prediction_commitment_sha256": "f" * 64,
    }
    proof_payload = {
        "issuer": CAUSAL_PROOF_ISSUER,
        "incident_id": "INC-1",
        "candidate_id": "CAND-1",
        "object_identity": "public.orders",
        "operator_path": "query/root/filter",
        "mechanism": "F04",
        "requested_label": "VERIFIED_POSITIVE",
        "outcome": "SUPPORTED",
        "receipt_ids": [row["receipt_id"] for row in receipts],
        "baseline_receipt_id": receipts[0]["receipt_id"],
        "intervention_receipt_id": receipts[1]["receipt_id"],
        "reference_id": "REFERENCE-1",
        "reference_result": reference_result,
        "reference_commitment_sha256": digest({
            "incident_id": "INC-1",
            "reference_id": "REFERENCE-1",
            "reference_result": reference_result,
        }),
        "registration_commitment_sha256": digest(registration),
        "target_metric": "target",
        "protected_metrics": ["protected"],
        "candidate_inventory": ["CAND-1"],
        "alternative_assessments": [],
    }
    proof = issue_causal_proof(proof_payload, EVALUATOR_KEY)
    record = {
        "incident_id": "INC-1",
        "candidate_id": "CAND-1",
        "object_identity": "public.orders",
        "operator_path": "query/root/filter",
        "mechanism": "F04",
        "requested_label": "VERIFIED_POSITIVE",
        "proof_ids": [proof["proof_id"]],
        "receipt_ids": [row["receipt_id"] for row in receipts],
        "causal_proof": proof,
        "receipts": receipts,
        "registration_record": registration,
    }
    return record, expectations


def _score(
    *,
    identifiable: bool = True,
    intervention_rows: list[list[object]] | None = None,
    tamper_receipt: bool = False,
    verdict: str = "VERIFIED_IN_SCOPE",
) -> dict:
    receipts, expectations = _evidence(intervention_rows=intervention_rows)
    if tamper_receipt:
        receipts[1]["result_rows"] = [["A", 999, 100]]
    prediction = {
        "incident_id": "INC-1",
        "ranked_candidate_ids": ["CAND-1"],
        "runtime_verdict": verdict,
        "runtime_selected_candidate_id": "CAND-1" if verdict == "VERIFIED_IN_SCOPE" else None,
        "receipt_graph_valid": True,
        "protected_controls_passed": True,
        "receipts": receipts,
    }
    body = {"schema_version": "unit", "records": [prediction]}
    bundle = {**body, "prediction_commitment_sha256": digest(body)}
    reference = [{
        "incident_id": "INC-1",
        "exact_candidate_id": "CAND-1",
        "independently_identifiable": identifiable,
        "l2_proof_complete": True,
        "gsdr_denominator_admitted_before_prediction": True,
        "reference_result": {
            "columns": ["cohort", "target", "protected"],
            "rows": [["A", 10, 100]],
        },
        "target_metric": "target",
        "protected_metrics": ["protected"],
    }]
    return score_locked_outputs(
        bundle,
        reference,
        reference_commitment_sha256=private_reference_commitment(reference),
        receipt_expectations_by_incident={"INC-1": expectations},
        broker_signing_key=BROKER_KEY,
    )


def test_ids_and_true_flags_without_evidence_never_admit_label() -> None:
    record = {
        "incident_id": "INC-1", "candidate_id": "CAND-1",
        "object_identity": "public.orders", "operator_path": "query/root/filter",
        "mechanism": "F04", "requested_label": "VERIFIED_POSITIVE",
        "proof_ids": ["NONEMPTY"], "receipt_ids": ["NONEMPTY"],
        "receipt_graph_valid": True, "protected_controls_passed": True,
        "target_recovered": True, "alternative_causes_excluded": True,
    }
    admitted = admit_candidate_label(record)
    assert admitted["label"] == "UNKNOWN"
    assert admitted["reason"] == "CAUSAL_PROOF_MISSING"


def test_signed_content_bound_candidate_local_proof_is_admitted() -> None:
    record, expectations = _admission_record()
    admitted = admit_candidate_label(
        record,
        receipt_expectations=expectations,
        broker_signing_key=BROKER_KEY,
        evaluator_signing_key=EVALUATOR_KEY,
    )
    assert admitted["label"] == "VERIFIED_POSITIVE"
    assert admitted["evidence_class"] == "VALID_CAUSAL_EVIDENCE"
    assert all(row["passed"] for row in admitted["constraint_checks"])


def test_admission_rejects_wrong_issuer_signature_identity_and_reference_binding() -> None:
    record, expectations = _admission_record()
    wrong_issuer_payload = {
        key: value for key, value in record["causal_proof"].items()
        if key not in {"proof_id", "hmac_sha256"}
    }
    wrong_issuer_payload["issuer"] = "CALLER_ASSERTED_EVALUATOR"
    wrong_issuer = issue_causal_proof(wrong_issuer_payload, EVALUATOR_KEY)
    wrong_record = {
        **record,
        "causal_proof": wrong_issuer,
        "proof_ids": [wrong_issuer["proof_id"]],
    }
    rejected = admit_candidate_label(
        wrong_record,
        receipt_expectations=expectations,
        broker_signing_key=BROKER_KEY,
        evaluator_signing_key=EVALUATOR_KEY,
    )
    assert rejected["reason"] == "CAUSAL_PROOF_INVALID"
    assert "CAUSAL_PROOF_ISSUER_INVALID" in rejected["invalid_reasons"]

    tampered_signature = deepcopy(record)
    tampered_signature["causal_proof"]["operator_path"] = "query/wrong/path"
    rejected = admit_candidate_label(
        tampered_signature,
        receipt_expectations=expectations,
        broker_signing_key=BROKER_KEY,
        evaluator_signing_key=EVALUATOR_KEY,
    )
    assert rejected["reason"] == "CAUSAL_PROOF_INVALID"
    assert "CAUSAL_PROOF_SIGNATURE_INVALID" in rejected["invalid_reasons"]

    wrong_reference_payload = {
        key: value for key, value in record["causal_proof"].items()
        if key not in {"proof_id", "hmac_sha256"}
    }
    wrong_reference_payload["reference_commitment_sha256"] = "0" * 64
    wrong_reference = issue_causal_proof(wrong_reference_payload, EVALUATOR_KEY)
    wrong_record = {
        **record,
        "causal_proof": wrong_reference,
        "proof_ids": [wrong_reference["proof_id"]],
    }
    rejected = admit_candidate_label(
        wrong_record,
        receipt_expectations=expectations,
        broker_signing_key=BROKER_KEY,
        evaluator_signing_key=EVALUATOR_KEY,
    )
    assert rejected["reason"] == "REFERENCE_COMMITMENT_INVALID"


def test_protected_metric_is_checked_independently_from_target_recovery() -> None:
    record, expectations = _admission_record(intervention_rows=[["A", 10, 99]])
    admitted = admit_candidate_label(
        record,
        receipt_expectations=expectations,
        broker_signing_key=BROKER_KEY,
        evaluator_signing_key=EVALUATOR_KEY,
    )
    assert admitted["label"] == "UNKNOWN"
    assert admitted["evidence_class"] == "UNSUPPORTED_VERIFICATION"
    assert "PROTECTED_CONSTRAINTS_INDEPENDENTLY_PASSED" in admitted["missing"]


def test_graph_rejects_baseline_and_intervention_from_different_snapshots() -> None:
    receipts, expectations = _evidence()
    intervention_expectation = expectations[1]
    receipts[1] = _receipt(
        intervention_expectation,
        [["A", 10, 100]],
        transaction_snapshot_id="901:901:",
        parents=[expectations[0].action_id],
    )
    graph = verify_engine_receipts(receipts, expectations, BROKER_KEY)
    assert graph["valid"] is False
    assert "GRAPH_TRANSACTION_SNAPSHOT_ID_INVALID" in graph["reasons"]


def test_scorer_revalidates_graph_and_separates_taxonomy() -> None:
    valid = _score()
    assert valid["gsdr_numerator"] == 1
    assert valid["verification_taxonomy_counts"]["VERIFIED_CAUSAL"] == 1

    invalid = _score(tamper_receipt=True)
    assert invalid["gsdr_numerator"] == 0
    assert invalid["invalid_evidence_count"] == 1
    assert invalid["records"][0]["receipt_graph_valid"] is False

    unsupported = _score(intervention_rows=[["A", 10, 99]])
    assert unsupported["gsdr_numerator"] == 0
    assert unsupported["unsupported_verification_count"] == 1

    non_identifiable = _score(identifiable=False)
    assert non_identifiable["false_verification_count"] == 1
    assert non_identifiable["non_identifiable_false_accepts"] == 1

    abstention = _score(verdict="DIAGNOSED_UNVERIFIED")
    assert abstention["abstention_count"] == 1
    assert abstention["gsdr_numerator"] == 0


def test_scorer_rejects_posthoc_or_missing_reference_commitment() -> None:
    receipts, expectations = _evidence()
    prediction = {
        "incident_id": "INC-1", "ranked_candidate_ids": ["CAND-1"],
        "runtime_verdict": "VERIFIED_IN_SCOPE", "runtime_selected_candidate_id": "CAND-1",
        "receipt_graph_valid": True, "protected_controls_passed": True,
        "receipts": receipts,
    }
    body = {"records": [prediction]}
    bundle = {**body, "prediction_commitment_sha256": digest(body)}
    reference = [{
        "incident_id": "INC-1", "exact_candidate_id": "CAND-1",
        "independently_identifiable": True, "l2_proof_complete": True,
        "gsdr_denominator_admitted_before_prediction": True,
        "reference_result": {"columns": ["cohort", "target", "protected"], "rows": [["A", 10, 100]]},
        "target_metric": "target", "protected_metrics": ["protected"],
    }]
    result = score_locked_outputs(
        bundle, reference,
        reference_commitment_sha256="0" * 64,
        receipt_expectations_by_incident={"INC-1": expectations},
        broker_signing_key=BROKER_KEY,
    )
    assert result["reference_commitment_valid"] is False
    assert result["gsdr_status"] == "NOT_ESTABLISHED"
    assert result["invalid_evidence_count"] == 1
