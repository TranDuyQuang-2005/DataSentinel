"""Evaluator-only, evidence-bound L1/L2 label admission.

Identifiers and booleans are indexes, not proof. Admission requires signed
PostgreSQL receipts, exact identity/action/snapshot bindings, a signed causal
proof, a pre-prediction registration commitment, and constraint results that
this module recomputes from receipt content.
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Any, Iterable, Mapping

from research.remediation_v2_trust.receipts import ReceiptExpectation, canonical_bytes

from .public import derive_public_candidates, digest, validate_public_incident
from .trust import evaluate_reference_constraints, verify_engine_receipts


CAUSAL_PROOF_ISSUER = "DATASENTINEL_INDEPENDENT_EVALUATOR"


def issue_causal_proof(payload: Mapping[str, Any], signing_key: bytes) -> dict[str, Any]:
    """Create a content-addressed evaluator proof for offline custody.

    This helper does not imply independent custody. The key must be supplied by
    the evaluator/custodian boundary; it is never loaded from the runtime.
    """

    if not isinstance(signing_key, bytes) or len(signing_key) < 32:
        raise ValueError("EVALUATOR_SIGNING_KEY_MIN_32_BYTES")
    body = dict(payload)
    if "proof_id" in body or "hmac_sha256" in body:
        raise ValueError("PROOF_SIGNATURE_FIELDS_CALLER_CONTROLLED")
    body["proof_id"] = "IE1-PROOF-" + digest(body)[:32].upper()
    body["hmac_sha256"] = hmac.new(signing_key, canonical_bytes(body), hashlib.sha256).hexdigest()
    return body


def _verify_causal_proof(proof: Mapping[str, Any], signing_key: bytes | None) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    if not isinstance(signing_key, bytes) or len(signing_key) < 32:
        return False, ["EVALUATOR_VERIFICATION_KEY_MISSING"]
    value = dict(proof)
    signature = value.pop("hmac_sha256", None)
    if not isinstance(signature, str) or not hmac.compare_digest(
        signature, hmac.new(signing_key, canonical_bytes(value), hashlib.sha256).hexdigest(),
    ):
        reasons.append("CAUSAL_PROOF_SIGNATURE_INVALID")
    proof_id = value.get("proof_id")
    unsigned = {key: item for key, item in value.items() if key != "proof_id"}
    if proof_id != "IE1-PROOF-" + digest(unsigned)[:32].upper():
        reasons.append("CAUSAL_PROOF_ID_INVALID")
    if value.get("issuer") != CAUSAL_PROOF_ISSUER:
        reasons.append("CAUSAL_PROOF_ISSUER_INVALID")
    return not reasons, reasons


def _unknown(reason: str, *, evidence_class: str = "INVALID_EVIDENCE", **extra: Any) -> dict[str, Any]:
    return {
        "label": "UNKNOWN",
        "causal_level": "L1_DISCREPANCY",
        "reason": reason,
        "evidence_class": evidence_class,
        **extra,
    }


def _reference_commitment(record: Mapping[str, Any], proof: Mapping[str, Any]) -> bool:
    reference_result = proof.get("reference_result")
    if not isinstance(reference_result, Mapping):
        return False
    value = {
        "incident_id": record.get("incident_id"),
        "reference_id": proof.get("reference_id"),
        "reference_result": dict(reference_result),
    }
    return proof.get("reference_commitment_sha256") == digest(value)


def _registration_commitment(record: Mapping[str, Any], proof: Mapping[str, Any]) -> bool:
    registration = record.get("registration_record")
    if not isinstance(registration, Mapping):
        return False
    required = {
        "incident_id", "candidate_id", "plan_id", "action_ids",
        "registered_at_utc", "prediction_commitment_sha256",
    }
    if set(registration) != required:
        return False
    if registration.get("incident_id") != record.get("incident_id"):
        return False
    if registration.get("candidate_id") != record.get("candidate_id"):
        return False
    action_ids = registration.get("action_ids")
    if not isinstance(action_ids, list) or not action_ids or not all(isinstance(value, str) and value for value in action_ids):
        return False
    prediction_commitment = registration.get("prediction_commitment_sha256")
    if not isinstance(prediction_commitment, str) or len(prediction_commitment) != 64:
        return False
    return proof.get("registration_commitment_sha256") == digest(dict(registration))


def _inventory_difference(
    public_incident: Mapping[str, Any], candidate: Mapping[str, Any], receipt: Mapping[str, Any],
) -> dict[str, Any] | None:
    roles = list(candidate.get("relation_roles", []))
    if len(roles) != 1:
        return None
    evidence = public_incident.get("authorized_evidence", {})
    inventories = evidence.get("role_inventories", []) if isinstance(evidence, Mapping) else []
    inventory = next((
        row for row in inventories
        if isinstance(row, Mapping) and str(row.get("role")) == str(roles[0])
    ), None)
    if not isinstance(inventory, Mapping) or set(inventory) < {
        "role", "declaration_id", "complete", "expected_columns", "expected_rows", "expected_digest",
    } or inventory.get("complete") is not True:
        return None
    expected_document = {
        "columns": inventory.get("expected_columns"), "rows": inventory.get("expected_rows"),
    }
    if inventory.get("expected_digest") != digest(expected_document):
        return None
    actual_document = {
        "columns": receipt.get("result_columns"), "rows": receipt.get("result_rows"),
    }
    if list(expected_document["columns"] or []) != list(actual_document["columns"] or []):
        return None
    try:
        expected = {tuple(row[:-1]): int(row[-1]) for row in expected_document["rows"]}
        actual = {tuple(row[:-1]): int(row[-1]) for row in actual_document["rows"]}
    except (TypeError, ValueError, IndexError):
        return None
    keys = set(expected) | set(actual)
    return {
        "extra_multiplicity": sum(max(0, actual.get(key, 0) - expected.get(key, 0)) for key in keys),
        "missing_multiplicity": sum(max(0, expected.get(key, 0) - actual.get(key, 0)) for key in keys),
    }


def _verified_candidate_exclusion(
    candidate_id: str,
    row: Mapping[str, Any],
    *,
    public_incident: Mapping[str, Any],
    public_candidates: Mapping[str, Mapping[str, Any]],
    verified_receipts: set[str],
    receipts_by_id: Mapping[str, Mapping[str, Any]],
    baseline: Mapping[str, Any],
) -> bool:
    """Recompute an exclusion; an evaluator assessment string is never proof."""

    if row.get("assessment") not in {"EXCLUDED", "REFUTED"}:
        return False
    candidate = public_candidates.get(candidate_id)
    if candidate is None:
        return False
    ids = row.get("receipt_ids")
    if not isinstance(ids, list) or not ids or any(value not in verified_receipts for value in ids):
        return False
    receipts = [receipts_by_id.get(str(value)) for value in ids]
    if any(receipt is None for receipt in receipts):
        return False
    candidate_receipts = [receipt for receipt in receipts if receipt is not None]
    if any(
        str(receipt.get("candidate_id")) != candidate_id
        or receipt.get("execution_status") != "EXECUTED_SUCCESS"
        for receipt in candidate_receipts
    ):
        return False
    probes = [receipt for receipt in candidate_receipts if receipt.get("role") == "CANDIDATE_LOCAL_PROBE"]
    family = str(candidate.get("family"))
    if family in {"F01", "F02"}:
        if len(probes) != 1:
            return False
        difference = _inventory_difference(public_incident, candidate, probes[0])
        if difference is None:
            return False
        key = "extra_multiplicity" if family == "F01" else "missing_multiplicity"
        return difference[key] == 0
    if family == "F04":
        return (
            len(probes) == 1
            and candidate.get("details", {}).get("predicate_present") is True
            and probes[0].get("result_digest") == baseline.get("result_digest")
        )
    if family == "F05":
        return (
            len(probes) == 1
            and candidate.get("details", {}).get("group_matches") is True
            and probes[0].get("result_digest") == baseline.get("result_digest")
        )
    return False


def _alternative_set_resolved(
    proof: Mapping[str, Any],
    verified_receipts: set[str],
    receipts_by_id: Mapping[str, Mapping[str, Any]],
    *,
    public_incident: Mapping[str, Any],
    public_candidates: Mapping[str, Mapping[str, Any]],
    baseline: Mapping[str, Any],
) -> bool:
    inventory = proof.get("candidate_inventory")
    current = proof.get("candidate_id")
    alternatives = proof.get("alternative_assessments")
    if (
        not isinstance(inventory, list)
        or not inventory
        or len(inventory) != len(set(inventory))
        or current not in inventory
        or not isinstance(alternatives, list)
    ):
        return False
    by_candidate: dict[str, Mapping[str, Any]] = {}
    for row in alternatives:
        if not isinstance(row, Mapping):
            return False
        candidate_id = str(row.get("candidate_id", ""))
        if candidate_id in by_candidate or candidate_id == current:
            return False
        by_candidate[candidate_id] = row
    expected_alternatives = set(map(str, inventory)) - {str(current)}
    if set(by_candidate) != expected_alternatives:
        return False
    for candidate_id, row in by_candidate.items():
        if not _verified_candidate_exclusion(
            candidate_id, row,
            public_incident=public_incident,
            public_candidates=public_candidates,
            verified_receipts=verified_receipts,
            receipts_by_id=receipts_by_id,
            baseline=baseline,
        ):
            return False
    return True


def admit_candidate_label(
    record: Mapping[str, Any],
    *,
    receipt_expectations: Iterable[ReceiptExpectation] | None = None,
    broker_signing_key: bytes | None = None,
    evaluator_signing_key: bytes | None = None,
) -> dict[str, Any]:
    required_identity = {
        "incident_id", "candidate_id", "object_identity", "operator_path", "mechanism"
    }
    if any(not isinstance(record.get(name), str) or not record.get(name) for name in required_identity):
        return _unknown("IDENTITY_INCOMPLETE")

    proof_ids = record.get("proof_ids")
    receipt_ids = record.get("receipt_ids")
    if not isinstance(proof_ids, list) or not proof_ids or not all(isinstance(value, str) and value for value in proof_ids):
        return _unknown("REFERENCE_PROOF_IDS_MISSING")
    if not isinstance(receipt_ids, list) or not receipt_ids or not all(isinstance(value, str) and value for value in receipt_ids):
        return _unknown("ACTUAL_RECEIPTS_MISSING")

    proof = record.get("causal_proof")
    receipts = record.get("receipts")
    expectations = list(receipt_expectations or ())
    if not isinstance(proof, Mapping):
        return _unknown("CAUSAL_PROOF_MISSING")
    if not isinstance(receipts, list) or not receipts or not all(isinstance(row, Mapping) for row in receipts):
        return _unknown("RECEIPT_CONTENT_MISSING")
    proof_valid, proof_reasons = _verify_causal_proof(proof, evaluator_signing_key)
    if not proof_valid:
        return _unknown("CAUSAL_PROOF_INVALID", invalid_reasons=proof_reasons)
    if proof_ids != [proof.get("proof_id")]:
        return _unknown("CAUSAL_PROOF_ID_BINDING_INVALID")
    for name in required_identity:
        if proof.get(name) != record.get(name):
            return _unknown("CAUSAL_PROOF_IDENTITY_BINDING_INVALID", invalid_field=name)
    if proof.get("requested_label") != record.get("requested_label"):
        return _unknown("CAUSAL_PROOF_LABEL_BINDING_INVALID")
    if not _reference_commitment(record, proof):
        return _unknown("REFERENCE_COMMITMENT_INVALID")
    if not _registration_commitment(record, proof):
        return _unknown("REGISTRATION_COMMITMENT_INVALID")
    if not expectations or not isinstance(broker_signing_key, bytes):
        return _unknown("RECEIPT_VERIFICATION_CONTEXT_MISSING")

    graph = verify_engine_receipts(receipts, expectations, broker_signing_key)
    if not graph.get("valid"):
        return _unknown("RECEIPT_GRAPH_INVALID", invalid_reasons=graph.get("reasons", []))
    verified_receipts = set(map(str, graph.get("verified_receipt_ids", [])))
    proof_receipt_ids = proof.get("receipt_ids")
    if not isinstance(proof_receipt_ids, list) or set(receipt_ids) != set(map(str, proof_receipt_ids)) or any(
        value not in verified_receipts for value in receipt_ids
    ):
        return _unknown("RECEIPT_ID_BINDING_INVALID")
    receipts_by_id = {str(row.get("receipt_id")): row for row in receipts}
    baseline = receipts_by_id.get(str(proof.get("baseline_receipt_id")))
    if baseline is None:
        return _unknown("CAUSAL_BASELINE_RECEIPT_MISSING")
    if baseline.get("role") != "OBSERVED_BASELINE" or baseline.get("candidate_id") != "__INCIDENT__":
        return _unknown("BASELINE_ACTION_BINDING_INVALID")
    if baseline.get("execution_status") != "EXECUTED_SUCCESS":
        return _unknown("CAUSAL_BASELINE_EXECUTION_INCOMPLETE")

    registration = record["registration_record"]
    registered_actions = set(map(str, registration.get("action_ids", [])))
    receipt_actions = {str(row.get("action_id")) for row in receipts}
    if not receipt_actions <= registered_actions:
        return _unknown("REGISTRATION_ACTION_BINDING_INVALID")

    public_value = record.get("public_incident")
    alternative_rows = proof.get("alternative_assessments", [])
    public_candidates: dict[str, Mapping[str, Any]]
    if isinstance(public_value, Mapping):
        try:
            public_incident = validate_public_incident(public_value)
            candidate_rows = derive_public_candidates(public_incident)
        except Exception:
            return _unknown("PUBLIC_INCIDENT_INVALID")
        if public_incident.incident_id != record.get("incident_id"):
            return _unknown("PUBLIC_INCIDENT_IDENTITY_BINDING_INVALID")
        public_candidates = {str(row["candidate_id"]): row for row in candidate_rows}
        if str(record.get("candidate_id")) not in public_candidates:
            return _unknown("CANDIDATE_NOT_PUBLICLY_DERIVED")
        if (
            baseline.get("contract_digest") != public_incident.contract_digest
            or baseline.get("schema_digest") != public_incident.catalog_digest
            or baseline.get("snapshot_digest") != public_incident.snapshot_digest
        ):
            return _unknown("PUBLIC_INCIDENT_RECEIPT_BINDING_INVALID")
    else:
        # Legacy single-candidate evidence does not need competitor exclusion.
        # Any negative or multi-candidate claim must bind the public incident so
        # this evaluator can independently re-derive the candidate identities.
        if record.get("requested_label") == "VERIFIED_NEGATIVE" or alternative_rows:
            return _unknown("PUBLIC_INCIDENT_MISSING")
        public_value = {}
        public_candidates = {str(record.get("candidate_id")): {}}

    reference_result = proof["reference_result"]
    baseline_document = {"columns": baseline.get("result_columns"), "rows": baseline.get("result_rows")}
    target_metric = proof.get("target_metric")
    protected_metrics = proof.get("protected_metrics")
    if not isinstance(target_metric, str) or not isinstance(protected_metrics, list):
        return _unknown("CONSTRAINT_DEFINITION_INVALID")
    baseline_checks = evaluate_reference_constraints(
        reference_result, baseline_document,
        target_metric=target_metric, protected_metrics=protected_metrics,
    )
    baseline_discrepant = baseline_checks.get("target_recovered") is False

    requested = record.get("requested_label")
    if requested == "VERIFIED_POSITIVE":
        if proof.get("outcome") != "SUPPORTED":
            return _unknown("CAUSAL_PROOF_OUTCOME_INVALID")
        intervention = receipts_by_id.get(str(proof.get("intervention_receipt_id")))
        if intervention is None:
            return _unknown("CAUSAL_INTERVENTION_RECEIPT_MISSING")
        if intervention.get("role") != "CANDIDATE_LOCAL_INTERVENTION" or intervention.get("candidate_id") != record.get("candidate_id"):
            return _unknown("INTERVENTION_ACTION_BINDING_INVALID")
        if intervention.get("execution_status") != "EXECUTED_SUCCESS":
            return _unknown("CAUSAL_INTERVENTION_EXECUTION_INCOMPLETE")
        intervention_document = {
            "columns": intervention.get("result_columns"), "rows": intervention.get("result_rows"),
        }
        intervention_checks = evaluate_reference_constraints(
            reference_result, intervention_document,
            target_metric=target_metric, protected_metrics=protected_metrics,
        )
        changed = baseline.get("result_digest") != intervention.get("result_digest")
        alternatives_resolved = _alternative_set_resolved(
            proof, verified_receipts, receipts_by_id,
            public_incident=public_value,
            public_candidates=public_candidates,
            baseline=baseline,
        )
        missing: list[str] = []
        if not baseline_discrepant:
            missing.append("BASELINE_TARGET_DISCREPANT")
        if not changed:
            missing.append("INTERVENTION_CHANGED")
        if intervention_checks.get("target_recovered") is not True:
            missing.append("TARGET_RECOVERED")
        if intervention_checks.get("protected_controls_passed") is not True:
            missing.append("PROTECTED_CONSTRAINTS_INDEPENDENTLY_PASSED")
        if not alternatives_resolved:
            missing.append("ALTERNATIVE_SET_RESOLVED")
        if missing:
            return _unknown(
                "L2_SUPPORT_INCOMPLETE", evidence_class="UNSUPPORTED_VERIFICATION",
                missing=missing, constraint_checks=intervention_checks.get("checks", []),
            )
        return {
            "label": "VERIFIED_POSITIVE",
            "causal_level": "L2_CAUSAL_CANDIDATE",
            "reason": "CRYPTOGRAPHIC_CANDIDATE_LOCAL_CAUSAL_PROOF",
            "evidence_class": "VALID_CAUSAL_EVIDENCE",
            "admission_id": "IE1-LABEL-" + digest({
                "identity": {key: record[key] for key in sorted(required_identity)},
                "proof_id": proof["proof_id"],
                "receipt_ids": sorted(receipt_ids),
                "transaction_snapshot_id": graph.get("transaction_snapshot_id"),
            })[:28].upper(),
            "constraint_checks": intervention_checks.get("checks", []),
        }
    if requested == "VERIFIED_NEGATIVE":
        if proof.get("outcome") not in {"EXCLUDED", "REFUTED"}:
            return _unknown("NEGATIVE_EXCLUSION_INCOMPLETE", evidence_class="UNSUPPORTED_VERIFICATION")
        exclusion = {
            "candidate_id": record.get("candidate_id"),
            "assessment": proof.get("outcome"),
            "receipt_ids": proof.get("candidate_receipt_ids"),
        }
        exclusion_valid = _verified_candidate_exclusion(
            str(record.get("candidate_id")), exclusion,
            public_incident=public_value,
            public_candidates=public_candidates,
            verified_receipts=verified_receipts,
            receipts_by_id=receipts_by_id,
            baseline=baseline,
        )
        if not baseline_discrepant or not exclusion_valid:
            return _unknown("NEGATIVE_EXCLUSION_INCOMPLETE", evidence_class="UNSUPPORTED_VERIFICATION")
        if not isinstance(proof.get("candidate_specific_exclusion_reason"), str) or not proof.get("candidate_specific_exclusion_reason"):
            return _unknown("NEGATIVE_EXCLUSION_REASON_MISSING", evidence_class="UNSUPPORTED_VERIFICATION")
        return {
            "label": "VERIFIED_NEGATIVE",
            "causal_level": "L2_CAUSAL_CANDIDATE",
            "reason": "SIGNED_CANDIDATE_SPECIFIC_EXCLUSION",
            "evidence_class": "VALID_CAUSAL_EVIDENCE",
            "admission_id": "IE1-LABEL-" + digest({
                "identity": {key: record[key] for key in sorted(required_identity)},
                "proof_id": proof["proof_id"],
                "receipt_ids": sorted(receipt_ids),
                "transaction_snapshot_id": graph.get("transaction_snapshot_id"),
            })[:28].upper(),
        }
    return _unknown("REQUESTED_LABEL_NOT_ADMISSIBLE", evidence_class="ABSTENTION")


def audit_label_records(
    records: Iterable[Mapping[str, Any]],
    *,
    receipt_expectations_by_incident: Mapping[str, Iterable[ReceiptExpectation]] | None = None,
    broker_signing_key: bytes | None = None,
    evaluator_signing_key: bytes | None = None,
) -> dict[str, Any]:
    rows = []
    counts: dict[str, int] = {}
    evidence_counts: dict[str, int] = {}
    expectation_map = receipt_expectations_by_incident or {}
    for record in records:
        admitted = admit_candidate_label(
            record,
            receipt_expectations=expectation_map.get(str(record.get("incident_id")), ()),
            broker_signing_key=broker_signing_key,
            evaluator_signing_key=evaluator_signing_key,
        )
        rows.append({
            "incident_id": record.get("incident_id"),
            "candidate_id": record.get("candidate_id"),
            **admitted,
        })
        counts[admitted["label"]] = counts.get(admitted["label"], 0) + 1
        evidence_class = str(admitted.get("evidence_class", "INVALID_EVIDENCE"))
        evidence_counts[evidence_class] = evidence_counts.get(evidence_class, 0) + 1
    return {
        "schema_version": "independent-engine-label-audit-2.0.0",
        "claim_status": "MEASURED",
        "counts": dict(sorted(counts.items())),
        "evidence_class_counts": dict(sorted(evidence_counts.items())),
        "records": rows,
        "unknown_treated_as_negative": False,
        "runtime_called": False,
    }
