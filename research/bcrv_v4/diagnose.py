"""Batch 09 autonomous entrypoint over public incident inputs."""
from __future__ import annotations

import hashlib
import json
from typing import Any

from .candidates import derive_candidates, technical_ranking, structural_artifact_sha256
from .client import BrokerClient, BrokerError
from .detection import evaluate_detection
from .event_evidence import evaluate_event_evidence
from .models import ActionSpec, CandidateAssessment, EvidenceProof, ExecutionReceiptV4, MetricSpec, ReceiptPlan
from .policy import VerificationPolicyV4


FORBIDDEN_PUBLIC_KEYS = {
    "fault", "private_fault", "injected_cause", "expected_repair", "gold",
    "clean_snapshot", "correct_candidate", "group_id", "split_id", "mutation_id",
}


def _receipt(value: dict[str, Any]) -> ExecutionReceiptV4:
    value = dict(value)
    value["result_columns"] = tuple(value["result_columns"])
    value["result_rows"] = tuple(tuple(row) for row in value["result_rows"])
    return ExecutionReceiptV4(**value)


def _plan(value: dict[str, Any]) -> ReceiptPlan:
    value = dict(value)
    value["key_columns"] = tuple(value["key_columns"])
    value["expected_key_universe"] = tuple(tuple(row) for row in value["expected_key_universe"])
    value["target_metrics"] = tuple(value["target_metrics"])
    value["metric_specs"] = tuple(MetricSpec(**row) for row in value["metric_specs"])
    value["actions"] = tuple(ActionSpec(**row) for row in value["actions"])
    value["candidate_assessments"] = tuple(CandidateAssessment(
        row["candidate_id"], row["status"], tuple(row["evidence_ids"]), row["reason"]
    ) for row in value["candidate_assessments"])
    value["candidate_inventory"] = tuple(value["candidate_inventory"])
    value["evidence_inventory"] = tuple(EvidenceProof(
        row["evidence_id"], row["candidate_id"], row["proof_type"],
        row["artifact_sha256"], row["contract_sha256"], tuple(row["required_action_ids"]),
        row.get("source_ledger_sha256"), row.get("observed_inventory_sha256"),
        tuple(row.get("source_receipt_ids", ())), row.get("source_plan_id"),
        row.get("source_snapshot_sha256"),
    ) for row in value["evidence_inventory"])
    return ReceiptPlan(**value)


def _bound_event_summary(
    public_incident: dict[str, Any], summary: dict[str, Any] | None,
    plan: ReceiptPlan, receipts: tuple[ExecutionReceiptV4, ...], verified: set[str],
) -> dict[str, Any]:
    if not isinstance(summary, dict):
        return {"status": "UNAVAILABLE", "reason": "BROKER_EVENT_SUMMARY_MISSING", "business_event_integrity_established": False}
    if summary.get("status") in {"UNAVAILABLE", "INSUFFICIENT_EVIDENCE"}:
        return summary
    event_specs = {
        row.action_id: row for row in plan.actions
        if row.action_id.startswith("EVENT_INVENTORY_")
    }
    event_receipts = {
        row.action_id: row for row in receipts
        if row.action_id.startswith("EVENT_INVENTORY_")
    }
    expected_artifact = structural_artifact_sha256(
        public_incident["observed_sql"], public_incident["contract"],
    )
    contract_digest = hashlib.sha256(json.dumps(
        public_incident["contract"], sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    ).encode()).hexdigest()
    if (
        len(event_specs) != len(public_incident["contract"]["relations"])
        or set(event_receipts) != set(event_specs)
        or summary.get("incident_handle") != public_incident["incident_handle"]
        or summary.get("plan_id") != plan.plan_id
        or summary.get("candidate_id") != plan.candidate_id
        or summary.get("issuer") != "DATASENTINEL_BATCH09_BROKER"
        or summary.get("artifact_sha256") != expected_artifact
        or summary.get("contract_sha256") != contract_digest
        or not summary.get("source_ledger_sha256")
        or len(str(summary.get("source_ledger_sha256"))) != 64
        or set(summary.get("receipt_ids", ())) != {row.receipt_id for row in event_receipts.values()}
        or any(row.receipt_id not in verified for row in event_receipts.values())
    ):
        return {"status": "INSUFFICIENT_EVIDENCE", "reason": "BROKER_EVENT_SUMMARY_BINDING_INVALID", "business_event_integrity_established": False}
    snapshot_pairs = {(row.snapshot_sha256, row.snapshot_token_sha256) for row in event_receipts.values()}
    run_ids = {row.run_id for row in event_receipts.values()}
    if (
        len(snapshot_pairs) != 1 or len(run_ids) != 1
        or next(iter(snapshot_pairs))[0] != summary.get("snapshot_sha256")
        or next(iter(snapshot_pairs))[1] != summary.get("snapshot_token_sha256")
        or next(iter(run_ids)) != summary.get("run_id")
        or any(
            row.incident_handle != public_incident["incident_handle"]
            or row.plan_id != plan.plan_id or row.candidate_id != plan.candidate_id
            or row.execution_status != "EXECUTED_SUCCESS" or not row.transaction_read_only
            or row.transaction_isolation.lower() != "repeatable read"
            for row in event_receipts.values()
        )
    ):
        return {"status": "INSUFFICIENT_EVIDENCE", "reason": "BROKER_EVENT_RECEIPT_SCOPE_INVALID", "business_event_integrity_established": False}
    actual_rows = {}
    for action_id, receipt in event_receipts.items():
        role = action_id.removeprefix("EVENT_INVENTORY_")
        rows = [list(row) for row in receipt.result_rows]
        actual_rows[role] = sorted(rows, key=lambda row: json.dumps(row, separators=(",", ":"), ensure_ascii=True))
    inventory_digest = hashlib.sha256(json.dumps(
        actual_rows, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    ).encode()).hexdigest()
    if inventory_digest != summary.get("inventory_sha256"):
        return {"status": "INSUFFICIENT_EVIDENCE", "reason": "BROKER_EVENT_INVENTORY_RECEIPT_MISMATCH", "business_event_integrity_established": False}
    expected_evidence_digest = hashlib.sha256(json.dumps({
        "ledger_sha256": summary["source_ledger_sha256"],
        "inventory_sha256": inventory_digest,
        "receipt_ids": sorted(summary["receipt_ids"]),
        "plan_id": plan.plan_id,
        "snapshot_sha256": summary["snapshot_sha256"],
        "artifact_sha256": expected_artifact,
        "contract_sha256": contract_digest,
    }, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()
    if summary.get("evidence_digest") != expected_evidence_digest:
        return {"status": "INSUFFICIENT_EVIDENCE", "reason": "BROKER_EVENT_EVIDENCE_DIGEST_MISMATCH", "business_event_integrity_established": False}
    return summary


def diagnose(public_incident: dict[str, Any], broker: BrokerClient) -> dict[str, Any]:
    if FORBIDDEN_PUBLIC_KEYS.intersection(public_incident):
        raise ValueError("PUBLIC_INCIDENT_CONTAINS_ORACLE_FIELD")
    required = {
        "incident_handle", "observed_sql", "contract", "evidence_scope",
        "resource_limits", "authorized_cohorts",
    }
    allowed = required | {"snapshot_id"}
    if not required.issubset(public_incident) or not set(public_incident).issubset(allowed):
        raise ValueError("PUBLIC_INCIDENT_SCHEMA_INVALID")
    try:
        observation = broker.observe(public_incident["incident_handle"])
        observation_verified = broker.verify(observation["receipts"])
    except BrokerError as exc:
        return {
            "incident_handle": public_incident["incident_handle"], "candidate_count": 0,
            "technical_ranking": [], "business_ranking": [], "selected_candidate": None,
            "oracle_fields_seen": [], "detection": {"status": "UNKNOWN", "reason": exc.code},
            "verdict": exc.code, "reasons": [exc.code], "receipts": [],
        }
    observation_plan = _plan(observation["plan"])
    observation_receipts = tuple(_receipt(row) for row in observation["receipts"])
    detection = evaluate_detection(observation_plan, observation_receipts, observation_verified)
    event_integrity = _bound_event_summary(
        public_incident, observation.get("event_evidence"), observation_plan,
        observation_receipts, observation_verified,
    )
    candidates = derive_candidates(public_incident, event_integrity=event_integrity)
    technical = technical_ranking(candidates)
    business = candidates
    result: dict[str, Any] = {
        "incident_handle": public_incident["incident_handle"],
        "candidate_count": len(candidates),
        "technical_ranking": [row.public_dict() for row in technical],
        "business_ranking": [row.public_dict() for row in business],
        "selected_candidate": business[0].public_dict() if business else None,
        "oracle_fields_seen": [],
        "detection": detection,
        "event_integrity": event_integrity,
        "observation": {
            "plan": observation_plan.public_dict(),
            "receipts": [row.public_dict() for row in observation_receipts],
            "broker_verified_receipt_ids": sorted(observation_verified),
            "cost": observation["cost"],
        },
    }
    if detection["status"] == "UNKNOWN":
        reason = detection.get("reason", "OBSERVATION_EVIDENCE_INSUFFICIENT")
        result.update({"verdict": "INSUFFICIENT_OBSERVATION_EVIDENCE", "reasons": [reason], "receipts": []})
        return result
    if detection["status"] == "NO_OBSERVED_DISCREPANCY_IN_SCOPE" and event_integrity["status"] != "EVENT_INTEGRITY_DISCREPANCY":
        reasons = ["CURRENT_SNAPSHOT_SQL_RESULT_ONLY"]
        if event_integrity["status"] == "NO_EVENT_DISCREPANCY_IN_SCOPE":
            reasons.append("AUTHORIZED_EVENT_MANIFEST_MATCHES_IN_SCOPE")
        else:
            reasons.extend(["DATA_INTEGRITY_COMPLETENESS_NOT_ESTABLISHED", event_integrity["reason"]])
        result.update({
            "verdict": "NO_OBSERVED_DISCREPANCY_IN_SCOPE",
            "reasons": reasons,
            "receipts": [],
        })
        return result
    if not business or business[0].patch_plan_id is None:
        reasons = ["NO_SUPPORTED_SCOPED_PATCH"]
        if event_integrity["status"] == "EVENT_INTEGRITY_DISCREPANCY":
            reasons.extend(["AUTHORIZED_EVENT_MANIFEST_SUPPORTS_CAUSE", "SOURCE_WRITE_OR_RECONSTRUCTION_NOT_AUTHORIZED"])
        result.update({"verdict": "DIAGNOSED_UNVERIFIED", "reasons": reasons, "receipts": []})
        return result
    selected = business[0]
    try:
        execution = broker.execute_plan(public_incident["incident_handle"], selected.candidate_id)
        verified = broker.verify(execution["receipts"])
    except BrokerError as exc:
        result.update({"verdict": exc.code, "reasons": [exc.code], "receipts": []})
        return result
    plan = _plan(execution["plan"])
    receipts = tuple(_receipt(row) for row in execution["receipts"])
    execution_event_integrity = _bound_event_summary(
        public_incident, execution.get("event_evidence"), plan, receipts, verified,
    )
    verified_all = set(verified) | set(observation_verified)
    decision = VerificationPolicyV4().evaluate(
        plan=plan, receipts=receipts, broker_verified_receipt_ids=verified_all,
        supporting_receipts=observation_receipts,
        event_evidence=execution_event_integrity,
        event_evidence_consistent=execution.get("event_evidence_consistent") is True,
    )
    result.update({
        "verdict": decision.verdict,
        "decision": decision.public_dict(),
        "plan": plan.public_dict(),
        "receipts": [row.public_dict() for row in receipts],
        "broker_verified_receipt_ids": sorted(verified),
        "cost": execution["cost"],
    })
    return result
