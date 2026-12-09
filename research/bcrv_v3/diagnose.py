"""Autonomous oracle-free diagnosis entrypoint."""
from __future__ import annotations

from typing import Any

from .candidates import derive_candidates, technical_ranking
from .client import BrokerClient, BrokerError
from .models import ActionSpec, ExecutionReceiptV3, ReceiptPlan
from .policy import VerificationPolicyV3


FORBIDDEN_PUBLIC_KEYS = {
    "fault", "private_fault", "injected_cause", "expected_repair", "gold",
    "clean_snapshot", "correct_candidate", "group_id", "split_id",
}


def _receipt(value: dict[str, Any]) -> ExecutionReceiptV3:
    value = dict(value)
    value["result_columns"] = tuple(value["result_columns"])
    value["result_rows"] = tuple(tuple(row) for row in value["result_rows"])
    return ExecutionReceiptV3(**value)


def _plan(value: dict[str, Any]) -> ReceiptPlan:
    value = dict(value)
    value["key_columns"] = tuple(value["key_columns"])
    value["target_metrics"] = tuple(value["target_metrics"])
    value["metric_columns"] = tuple(value["metric_columns"])
    value["untested_plausible_candidates"] = tuple(value["untested_plausible_candidates"])
    value["actions"] = tuple(ActionSpec(**row) for row in value["actions"])
    return ReceiptPlan(**value)


def diagnose(public_incident: dict[str, Any], broker: BrokerClient) -> dict[str, Any]:
    if FORBIDDEN_PUBLIC_KEYS.intersection(public_incident):
        raise ValueError("PUBLIC_INCIDENT_CONTAINS_ORACLE_FIELD")
    required = {"incident_handle", "observed_sql", "contract", "evidence_scope", "resource_limits"}
    if not required.issubset(public_incident):
        raise ValueError("PUBLIC_INCIDENT_SCHEMA_INVALID")
    candidates = derive_candidates(public_incident)
    technical = technical_ranking(candidates)
    business = candidates
    result: dict[str, Any] = {
        "incident_handle": public_incident["incident_handle"],
        "candidate_count": len(candidates),
        "technical_ranking": [row.public_dict() for row in technical],
        "business_ranking": [row.public_dict() for row in business],
        "selected_candidate": business[0].public_dict() if business else None,
        "oracle_fields_seen": [],
    }
    if public_incident["contract"].get("baseline_kind") == "NONE":
        result.update({"verdict": "INSUFFICIENT_BASELINE", "reasons": ["NO_AUTHORIZED_TARGET_BASELINE"], "receipts": []})
        return result
    if not business or business[0].patch_plan_id is None:
        result.update({"verdict": "DIAGNOSED_UNVERIFIED", "reasons": ["NO_SUPPORTED_SCOPED_PATCH"], "receipts": []})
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
    decision = VerificationPolicyV3().evaluate(plan=plan, receipts=receipts, broker_verified_receipt_ids=verified)
    result.update({
        "verdict": decision.verdict,
        "decision": decision.public_dict(),
        "plan": plan.public_dict(),
        "receipts": [row.public_dict() for row in receipts],
        "broker_verified_receipt_ids": sorted(verified),
        "cost": execution["cost"],
    })
    return result
