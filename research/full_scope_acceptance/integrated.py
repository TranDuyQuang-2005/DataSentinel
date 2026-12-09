"""P0/BCRV v4 live verification with a fail-closed frozen-P2 pre-replay adapter."""
from __future__ import annotations

from typing import Any

from research.bcrv_v4.candidates import derive_candidates, technical_ranking
from research.bcrv_v4.client import BrokerClient, BrokerError
from research.bcrv_v4.detection import evaluate_detection
from research.bcrv_v4.diagnose import _bound_event_summary, _plan, _receipt
from research.bcrv_v4.policy import VerificationPolicyV4

from .ranker import FrozenP2Adapter


FORBIDDEN_PUBLIC_KEYS = {
    "fault", "private_fault", "injected_cause", "expected_repair", "gold",
    "clean_snapshot", "correct_candidate", "group_id", "split_id", "mutation_id",
}


def _ranking_decision(
    public_incident: dict[str, Any],
    business_candidates: list[Any],
    adapter: FrozenP2Adapter,
) -> dict[str, Any]:
    public_rows = [row.public_dict() for row in business_candidates]
    p2 = adapter.rank_for_live_v4(public_incident, public_rows)
    p0_order = [row.candidate_id for row in business_candidates]
    # Current exact-cause/dependency revalidation is partial.  Even a compatible
    # P2 order is display-only in this acceptance pass; P0 remains authoritative.
    return {
        "p0_ranked_candidate_ids": p0_order,
        "p2": p2,
        "verification_driver": "DETERMINISTIC_P0_BCRV_V4",
        "verification_order": p0_order,
        "ranker_never_sets_verdict": True,
    }


def integrated_diagnose(
    public_incident: dict[str, Any],
    broker: BrokerClient,
    adapter: FrozenP2Adapter,
) -> dict[str, Any]:
    """Observe -> rank/fallback -> authorized replay -> N3/N4 policy verdict."""

    if FORBIDDEN_PUBLIC_KEYS.intersection(public_incident):
        raise ValueError("PUBLIC_INCIDENT_CONTAINS_ORACLE_FIELD")
    required = {
        "incident_handle", "observed_sql", "contract", "evidence_scope",
        "resource_limits", "authorized_cohorts",
    }
    if not required.issubset(public_incident) or not set(public_incident).issubset(required | {"snapshot_id"}):
        raise ValueError("PUBLIC_INCIDENT_SCHEMA_INVALID")
    try:
        observation = broker.observe(public_incident["incident_handle"])
        observation_verified = broker.verify(observation["receipts"])
    except BrokerError as exc:
        return {
            "incident_handle": public_incident["incident_handle"],
            "verdict": exc.code,
            "live_conclusion": {"verdict": exc.code, "reasons": [exc.code]},
            "ranking": {"verification_driver": "DETERMINISTIC_P0_BCRV_V4", "p2": {"mode": "NOT_RUN_BROKER_UNAVAILABLE"}},
            "receipts": [],
            "n6": {"enabled": False, "status": "DEVELOPMENT_DISABLED_IN_MAIN_PRODUCT"},
        }

    observation_plan = _plan(observation["plan"])
    observation_receipts = tuple(_receipt(row) for row in observation["receipts"])
    detection = evaluate_detection(observation_plan, observation_receipts, observation_verified)
    event_integrity = _bound_event_summary(
        public_incident, observation.get("event_evidence"), observation_plan,
        observation_receipts, observation_verified,
    )
    business = derive_candidates(public_incident, event_integrity=event_integrity)
    technical = technical_ranking(business)
    ranking = _ranking_decision(public_incident, business, adapter)
    by_id = {row.candidate_id: row for row in business}
    selected = next((by_id[value] for value in ranking["verification_order"] if value in by_id), None)
    result: dict[str, Any] = {
        "schema_version": "full-scope-integration-acceptance-1.0.0",
        "incident_handle": public_incident["incident_handle"],
        "candidate_count": len(business),
        "technical_ranking": [row.public_dict() for row in technical],
        "business_ranking": [row.public_dict() for row in business],
        "selected_candidate": selected.public_dict() if selected else None,
        "oracle_fields_seen": [],
        "detection": detection,
        "event_integrity": event_integrity,
        "ranking": ranking,
        "observation": {
            "plan": observation_plan.public_dict(),
            "receipts": [row.public_dict() for row in observation_receipts],
            "broker_verified_receipt_ids": sorted(observation_verified),
            "cost": observation["cost"],
        },
        "n6": {"enabled": False, "status": "DEVELOPMENT_DISABLED_IN_MAIN_PRODUCT"},
    }

    def finish(verdict: str, reasons: list[str], receipts: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        result.update({"verdict": verdict, "reasons": reasons, "receipts": receipts or []})
        result["live_conclusion"] = {
            "verdict": verdict,
            "reasons": reasons,
            "source": "BCRV_V4_POSTGRESQL_RECEIPTS_AND_POLICY",
            "ranker_score_is_not_verdict": True,
        }
        return result

    if detection["status"] == "UNKNOWN":
        return finish("INSUFFICIENT_OBSERVATION_EVIDENCE", [detection.get("reason", "OBSERVATION_EVIDENCE_INSUFFICIENT")])
    if detection["status"] == "NO_OBSERVED_DISCREPANCY_IN_SCOPE" and event_integrity["status"] != "EVENT_INTEGRITY_DISCREPANCY":
        reasons = ["CURRENT_SNAPSHOT_SQL_RESULT_ONLY"]
        if event_integrity["status"] == "NO_EVENT_DISCREPANCY_IN_SCOPE":
            reasons.append("AUTHORIZED_EVENT_MANIFEST_MATCHES_IN_SCOPE")
        else:
            reasons.extend(["DATA_INTEGRITY_COMPLETENESS_NOT_ESTABLISHED", event_integrity["reason"]])
        return finish("NO_OBSERVED_DISCREPANCY_IN_SCOPE", reasons)
    if selected is None or selected.patch_plan_id is None:
        reasons = ["NO_SUPPORTED_SCOPED_PATCH"]
        if event_integrity["status"] == "EVENT_INTEGRITY_DISCREPANCY":
            reasons.extend(["AUTHORIZED_EVENT_MANIFEST_SUPPORTS_CAUSE", "SOURCE_WRITE_OR_RECONSTRUCTION_NOT_AUTHORIZED"])
        return finish("DIAGNOSED_UNVERIFIED", reasons)

    try:
        execution = broker.execute_plan(public_incident["incident_handle"], selected.candidate_id)
        verified = broker.verify(execution["receipts"])
    except BrokerError as exc:
        return finish(exc.code, [exc.code])
    plan = _plan(execution["plan"])
    receipts = tuple(_receipt(row) for row in execution["receipts"])
    execution_event_integrity = _bound_event_summary(
        public_incident, execution.get("event_evidence"), plan, receipts, verified,
    )
    decision = VerificationPolicyV4().evaluate(
        plan=plan,
        receipts=receipts,
        broker_verified_receipt_ids=set(verified) | set(observation_verified),
        supporting_receipts=observation_receipts,
        event_evidence=execution_event_integrity,
        event_evidence_consistent=execution.get("event_evidence_consistent") is True,
    )
    result.update({
        "decision": decision.public_dict(),
        "plan": plan.public_dict(),
        "broker_verified_receipt_ids": sorted(verified),
        "cost": execution["cost"],
    })
    return finish(decision.verdict, list(decision.reasons), [row.public_dict() for row in receipts])
