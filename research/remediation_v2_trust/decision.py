"""Canonical incident-level decision authority.

Ranking order is intentionally absent from this module.  Every hypothesis is
considered before a unique-cause verdict can be emitted.
"""
from __future__ import annotations

from typing import Any, Iterable, Mapping


_TERMINAL = {
    "UNKNOWN", "ERROR", "UNSUPPORTED", "BUDGET_EXHAUSTED",
    "TARGET_CLEAN_OTHER_DISCREPANCY", "NO_OBSERVED_DISCREPANCY_IN_SCOPE",
    "SUPPORTED_NOT_UNIQUE", "VERIFIED_IN_SCOPE", "DIAGNOSED_UNVERIFIED",
}


def decide_incident(
    discrepancy: str,
    candidate_inventory: Iterable[str],
    proofs: Iterable[Mapping[str, Any]],
    *,
    valid_receipt_ids: Iterable[str],
    budget_within_limits: bool,
    receipt_candidate_bindings: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Decide once after support, controls and alternative elimination."""

    candidates = [str(value) for value in candidate_inventory]
    rows = [dict(value) for value in proofs]
    valid_receipts = set(valid_receipt_ids)
    reasons: list[str] = []
    if len(candidates) != len(set(candidates)) or not candidates:
        return {"verdict": "ERROR", "reasons": ["CANDIDATE_INVENTORY_INVALID"], "scope": None}
    if not budget_within_limits:
        return {"verdict": "BUDGET_EXHAUSTED", "reasons": ["POST_EXECUTION_BUDGET_OVERRUN"], "scope": None}
    if discrepancy == "NO_OBSERVED_DISCREPANCY_IN_SCOPE":
        return {"verdict": discrepancy, "reasons": [], "scope": None}
    if discrepancy == "TARGET_CLEAN_OTHER_DISCREPANCY":
        return {"verdict": discrepancy, "reasons": [], "scope": None}
    if discrepancy not in {"TARGET_DISCREPANT", "UNKNOWN", "UNSUPPORTED", "ERROR"}:
        return {"verdict": "ERROR", "reasons": ["DISCREPANCY_STATE_INVALID"], "scope": None}
    if discrepancy in {"UNKNOWN", "UNSUPPORTED", "ERROR"}:
        return {"verdict": discrepancy, "reasons": ["OBSERVATION_NOT_DECIDABLE"], "scope": None}
    by_candidate: dict[str, dict[str, Any]] = {}
    for row in rows:
        candidate_id = str(row.get("candidate_id", ""))
        if candidate_id not in candidates or candidate_id in by_candidate:
            reasons.append("PROOF_CANDIDATE_INVENTORY_MISMATCH")
            continue
        receipts = row.get("receipt_ids")
        if not isinstance(receipts, list) or not receipts or not all(
            isinstance(item, str) and item in valid_receipts for item in receipts
        ):
            row["evidence_valid"] = False
            reasons.append("PROOF_RECEIPT_GRAPH_INVALID:" + candidate_id)
        elif receipt_candidate_bindings is not None and any(
            receipt_candidate_bindings.get(item) not in {candidate_id, "__INCIDENT__"}
            for item in receipts
        ):
            row["evidence_valid"] = False
            reasons.append("PROOF_RECEIPT_CANDIDATE_REBINDING:" + candidate_id)
        else:
            row["evidence_valid"] = True
        by_candidate[candidate_id] = row
    if set(by_candidate) != set(candidates):
        reasons.append("CANDIDATE_PROOF_COVERAGE_INCOMPLETE")

    supported: list[dict[str, Any]] = []
    unresolved: list[str] = []
    for candidate_id in candidates:
        row = by_candidate.get(candidate_id)
        if row is None:
            unresolved.append(candidate_id)
            continue
        outcome = row.get("assessment")
        if outcome not in {"SUPPORTED", "REFUTED", "EXCLUDED", "UNKNOWN", "UNSUPPORTED"}:
            reasons.append("CANDIDATE_ASSESSMENT_INVALID:" + candidate_id)
            unresolved.append(candidate_id)
            continue
        if not row["evidence_valid"]:
            unresolved.append(candidate_id)
            continue
        if outcome == "SUPPORTED":
            required_true = (
                "exact_identity", "candidate_local_edit", "unaffected_ast_paths_preserved",
                "target_was_discrepant", "target_recovered", "intervention_changed",
                "independent_reference", "protected_controls_passed",
            )
            if all(row.get(field) is True for field in required_true):
                supported.append(row)
            else:
                reasons.append("SUPPORT_PROOF_INCOMPLETE:" + candidate_id)
                unresolved.append(candidate_id)
        elif outcome in {"UNKNOWN", "UNSUPPORTED"}:
            unresolved.append(candidate_id)
    if not supported:
        return {
            "verdict": "DIAGNOSED_UNVERIFIED",
            "reasons": sorted(set(reasons + (["NO_COMPLETE_CANDIDATE_LOCAL_SUPPORT"] if not reasons else []))),
            "scope": None,
            "supported_candidate_ids": [],
            "unresolved_candidate_ids": sorted(set(unresolved)),
        }
    supported_ids = [str(row["candidate_id"]) for row in supported]
    unique = len(supported) == 1 and not unresolved and not reasons
    proof = supported[0] if len(supported) == 1 else None
    evidence_complete = proof is not None and proof.get("upstream_evidence_complete") is True
    alternatives_resolved = proof is not None and proof.get("all_alternatives_resolved") is True
    if unique and evidence_complete and alternatives_resolved:
        return {
            "verdict": "VERIFIED_IN_SCOPE",
            "reasons": [],
            "scope": proof.get("declared_hypothesis_scope"),
            "selected_candidate_id": proof["candidate_id"],
            "supported_candidate_ids": supported_ids,
            "unresolved_candidate_ids": [],
        }
    if not evidence_complete:
        reasons.append("UPSTREAM_EVIDENCE_INCOMPLETE")
    if not alternatives_resolved:
        reasons.append("ALTERNATIVE_SET_NOT_RESOLVED")
    if len(supported) > 1:
        reasons.append("MULTIPLE_SUPPORTED_CANDIDATES")
    if unresolved:
        reasons.append("UNRESOLVED_CANDIDATES_REMAIN")
    return {
        "verdict": "SUPPORTED_NOT_UNIQUE",
        "reasons": sorted(set(reasons)),
        "scope": proof.get("declared_hypothesis_scope") if proof else None,
        "supported_candidate_ids": supported_ids,
        "unresolved_candidate_ids": sorted(set(unresolved)),
    }


def assert_verdict(value: str) -> str:
    if value not in _TERMINAL:
        raise ValueError("NONCANONICAL_VERDICT")
    return value
