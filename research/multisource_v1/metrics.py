"""Exact verification outcome accounting shared by corrections and Phase 06."""

from __future__ import annotations

from typing import Any, Mapping


def classify_verification(
    claim: Mapping[str, Any], *, expected_causal_identity: str | None,
) -> str:
    """Classify a final claim without treating a valid receipt as correctness.

    Receipt validity proves execution custody.  Exact causal identity and the
    required proof inventory are independent predicates.
    """

    if claim.get("verdict") != "VERIFIED_IN_SCOPE":
        return "ABSTENTION"
    if claim.get("receipt_graph_valid") is not True:
        return "INVALID_EVIDENCE"
    if not claim.get("receipt_ids") or claim.get("required_proof_complete") is not True:
        return "UNSUPPORTED_VERIFICATION"
    selected = claim.get("selected_causal_identity")
    if expected_causal_identity is None or selected != expected_causal_identity:
        return "FALSE_VERIFICATION_WRONG_CAUSAL_IDENTITY"
    if claim.get("trusted_authority") is not True:
        return "UNTRUSTED_VERIFICATION_CLAIM"
    return "EXACT_VERIFICATION_SUPPORTED"
