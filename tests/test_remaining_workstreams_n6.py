import pytest

from research.remaining_workstreams_v1.n6 import (
    AdaptiveState, ProbeEvidence, candidate_order, probe_order, score_case,
)


def evidence(probe_id: str, atom: str, state: str) -> ProbeEvidence:
    return ProbeEvidence(probe_id, atom, state, ("R-1",), 1, 1.0)


def test_concurrent_causes_are_not_collapsed_to_unique():
    state = AdaptiveState()
    state.observe(evidence("P1", "F01", "SUPPORTED"))
    state.observe(evidence("P2", "F02", "SUPPORTED"))
    assert state.controller_decision()["action"] == "ABSTAIN_CONCURRENT_CAUSES_UNSUPPORTED"


def test_supported_atom_does_not_refute_unprobed_alternative():
    state = AdaptiveState()
    state.observe(evidence("P1", "F01", "SUPPORTED"))
    decision = state.controller_decision()
    assert decision["action"] == "ABSTAIN_INSUFFICIENT_ALTERNATIVE_RESOLUTION"
    assert decision["unresolved_atoms"] == ["F02"]


def test_contradiction_fails_closed():
    state = AdaptiveState()
    state.seed("F01", "REFUTED", "CONTRACT-1")
    state.observe(evidence("P1", "F01", "SUPPORTED"))
    assert state.controller_decision()["action"] == "ABSTAIN_CONTRADICTORY_EVIDENCE"


def test_only_complete_resolution_can_request_canonical_verification():
    state = AdaptiveState()
    state.observe(evidence("P1", "F01", "SUPPORTED"))
    state.observe(evidence("P2", "F02", "REFUTED"))
    decision = state.controller_decision()
    assert decision["action"] == "REQUEST_CANONICAL_VERIFICATION"
    assert decision["can_issue_causal_verdict"] is False


def test_adaptive_cannot_stop_after_first_support():
    first = evidence("P_MULTIPLICITY", "F01", "SUPPORTED")
    assert probe_order("ADAPTIVE", observed=[first]) == ("P_KEY_COVERAGE",)


def test_candidate_order_is_full_permutation():
    state = AdaptiveState()
    state.observe(evidence("P1", "F02", "SUPPORTED"))
    rows = [
        {"candidate_id": "C1", "family": "F01"},
        {"candidate_id": "C2", "family": "F02"},
        {"candidate_id": "C3", "family": "F05"},
    ]
    assert candidate_order(rows, state) == ["C2", "C1", "C3"]


def test_non_identifiable_trusted_verdict_is_false_verification():
    result = score_case(
        reference_causes=None, state=AdaptiveState(),
        canonical_verdict="VERIFIED_IN_SCOPE", canonical_family="F01",
    )
    assert result["false_verification"] == 1


def test_identifiable_wrong_family_trusted_verdict_is_false_verification():
    result = score_case(
        reference_causes={"F01"}, state=AdaptiveState(),
        canonical_verdict="VERIFIED_IN_SCOPE", canonical_family="F02",
    )
    assert result["exact_verified_correct"] == 0
    assert result["false_verification"] == 1


def test_unknown_evidence_never_resolves_atom():
    state = AdaptiveState()
    state.observe(ProbeEvidence("P1", "F01", "UNKNOWN", (), 1, 1.0))
    assert "F01" in state.controller_decision()["unresolved_atoms"]


def test_repeated_probe_is_rejected():
    state = AdaptiveState()
    state.observe(evidence("P1", "F01", "SUPPORTED"))
    with pytest.raises(ValueError, match="N6_REPEATED_PROBE_FORBIDDEN"):
        state.observe(evidence("P1", "F01", "SUPPORTED"))
