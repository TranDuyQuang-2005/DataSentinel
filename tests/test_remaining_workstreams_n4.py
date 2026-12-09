from research.remaining_workstreams_v1.n4 import CauseAtom, HypothesisState, evaluate_cause_set


A = CauseAtom("F01", "inventory/events", "events")
B = CauseAtom("F02", "inventory/events", "events")


def test_concurrent_causes_do_not_collapse_to_unique() -> None:
    state = HypothesisState()
    state.register_combined([A, B])
    state.observe(A, "SUPPORTED", ["R1"])
    state.observe(B, "SUPPORTED", ["R2"])
    assert state.decision()["verdict"] == "MULTIPLE_PLAUSIBLE"


def test_contradiction_fails_closed() -> None:
    state = HypothesisState()
    state.observe(A, "SUPPORTED", ["R1"])
    state.observe(A, "REFUTED", ["R2"])
    assert state.decision()["verdict"] == "ABSTAIN_CONTRADICTORY_EVIDENCE"


def test_missing_evidence_is_not_negative() -> None:
    state = HypothesisState()
    state.observe(A, "UNKNOWN", [])
    result = state.decision()
    assert result["verdict"] == "ABSTAIN_INSUFFICIENT_EVIDENCE"
    assert result["unresolved_atoms"] == [A.identity]


def test_cause_set_evaluator_detects_false_unique() -> None:
    result = evaluate_cause_set([A], [A, B], runtime_verdict="VERIFIED_IN_SCOPE")
    assert result["exact_cause_set"] == 0
    assert result["partial_cause_set_jaccard"] == 0.5
    assert result["false_unique_confirmation"] == 1
