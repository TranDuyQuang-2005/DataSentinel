from scripts.run_remaining_workstreams_n6 import experiment_cases


def test_n6_design_has_all_required_control_classes():
    cases, references, classes = experiment_cases()
    assert len(cases) == 8
    assert set(classes.values()) >= {
        "IDENTIFIABLE_SINGLE_CAUSE",
        "COMPETING_CAUSES",
        "CONCURRENT_CAUSES",
        "OBSERVATIONAL_EQUIVALENCE",
        "INSUFFICIENT_EVIDENCE",
        "CONTRADICTORY_EVIDENCE",
    }
    assert references["RW-N6-CONCURRENT"] == {"F01", "F02"}
    assert references["RW-N6-COMPETING"] is None


def test_n6_public_incidents_do_not_embed_evaluator_reference_sets():
    cases, references, _ = experiment_cases()
    for case in cases:
        serialized = str(case.contract) + str(case.authorized_evidence)
        assert "reference_causes" not in serialized
        assert case.case_id in references
