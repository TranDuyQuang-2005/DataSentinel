from scripts.run_remaining_workstreams_n4 import cases


def test_n4_multifault_designs_have_two_reference_causes() -> None:
    incidents, references = cases()
    assert {case.case_id for case in incidents} == set(references)
    assert all(len(references[case.case_id]) == 2 for case in incidents)
    assert {row.family for rows in references.values() for row in rows} == {"F01", "F02", "F03", "F04"}
