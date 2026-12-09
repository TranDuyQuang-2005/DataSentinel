from scripts.run_remaining_workstreams_n6_correction import corrected_custom_tables


def test_corrected_fixture_keeps_private_trace_out_of_public_table_source():
    names = corrected_custom_tables.__code__.co_names
    constants = corrected_custom_tables.__code__.co_consts
    assert "private_trace" not in names
    assert all("private_trace" not in value for value in constants if isinstance(value, str))
