from research.prerelease_v2.research_semantics import (
    METHOD_DEFINITIONS,
    RQ_DEFINITIONS,
    corrected_historical_matrix,
)


def test_rq_and_method_inventory_is_authoritative_and_complete():
    assert set(RQ_DEFINITIONS) == {f"RQ{i}" for i in range(1, 7)}
    assert set(METHOD_DEFINITIONS) == {"D0", "B1", "B2", "B3", "B4", "P0", "P1", "P2", "P3"}
    assert "target-only" in METHOD_DEFINITIONS["B3"].lower()
    assert "multi-constraint" in METHOD_DEFINITIONS["B4"].lower()


def test_legacy_ranking_names_are_corrected_without_changing_numbers():
    source = {
        "run_id": "OLD",
        "schema_version": "old",
        "rows": [{"method": "B1_DETERMINISTIC_HASH", "ranking_recall_at_1": 0.25}],
    }
    result = corrected_historical_matrix(source)
    assert source["rows"][0]["method"] == "B1_DETERMINISTIC_HASH"
    assert result["rows"][0]["method"] == "RANK_HASH_DETERMINISTIC"
    assert result["rows"][0]["historical_method"] == "B1_DETERMINISTIC_HASH"
    assert result["rows"][0]["ranking_recall_at_1"] == 0.25
    assert result["rows"][0]["baseline_semantics_valid"] is False
    assert result["historical_measurements_changed"] is False
