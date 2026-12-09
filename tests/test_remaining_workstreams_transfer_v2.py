from pathlib import Path

from research.advanced_research_v1.transfer import load_transfer_registrations
from scripts.run_advanced_product_transfer import _impact_binding


ROOT = Path(__file__).resolve().parents[1]


def test_v2_transfer_configs_are_multi_pipeline_and_hide_exact_cause() -> None:
    rows = load_transfer_registrations(ROOT / "configs/registrations/remaining_transfer_v2")
    assert len(rows) == 2
    assert len({row.value["pipeline_family"] for row in rows}) == 2
    for row in rows:
        assert row.value["schema_version"] == "datasentinel-transfer-registration-2.0.0"
        assert "expected_exact_family" not in row.value
        assert len(row.value["tables"]) >= 3
        assert len(row.value["allowed_families"]) == 5
        assert len(row.value["contract"]["metrics"]) >= 2
        assert len(row.value["reports"]) >= 2


def test_candidate_bound_impact_requires_registered_primitive() -> None:
    incident = {"authorized_evidence": {"role_inventories": [{"extra_row_locator": {"row_id": 4}}]}}
    selected = {"family": "F01", "details": {}}
    assert _impact_binding(
        incident, selected,
        "SELECT SUM(amount) FROM x.events",
        "SELECT SUM(amount) FROM x.events WHERE row_id <> 4",
    )["bound"] is True
    assert _impact_binding(
        incident, selected,
        "SELECT SUM(amount) FROM x.events",
        "SELECT SUM(amount) FROM x.events",
    )["bound"] is False
