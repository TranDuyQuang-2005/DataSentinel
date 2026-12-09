from __future__ import annotations

from pathlib import Path

import pytest

from research.advanced_research_v1.transfer import (
    TransferConfigurationError,
    build_transfer_incident,
    compare_report_documents,
    load_transfer_registrations,
    validate_transfer_configuration,
)
from research.independent_engine_v1.compiler import compile_candidate_action
from research.independent_engine_v1.public import derive_public_candidates, digest


ROOT = Path(__file__).resolve().parents[1]
REGISTRATIONS = ROOT / "configs/registrations/advanced_transfer_v1"


def test_two_distinct_transfer_configurations_compile_without_pipeline_code() -> None:
    rows = load_transfer_registrations(REGISTRATIONS)
    assert len(rows) == 2
    assert len({row.value["pipeline_family"] for row in rows}) == 2
    for ordinal, row in enumerate(rows, start=1):
        expected = row.value["expected_document"]
        incident = build_transfer_incident(
            row, snapshot_id=f"TRANSFER-SNAPSHOT-{ordinal}",
            snapshot_digest=digest([row.value["pipeline_id"], "snapshot"]),
            catalog_digest=digest([row.value["pipeline_id"], "catalog"]),
            observed_document={"columns": expected["columns"], "rows": []},
        )
        candidates = derive_public_candidates(incident)
        assert {item["family"] for item in candidates} == {row.value["expected_exact_family"]}
        compiled = [compile_candidate_action(incident, candidate) for candidate in candidates]
        assert all(result.status == "COMPILED" for result in compiled)
        assert all(result.candidate_local for result in compiled)


def test_transfer_config_rejects_write_sql_and_cross_catalog() -> None:
    value = dict(load_transfer_registrations(REGISTRATIONS)[0].value)
    value["observed_sql"] = "DELETE FROM agr_transfer_procurement.invoice_events"
    with pytest.raises(TransferConfigurationError, match="ONE_SELECT_REQUIRED|READ_ONLY_REQUIRED"):
        validate_transfer_configuration(value)
    value = dict(load_transfer_registrations(REGISTRATIONS)[0].value)
    value["observed_sql"] = "SELECT * FROM public.secret_table"
    with pytest.raises(TransferConfigurationError, match="OUTSIDE_REGISTERED_CATALOG"):
        validate_transfer_configuration(value)


def test_report_comparison_keeps_unaffected_controls() -> None:
    same = {"columns": ["region", "accounts"], "rows": [["EAST", 3]]}
    assert compare_report_documents(
        same, same, key_columns=["region"], metric_columns=["accounts"],
    )["affected"] is False
    changed = {"columns": ["region", "accounts"], "rows": [["EAST", 2]]}
    assert compare_report_documents(
        same, changed, key_columns=["region"], metric_columns=["accounts"],
    )["affected"] is True
