"""Actual PostgreSQL integration assertions for focused P0 controls."""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from research.bcrv_v4.client import BrokerClient
from research.bcrv_v4.diagnose import diagnose

BROKER = os.environ.get("DS_BROKER_URL")
pytestmark = pytest.mark.skipif(not BROKER, reason="run inside Batch 12 runtime network")


@pytest.fixture(scope="session")
def results():
    bundle = json.loads(Path(os.environ["DS_PUBLIC_BUNDLE"]).read_text(encoding="utf-8"))
    client = BrokerClient(BROKER, timeout=30)
    return [diagnose(case, client) for case in bundle["incidents"]]


def test_focused_verdicts_follow_public_evidence_not_hidden_answers(results):
    counts = {}
    for row in results:
        counts[row["verdict"]] = counts.get(row["verdict"], 0) + 1
    assert counts == {
        "NO_OBSERVED_DISCREPANCY_IN_SCOPE": 2,
        "SUPPORTED_NOT_UNIQUE": 3,
        "VERIFIED_IN_SCOPE": 2,
        "TARGET_CLEAN_OTHER_DISCREPANCY": 1,
    }
    verified = [row for row in results if row["verdict"] == "VERIFIED_IN_SCOPE"]
    assert len(verified) == 2
    for row in verified:
        assert row["event_integrity"]["reason"] == "AUTHORIZED_COMPLETE_MANIFEST_BUNDLE_MATCH"
        assert row["decision"]["target_was_discrepant"] is True
        assert row["decision"]["target_recovered"] is True
        assert row["decision"]["all_independent_constraints_passed"] is True
        assert row["decision"]["ambiguity_resolved"] is True
        assert all(
            item["status"] in {"LOGICALLY_EXCLUDED", "CONTRADICTED"}
            for item in row["plan"]["candidate_assessments"]
        )


def test_missing_incomplete_conflicting_evidence_preserves_ambiguity(results):
    unresolved = [row for row in results if row["verdict"] == "SUPPORTED_NOT_UNIQUE"]
    assert len(unresolved) == 3
    assert {row["event_integrity"]["status"] for row in unresolved} == {
        "UNAVAILABLE", "INSUFFICIENT_EVIDENCE",
    }
    for row in unresolved:
        assert row["decision"]["target_recovered"] is True
        assert row["decision"]["all_independent_constraints_passed"] is True
        assert row["decision"]["ambiguity_resolved"] is False
        assert sum(
            item["status"] == "UNTESTED"
            for item in row["plan"]["candidate_assessments"]
        ) == 2


def test_target_clean_noop_and_postgresql_receipts_are_bounded(results):
    target_clean = [row for row in results if row["verdict"] == "TARGET_CLEAN_OTHER_DISCREPANCY"]
    assert len(target_clean) == 1
    assert target_clean[0]["decision"]["target_was_discrepant"] is False
    for row in results:
        receipts = row["observation"]["receipts"] + row.get("receipts", [])
        assert all(receipt["execution_backend"].startswith("POSTGRESQL_16.14") for receipt in receipts)
        assert all(receipt["db_role"].startswith("ds_diag_b12_") for receipt in receipts)
        assert all(receipt["transaction_read_only"] is True for receipt in receipts)
        if row.get("decision"):
            assert row["decision"]["noop_control_verdict"] == "REJECTED"
