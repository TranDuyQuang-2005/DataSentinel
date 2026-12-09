from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timedelta, timezone

import pytest

from research.full_scope_acceptance.evidence import (
    ReceiptExpectation, audit_registered_receipt, digest, issue_receipt,
)


KEY = b"local-test-key-at-least-thirty-two-bytes"


def fixture_receipt():
    now = datetime.now(timezone.utc)
    receipt = issue_receipt(
        key=KEY, run_id="RUN", incident_handle="INC", snapshot_sha256="a" * 64,
        plan_id="PLAN", candidate_id="CAND", action_id="PATCH", role="sandbox_ro",
        candidate_identity_sha256="b" * 64, patch_identity_sha256="c" * 64,
        result_columns=["cohort", "m"], result_rows=[["2026-01", 2]],
        started_at_utc=now.isoformat(), finished_at_utc=now.isoformat(),
        duration_ms=1.0, db_role="sandbox_ro", server_version="16",
        intervention_changed=True, before_result_sha256=digest({"columns": ["cohort", "m"], "rows": [["2026-01", 1]]}),
    )
    expectation = ReceiptExpectation(
        run_id="RUN", incident_handle="INC", snapshot_sha256="a" * 64,
        plan_id="PLAN", candidate_id="CAND", action_id="PATCH", role="sandbox_ro",
        candidate_identity_sha256="b" * 64, patch_identity_sha256="c" * 64,
        not_before_utc=(now - timedelta(seconds=1)).isoformat(),
        not_after_utc=(now + timedelta(seconds=1)).isoformat(),
        require_changed_intervention=True,
    )
    return receipt, expectation


def audit(receipt, expectation, registry=None):
    return audit_registered_receipt(
        receipt, registry=registry or {receipt["receipt_id"]: receipt},
        expectation=expectation, key=KEY,
    )


def test_valid_receipt_is_sql_level_proof():
    receipt, expectation = fixture_receipt()
    assert audit(receipt, expectation)["status"] == "VALID_SQL_LEVEL_PROOF"


@pytest.mark.parametrize(
    ("mutation", "reason"),
    [
        (lambda row: row.update(receipt_id="INVENTED"), "RECEIPT_ID_NOT_IN_REGISTRY"),
        (lambda row: row.update(candidate_id="WRONG"), "RECEIPT_LINKAGE_MISMATCH:candidate_id"),
        (lambda row: row.update(snapshot_sha256="d" * 64), "RECEIPT_LINKAGE_MISMATCH:snapshot_sha256"),
        (lambda row: row.update(intervention_changed=False), "INTERVENTION_NOOP_OR_UNPROVEN"),
        (lambda row: row.update(patch_identity_sha256="e" * 64), "RECEIPT_LINKAGE_MISMATCH:patch_identity_sha256"),
        (lambda row: row.update(execution_status="EXECUTED_FAILED"), "EXECUTION_NOT_SUCCESSFUL"),
    ],
)
def test_invalid_receipt_fails_closed(mutation, reason):
    receipt, expectation = fixture_receipt()
    registry = {receipt["receipt_id"]: deepcopy(receipt)}
    mutation(receipt)
    result = audit(receipt, expectation, registry)
    assert result["status"] == "INVALID_OR_INSUFFICIENT"
    assert reason in result["errors"]


def test_absent_evidence_fails_closed():
    receipt, expectation = fixture_receipt()
    result = audit_registered_receipt(receipt, registry={}, expectation=expectation, key=KEY)
    assert "RECEIPT_ID_NOT_IN_REGISTRY" in result["errors"]
