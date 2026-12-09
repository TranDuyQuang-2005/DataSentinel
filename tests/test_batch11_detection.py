"""A32 regressions for plan-bound, fail-closed observation detection."""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from research.bcrv_v4.detection import _digest, evaluate_detection
from research.bcrv_v4.models import ActionSpec, ExecutionReceiptV4, MetricSpec, ReceiptPlan, plan_identity

NOW = datetime(2026, 12, 3, 12, 0, tzinfo=timezone.utc)
ACTIONS = (
    ActionSpec("OBSERVE", "OBSERVED", "a" * 64),
    ActionSpec("CHECK_ORDERS", "INVARIANT_ORDERS", "b" * 64),
    ActionSpec("CHECK_ITEMS", "INVARIANT_ITEMS", "c" * 64),
    ActionSpec("CHECK_PAYMENTS", "INVARIANT_PAYMENTS", "d" * 64),
)
METRICS = tuple(MetricSpec(f"m0{index}", "INTEGER") for index in range(1, 6))


def make_plan(*, keys=(('A',), ('B',)), empty_scope_policy="FORBIDDEN", ttl=300):
    plan = ReceiptPlan(
        plan_id="PENDING",
        version="4.1.0",
        incident_handle="INC-B11-DETECTION",
        candidate_id="DETECTION_ONLY",
        scope="FULL_RELATIONAL",
        key_columns=("cohort",),
        expected_key_universe=keys,
        target_metrics=("m01",),
        metric_specs=METRICS,
        actions=ACTIONS,
        candidate_assessments=(),
        intervention_scope_status="NOT_APPLICABLE",
        max_sql_executions=4,
        max_wall_ms=5000,
        max_result_rows=20,
        empty_scope_policy=empty_scope_policy,
        evidence_ttl_seconds=ttl,
    )
    return replace(plan, plan_id=plan_identity(plan))


def make_receipts(plan, *, observed=None, snapshot="1" * 64, finished=NOW):
    reference = {
        "A": (2, 3, 30, 4, 40),
        "B": (5, 7, 70, 8, 80),
    }
    if not plan.expected_key_universe:
        reference = {}
    observed = reference if observed is None else observed
    data = {
        "OBSERVE": (("cohort", "m01", "m02", "m03", "m04", "m05"), tuple((key, *values) for key, values in observed.items())),
        "CHECK_ORDERS": (("cohort", "m01"), tuple((key, values[0]) for key, values in reference.items())),
        "CHECK_ITEMS": (("cohort", "m02", "m03"), tuple((key, values[1], values[2]) for key, values in reference.items())),
        "CHECK_PAYMENTS": (("cohort", "m04", "m05"), tuple((key, values[3], values[4]) for key, values in reference.items())),
    }
    rows = []
    for index, action in enumerate(plan.actions):
        columns, result_rows = data[action.action_id]
        rows.append(ExecutionReceiptV4(
            receipt_id=f"RCPT-B11-{index}", schema_version="4.0.0",
            plan_id=plan.plan_id, run_id="RUN-B11-DETECTION",
            incident_handle=plan.incident_handle, candidate_id=plan.candidate_id,
            action_id=action.action_id, role=action.role, mandatory=True,
            issuer="DATASENTINEL_BATCH09_BROKER",
            execution_backend="POSTGRESQL_16_TEST",
            execution_path="BATCH09_ISOLATED_HTTP_BROKER",
            template_sha256=action.template_sha256, patch_sha256=None,
            snapshot_sha256=snapshot, snapshot_token_sha256="2" * 64,
            execution_status="EXECUTED_SUCCESS", sqlstate=None, error_class=None,
            result_columns=columns, result_rows=result_rows,
            result_digest_sha256=_digest(columns, result_rows),
            started_at_utc=(finished - timedelta(milliseconds=10)).isoformat(),
            finished_at_utc=finished.isoformat(), duration_ms=10.0, sql_executions=1,
            db_role="ds_diag_b11_test", server_version="16.4",
            transaction_isolation="repeatable read", transaction_read_only=True,
            signature_sha256="f" * 64,
        ))
    return tuple(rows)


def evaluate(plan, receipts):
    return evaluate_detection(plan, receipts, {row.receipt_id for row in receipts}, now=NOW)


def test_comparable_metric_mismatch_is_observed():
    plan = make_plan()
    receipts = make_receipts(plan, observed={"A": (2, 3, 30, 4, 40), "B": (99, 7, 70, 8, 80)})
    result = evaluate(plan, receipts)
    assert result["status"] == "DISCREPANCY_OBSERVED"
    assert result["discrepancies"] == [{"cohort": "B", "metric": "m01", "observed": 99, "contract_recomputation": 5}]


def test_equal_current_snapshot_is_bounded_not_integrity_proof():
    plan = make_plan()
    result = evaluate(plan, make_receipts(plan))
    assert result["status"] == "NO_OBSERVED_DISCREPANCY_IN_SCOPE"
    assert result["data_integrity_completeness_established"] is False


@pytest.mark.parametrize("mutation,reason", [
    ("missing_metric", "OBSERVATION_RESULT_SCHEMA_INVALID"),
    ("duplicate_cohort", "DUPLICATE_OBSERVATION_COHORT"),
    ("empty_expected", "OBSERVATION_EMPTY_RESULT_WITH_EXPECTED_SCOPE"),
    ("snapshot_mismatch", "OBSERVATION_SNAPSHOT_OR_RUN_MISMATCH"),
    ("digest_mismatch", "OBSERVATION_RESULT_DIGEST_MISMATCH"),
    ("failed_action", "OBSERVATION_ACTION_FAILED"),
    ("wrong_role", "OBSERVATION_ROLE_OR_TEMPLATE_MISMATCH"),
    ("stale", "OBSERVATION_EVIDENCE_EXPIRED"),
])
def test_malformed_or_untrusted_evidence_fails_closed(mutation, reason):
    plan = make_plan()
    receipts = list(make_receipts(plan))
    if mutation == "missing_metric":
        row = receipts[0]
        columns, rows = row.result_columns[:-1], tuple(values[:-1] for values in row.result_rows)
        receipts[0] = replace(row, result_columns=columns, result_rows=rows, result_digest_sha256=_digest(columns, rows))
    elif mutation == "duplicate_cohort":
        row = receipts[0]
        rows = row.result_rows + (row.result_rows[0],)
        receipts[0] = replace(row, result_rows=rows, result_digest_sha256=_digest(row.result_columns, rows))
    elif mutation == "empty_expected":
        receipts = [replace(row, result_rows=(), result_digest_sha256=_digest(row.result_columns, ())) for row in receipts]
    elif mutation == "snapshot_mismatch":
        receipts[1] = replace(receipts[1], snapshot_sha256="9" * 64)
    elif mutation == "digest_mismatch":
        receipts[0] = replace(receipts[0], result_digest_sha256="0" * 64)
    elif mutation == "failed_action":
        receipts[2] = replace(receipts[2], execution_status="EXECUTED_ERROR", sqlstate="57014")
    elif mutation == "wrong_role":
        receipts[3] = replace(receipts[3], role="OBSERVED")
    elif mutation == "stale":
        stale = NOW - timedelta(seconds=301)
        receipts = list(make_receipts(plan, finished=stale))
    result = evaluate(plan, tuple(receipts))
    assert result == pytest.approx(result)  # no mutation or exception during comparison
    assert result["status"] == "UNKNOWN"
    assert result["reason"] == reason


def test_observed_cohort_grain_mismatch_is_explicit_discrepancy():
    plan = make_plan()
    receipts = make_receipts(plan, observed={"A": (2, 3, 30, 4, 40)})
    result = evaluate(plan, receipts)
    assert result["status"] == "COHORT_GRAIN_DISCREPANCY"
    assert result["missing_cohorts"] == [("B",)]


def test_duplicate_action_inventory_fails_closed():
    plan = make_plan()
    receipts = make_receipts(plan)
    duplicate = replace(receipts[0], receipt_id="RCPT-B11-DUP")
    result = evaluate(plan, receipts + (duplicate,))
    assert result["status"] == "UNKNOWN"
    assert result["reason"] == "OBSERVATION_RECEIPT_INVENTORY_MISMATCH"


def test_empty_scope_requires_explicit_authorization():
    denied = make_plan(keys=())
    result = evaluate(denied, make_receipts(denied))
    assert result["reason"] == "EMPTY_SCOPE_NOT_AUTHORIZED"

    allowed = make_plan(keys=(), empty_scope_policy="ALLOW_EMPTY")
    result = evaluate(allowed, make_receipts(allowed))
    assert result["status"] == "NO_OBSERVED_DISCREPANCY_IN_SCOPE"
    assert result["basis"] == "AUTHORIZED_EMPTY_SCOPE_CURRENT_SNAPSHOT"


def test_unverified_receipt_fails_closed():
    plan = make_plan()
    receipts = make_receipts(plan)
    verified = {row.receipt_id for row in receipts[1:]}
    result = evaluate_detection(plan, receipts, verified, now=NOW)
    assert result["status"] == "UNKNOWN"
    assert result["reason"] == "OBSERVATION_RECEIPT_NOT_VERIFIED"


def test_future_receipt_beyond_clock_skew_fails_closed():
    plan = make_plan()
    receipts = make_receipts(plan, finished=NOW + timedelta(hours=1))
    result = evaluate(plan, receipts)
    assert result["status"] == "UNKNOWN"
    assert result["reason"] == "OBSERVATION_EVIDENCE_NOT_YET_VALID"


@pytest.mark.parametrize("ttl", [0, -1])
def test_nonpositive_evidence_ttl_is_invalid_plan(ttl):
    plan = make_plan(ttl=ttl)
    result = evaluate(plan, make_receipts(plan))
    assert result["status"] == "UNKNOWN"
    assert result["reason"] == "OBSERVATION_EVIDENCE_POLICY_INVALID"
