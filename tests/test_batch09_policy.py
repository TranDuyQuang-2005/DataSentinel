"""Pure regressions for Batch 09 A18-A20 policy hardening."""
from __future__ import annotations

from dataclasses import replace

import pytest

from research.bcrv_v4.models import (
    ActionSpec,
    CandidateAssessment,
    EvidenceProof,
    ExecutionReceiptV4,
    MetricSpec,
    ReceiptPlan,
    plan_identity,
)
from research.bcrv_v4.policy import PolicyInputError, VerificationPolicyV4


ACTIONS = (
    ActionSpec("OBSERVE", "OBSERVED", "h-observe"),
    ActionSpec("PATCH_SAFE", "INTERVENTION_SAFE", "h-safe", patch_sha256="p-safe"),
    ActionSpec("PATCH_HARMFUL", "INTERVENTION_HARMFUL_CONTROL", "h-harm", patch_sha256="p-harm"),
    ActionSpec("PATCH_NOOP", "INTERVENTION_NOOP_CONTROL", "h-noop", patch_sha256="p-noop"),
    ActionSpec("CHECK_ORDERS", "INVARIANT_ORDERS", "h-orders"),
    ActionSpec("CHECK_ITEMS", "INVARIANT_ITEMS", "h-items"),
    ActionSpec("CHECK_PAYMENTS", "INVARIANT_PAYMENTS", "h-payments"),
)


def plan(*, scope="FULL_RELATIONAL", targets=("m02",), assessments=None, metric_specs=None):
    if assessments is None:
        assessments = (
            CandidateAssessment("ALT", "LOGICALLY_EXCLUDED", ("EV-AST-1",), "composite operator proof"),
        )
    if metric_specs is None:
        metric_specs = tuple(MetricSpec(f"m{i:02d}", "BIGINT") for i in range(1, 6))
    proofs = tuple(
        EvidenceProof(evidence_id, row.candidate_id, "STATIC_AST_CONTRACT", "a" * 64, "b" * 64, ("OBSERVE",))
        for row in assessments for evidence_id in row.evidence_ids
    )
    value = ReceiptPlan(
        "", "4.0.0", "INC", "CAND", scope, ("cohort",),
        (("2026-01",), ("2026-02",)), tuple(targets), tuple(metric_specs),
        ACTIONS, tuple(assessments), "EXACT_LOCAL_VALIDATED", 24, 3000, 50,
        ("CAND", "ALT"), proofs,
    )
    return replace(value, plan_id=plan_identity(value))


def _receipt(action, columns, rows):
    return ExecutionReceiptV4(
        "R-" + action.action_id, "4.0.0", "PLAN4", "RUN", "INC", "CAND",
        action.action_id, action.role, action.mandatory, "DATASENTINEL_BATCH09_BROKER",
        "POSTGRESQL_16.14_PSYCOPG_3.3.9", "BATCH09_ISOLATED_HTTP_BROKER",
        action.template_sha256, action.patch_sha256, "snapshot", "token",
        "EXECUTED_SUCCESS", None, None, columns, rows, "digest",
        "2026-12-03T00:00:00+00:00", "2026-12-03T00:00:01+00:00",
        1.0, 1, "ds_diag_b09_a1", "16.14", "repeatable read", True, "signature",
    )


def receipts(clean=False):
    cols = ("cohort", "m01", "m02", "m03", "m04", "m05")
    safe = (("2026-01", 2, 22000, 24200, 24200, 3), ("2026-02", 1, 8000, 9000, 9000, 1))
    observed = safe if clean else (("2026-01", 2, 37000, 40700, 40700, 5), safe[1])
    harmful = (("2026-01", 2, 22000, 40700, 40700, 5), safe[1])
    values = {
        "OBSERVE": (cols, observed),
        "PATCH_SAFE": (cols, safe),
        "PATCH_HARMFUL": (cols, harmful),
        "PATCH_NOOP": (cols, observed),
        "CHECK_ORDERS": (("cohort", "m01"), tuple((r[0], r[1]) for r in safe)),
        "CHECK_ITEMS": (("cohort", "m02", "m03"), tuple((r[0], r[2], r[3]) for r in safe)),
        "CHECK_PAYMENTS": (("cohort", "m04", "m05"), tuple((r[0], r[4], r[5]) for r in safe)),
    }
    return tuple(_receipt(action, *values[action.action_id]) for action in ACTIONS)


def evaluate(p, rows):
    bound = tuple(replace(row, plan_id=p.plan_id) for row in rows)
    return VerificationPolicyV4().evaluate(
        plan=p, receipts=bound, broker_verified_receipt_ids={row.receipt_id for row in bound},
    )


def test_safe_patch_is_verified_only_with_resolved_alternatives():
    decision = evaluate(plan(), receipts())
    assert decision.verdict == "VERIFIED_IN_SCOPE"
    assert decision.any_contract_discrepancy
    assert decision.target_only_harmful_verdict == "SUPPORTED_TARGET_ONLY"


def test_a18_non_target_discrepancy_is_not_clean():
    rows = list(receipts(clean=True))
    for index in (0, 3):
        changed = list(rows[index].result_rows[0])
        changed[3] = 99999
        rows[index] = replace(rows[index], result_rows=(tuple(changed), rows[index].result_rows[1]))
    decision = evaluate(plan(), tuple(rows))
    assert decision.verdict == "TARGET_CLEAN_OTHER_DISCREPANCY"
    assert decision.any_contract_discrepancy and not decision.target_was_discrepant


def test_a19_duplicate_result_column_fails_closed():
    rows = list(receipts())
    receipt = rows[1]
    rows[1] = replace(
        receipt,
        result_columns=receipt.result_columns + ("m02",),
        result_rows=tuple(row + (row[2],) for row in receipt.result_rows),
    )
    decision = evaluate(plan(), tuple(rows))
    assert decision.verdict == "INSUFFICIENT_EVIDENCE"
    assert "DUPLICATE_RESULT_COLUMN" in decision.reasons


def test_a19_null_target_fails_closed_under_nonnullable_contract():
    rows = list(receipts())
    for index in (1, 2, 5):
        receipt = rows[index]
        position = receipt.result_columns.index("m02")
        changed = []
        for row in receipt.result_rows:
            values = list(row)
            values[position] = None
            changed.append(tuple(values))
        rows[index] = replace(receipt, result_rows=tuple(changed))
    decision = evaluate(plan(), tuple(rows))
    assert decision.verdict == "INSUFFICIENT_EVIDENCE"
    assert "NULL_FORBIDDEN:m02" in decision.reasons


def test_a19_unknown_scope_is_rejected_before_evaluation():
    with pytest.raises(PolicyInputError, match="INVALID_SCOPE"):
        evaluate(replace(plan(), scope="UNRECOGNIZED_SCOPE"), receipts())


def test_a20_full_relational_scope_does_not_resolve_untested_alternative():
    assessments = (CandidateAssessment("ALT", "UNTESTED", (), "no discriminating probe executed"),)
    decision = evaluate(plan(assessments=assessments), receipts())
    assert decision.verdict == "SUPPORTED_NOT_UNIQUE"
    assert not decision.ambiguity_resolved
    assert "PLAUSIBLE_ALTERNATIVES_NOT_DISTINGUISHED" in decision.reasons


def test_nullable_unknown_reference_is_not_positive_verification():
    specs = list(plan().metric_specs)
    specs[1] = MetricSpec("m02", "BIGINT", True, "ALLOW_UNKNOWN")
    rows = list(receipts())
    for index in (1, 2, 5):
        receipt = rows[index]
        position = receipt.result_columns.index("m02")
        changed = []
        for row in receipt.result_rows:
            values = list(row)
            values[position] = None
            changed.append(tuple(values))
        rows[index] = replace(receipt, result_rows=tuple(changed))
    decision = evaluate(plan(metric_specs=tuple(specs)), tuple(rows))
    assert decision.verdict == "INSUFFICIENT_EVIDENCE"
    assert not decision.contract_check_complete and not decision.target_recovered


@pytest.mark.parametrize(
    "mutator,reason",
    [
        (lambda p: replace(p, expected_key_universe=()), "INVALID_EXPECTED_KEY_UNIVERSE"),
        (lambda p: replace(p, key_columns=("cohort", "cohort")), "INVALID_KEY_COLUMNS"),
        (lambda p: replace(p, actions=p.actions + (p.actions[0],)), "INVALID_ACTION_SPECS"),
        (lambda p: replace(p, max_sql_executions=-1), "INVALID_RESOURCE_BUDGET"),
    ],
)
def test_invalid_plan_contract_is_rejected(mutator, reason):
    with pytest.raises(PolicyInputError, match=reason):
        evaluate(mutator(plan()), receipts())


def test_negative_count_and_null_key_fail_closed():
    rows = list(receipts())
    values = list(rows[4].result_rows[0])
    values[1] = -1
    rows[4] = replace(rows[4], result_rows=(tuple(values), rows[4].result_rows[1]))
    assert evaluate(plan(), tuple(rows)).verdict == "INSUFFICIENT_EVIDENCE"
    rows = list(receipts())
    values = list(rows[0].result_rows[0])
    values[0] = None
    rows[0] = replace(rows[0], result_rows=(tuple(values), rows[0].result_rows[1]))
    assert evaluate(plan(), tuple(rows)).verdict == "INSUFFICIENT_EVIDENCE"
