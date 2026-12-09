"""Pure fail-closed regressions for the Batch 08 verification policy."""
from __future__ import annotations
from dataclasses import replace
import pytest
from research.bcrv_v3.models import ActionSpec, ExecutionReceiptV3, ReceiptPlan
from research.bcrv_v3.policy import PolicyInputError, VerificationPolicyV3

ACTIONS = (
    ActionSpec("OBSERVE", "OBSERVED", "h-observe"),
    ActionSpec("PATCH_SAFE", "INTERVENTION_SAFE", "h-safe", patch_sha256="p-safe"),
    ActionSpec("PATCH_HARMFUL", "INTERVENTION_HARMFUL_CONTROL", "h-harm", patch_sha256="p-harm"),
    ActionSpec("PATCH_NOOP", "INTERVENTION_NOOP_CONTROL", "h-noop", patch_sha256="p-noop"),
    ActionSpec("CHECK_ORDERS", "INVARIANT_ORDERS", "h-orders"),
    ActionSpec("CHECK_ITEMS", "INVARIANT_ITEMS", "h-items"),
    ActionSpec("CHECK_PAYMENTS", "INVARIANT_PAYMENTS", "h-payments"),
)

def plan(scope="FULL_RELATIONAL", targets=("m02",), untested=()):
    return ReceiptPlan("PLAN", "3.0.0", "INC", "CAND", scope, ("cohort",), tuple(targets),
        ("m01", "m02", "m03", "m04", "m05"), ACTIONS, tuple(untested), 24, 3000)

def _receipt(action, columns, rows):
    return ExecutionReceiptV3("R-"+action.action_id, "3.0.0", "PLAN", "RUN", "INC", "CAND",
        action.action_id, action.role, action.mandatory, "DATASENTINEL_BATCH08_BROKER",
        "POSTGRESQL_16.4_PSYCOPG_3", "BATCH08_ISOLATED_HTTP_BROKER",
        action.template_sha256, action.patch_sha256, "snapshot", "token",
        "EXECUTED_SUCCESS", None, None, columns, rows, "digest",
        "2026-12-03T00:00:00+00:00", "2026-12-03T00:00:01+00:00",
        1.0, 2, "ds_diagnose_b08", "16.4", "repeatable read", True, "signature")

def receipts(clean=False):
    cols=("cohort","m01","m02","m03","m04","m05")
    safe=(("2026-01",2,22000,24200,24200,3),("2026-02",1,8000,9000,9000,1))
    observed=safe if clean else (("2026-01",2,37000,40700,40700,5),safe[1])
    harmful=(("2026-01",2,22000,40700,40700,5),safe[1])
    values={
      "OBSERVE":(cols,observed),"PATCH_SAFE":(cols,safe),"PATCH_HARMFUL":(cols,harmful),
      "PATCH_NOOP":(cols,observed),
      "CHECK_ORDERS":(("cohort","m01"),tuple((r[0],r[1]) for r in safe)),
      "CHECK_ITEMS":(("cohort","m02","m03"),tuple((r[0],r[2],r[3]) for r in safe)),
      "CHECK_PAYMENTS":(("cohort","m04","m05"),tuple((r[0],r[4],r[5]) for r in safe))}
    return tuple(_receipt(a,*values[a.action_id]) for a in ACTIONS)

def evaluate(p, rows):
    return VerificationPolicyV3().evaluate(plan=p,receipts=rows,
        broker_verified_receipt_ids={r.receipt_id for r in rows})

def test_safe_patch_and_controls():
    d=evaluate(plan(),receipts())
    assert d.verdict=="VERIFIED_IN_SCOPE"
    assert d.target_only_harmful_verdict=="SUPPORTED_TARGET_ONLY"
    assert d.noop_control_verdict=="REJECTED"
    assert "HARMFUL_TARGET_ONLY_PATCH_REJECTED_BY_INVARIANTS" in d.reasons

def test_clean_target_not_recovered():
    d=evaluate(plan(),receipts(clean=True))
    assert d.verdict=="CLEAN_NO_DISCREPANCY" and not d.target_recovered

def test_aggregate_scope_ambiguous():
    d=evaluate(plan("AGGREGATES_ONLY",untested=("C2",)),receipts())
    assert d.verdict=="AMBIGUOUS" and not d.ambiguity_resolved

@pytest.mark.parametrize(("mutator","reason"),[
 (lambda r:r[:-1],"RECEIPT_INVENTORY_MISMATCH"),
 (lambda r:r+(r[-1],),"DUPLICATE_RECEIPT_ID"),
 (lambda r:(replace(r[0],role="REFERENCE"),)+r[1:],"ACTION_ROLE_OR_TEMPLATE_MISMATCH"),
 (lambda r:(replace(r[0],template_sha256="wrong"),)+r[1:],"ACTION_ROLE_OR_TEMPLATE_MISMATCH"),
 (lambda r:(replace(r[0],snapshot_sha256="stale"),)+r[1:],"SNAPSHOT_MISMATCH"),
 (lambda r:(replace(r[0],candidate_id="other"),)+r[1:],"PLAN_IDENTITY_MISMATCH"),
 (lambda r:(replace(r[0],run_id="other"),)+r[1:],"RUN_ID_MISMATCH"),
 (lambda r:(replace(r[0],mandatory=False),)+r[1:],"CALLER_MANDATORY_OVERRIDE"),
 (lambda r:(replace(r[0],execution_backend="SIMULATOR"),)+r[1:],"INVALID_RUN_OR_BACKEND_PROVENANCE"),
 (lambda r:(replace(r[0],transaction_read_only=False),)+r[1:],"INVALID_DATABASE_ROLE_OR_MODE")])
def test_substitution_and_provenance(mutator,reason):
    d=evaluate(plan(),mutator(receipts()))
    assert d.verdict=="INSUFFICIENT_EVIDENCE" and reason in d.reasons

def test_reused_valid_receipt_wrong_action():
    rows=list(receipts()); rows[2]=replace(rows[1],action_id="PATCH_HARMFUL")
    d=evaluate(plan(),tuple(rows))
    assert d.verdict=="INSUFFICIENT_EVIDENCE" and "DUPLICATE_RECEIPT_ID" in d.reasons

def test_unverified_tampered_receipt():
    rows=receipts()
    d=VerificationPolicyV3().evaluate(plan=plan(),receipts=rows,
      broker_verified_receipt_ids={r.receipt_id for r in rows[1:]})
    assert d.verdict=="INSUFFICIENT_EVIDENCE"
    assert "SIGNATURE_NOT_VERIFIED_BY_ISSUER" in d.reasons

def test_second_cohort_not_truncated():
    rows=list(receipts(clean=True)); changed=list(rows[0].result_rows)
    changed[1]=("2026-02",1,9999,9000,9000,1)
    rows[0]=replace(rows[0],result_rows=tuple(changed))
    d=evaluate(plan(),tuple(rows))
    assert d.target_was_discrepant and d.target_recovered

def test_missing_cohort_and_metric_rejected():
    rows=list(receipts()); rows[6]=replace(rows[6],result_rows=rows[6].result_rows[:1])
    assert evaluate(plan(),tuple(rows)).verdict=="INSUFFICIENT_EVIDENCE"
    rows=list(receipts())
    rows[1]=replace(rows[1],result_columns=("cohort","m01","m03","m04","m05"),
      result_rows=(("2026-01",2,24200,24200,3),("2026-02",1,9000,9000,1)))
    d=evaluate(plan(),tuple(rows))
    assert d.verdict=="INSUFFICIENT_EVIDENCE"
    assert any(x.startswith("MISSING_REQUIRED_RESULT_COLUMNS") for x in d.reasons)

@pytest.mark.parametrize("targets",[(),("unknown",)])
def test_invalid_target_plan(targets):
    with pytest.raises(PolicyInputError,match="INVALID_TARGET_PLAN"):
        evaluate(plan(targets=targets),receipts())
