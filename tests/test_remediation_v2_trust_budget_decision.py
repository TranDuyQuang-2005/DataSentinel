from __future__ import annotations

import pytest

from datetime import datetime, timedelta, timezone

from research.remediation_v2_trust.authority import CanonicalDecisionAuthority
from research.remediation_v2_trust.budget import BudgetExceeded, BudgetLedger, Cost, Limits
from research.remediation_v2_trust.decision import decide_incident
from research.remediation_v2_trust.receipts import ReceiptExpectation, digest, issue_receipt


def test_budget_reservation_is_durable_and_post_execution_overrun_cannot_verify(tmp_path):
    path = tmp_path / "budget.sqlite3"
    ledger = BudgetLedger(path)
    ledger.create_session("S1", "R1", "I1", Limits(1, 1, 10, 10))
    reservation = ledger.reserve("S1", "REQ-1", "payload-a", Cost(1, 1, 1, 5))
    # The boundary records all 12 attempted statements and 12 ms even though
    # the reservation was smaller.  It does not silently clamp or discard it.
    settlement = ledger.settle(
        reservation["reservation_id"], Cost(1, 12, 1, 12),
        outcome="EXECUTED_SUCCESS", receipt_id="RCP-1",
    )
    assert settlement["within_budget"] is False
    assert settlement["verdict_allowed"] is False
    restarted = BudgetLedger(path)
    assert restarted.snapshot("S1")["used"]["sql_executions"] == 12
    with pytest.raises(BudgetExceeded):
        restarted.reserve("S1", "REQ-2", "payload-b", Cost(1, 1, 0, 1))


def test_budget_idempotency_and_receipt_uniqueness_are_atomic(tmp_path):
    ledger = BudgetLedger(tmp_path / "budget.sqlite3")
    ledger.create_session("S1", "R1", "I1", Limits(3, 3, 10, 100))
    first = ledger.reserve("S1", "REQ-1", "A", Cost(1, 1, 0, 1))
    assert ledger.reserve("S1", "REQ-1", "A", Cost(1, 1, 0, 1))["idempotent"] is True
    with pytest.raises(ValueError, match="IDEMPOTENCY"):
        ledger.reserve("S1", "REQ-1", "B", Cost(1, 1, 0, 1))
    ledger.settle(first["reservation_id"], Cost(1, 1, 0, 1), outcome="REJECTED", receipt_id="RCP-1")
    second = ledger.reserve("S1", "REQ-2", "C", Cost(1, 1, 0, 1))
    with pytest.raises(ValueError, match="RECEIPT_ID_REUSE"):
        ledger.settle(second["reservation_id"], Cost(1, 1, 0, 1), outcome="REJECTED", receipt_id="RCP-1")


def _proof(candidate: str, assessment: str, receipts=None, **changes):
    value = {
        "candidate_id": candidate,
        "assessment": assessment,
        "receipt_ids": receipts or ["R-" + candidate],
        "exact_identity": True,
        "candidate_local_edit": True,
        "unaffected_ast_paths_preserved": True,
        "target_was_discrepant": True,
        "target_recovered": True,
        "intervention_changed": True,
        "independent_reference": True,
        "protected_controls_passed": True,
        "upstream_evidence_complete": True,
        "all_alternatives_resolved": True,
        "declared_hypothesis_scope": "CONTRACT-F03-EXACT",
    }
    value.update(changes)
    return value


def test_decision_never_calls_first_safe_patch_unique_while_alternative_unresolved():
    result = decide_incident(
        "TARGET_DISCREPANT", ["C1", "C2"],
        [_proof("C1", "SUPPORTED"), _proof("C2", "UNKNOWN")],
        valid_receipt_ids=["R-C1", "R-C2"], budget_within_limits=True,
    )
    assert result["verdict"] == "SUPPORTED_NOT_UNIQUE"
    assert "UNRESOLVED_CANDIDATES_REMAIN" in result["reasons"]


def test_decision_requires_exact_candidate_local_controls_receipts_and_all_alternatives():
    valid = decide_incident(
        "TARGET_DISCREPANT", ["C1", "C2"],
        [_proof("C1", "SUPPORTED"), _proof("C2", "REFUTED")],
        valid_receipt_ids=["R-C1", "R-C2"], budget_within_limits=True,
    )
    assert valid["verdict"] == "VERIFIED_IN_SCOPE"
    missing_receipt = decide_incident(
        "TARGET_DISCREPANT", ["C1"], [_proof("C1", "SUPPORTED")],
        valid_receipt_ids=[], budget_within_limits=True,
    )
    assert missing_receipt["verdict"] == "DIAGNOSED_UNVERIFIED"
    noop = decide_incident(
        "TARGET_DISCREPANT", ["C1"], [_proof("C1", "SUPPORTED", intervention_changed=False)],
        valid_receipt_ids=["R-C1"], budget_within_limits=True,
    )
    assert noop["verdict"] == "DIAGNOSED_UNVERIFIED"

    rebound = decide_incident(
        "TARGET_DISCREPANT", ["C1", "C2"],
        [_proof("C1", "SUPPORTED", receipts=["R-C2"]), _proof("C2", "REFUTED")],
        valid_receipt_ids=["R-C1", "R-C2"], budget_within_limits=True,
        receipt_candidate_bindings={"R-C1": "C1", "R-C2": "C2"},
    )
    assert rebound["verdict"] != "VERIFIED_IN_SCOPE"
    assert any("PROOF_RECEIPT_CANDIDATE_REBINDING" in reason for reason in rebound["reasons"])


def test_decision_rejects_post_execution_overrun_and_reports_target_clean_other():
    over = decide_incident(
        "TARGET_DISCREPANT", ["C1"], [_proof("C1", "SUPPORTED")],
        valid_receipt_ids=["R-C1"], budget_within_limits=False,
    )
    assert over["verdict"] == "BUDGET_EXHAUSTED"
    clean_target = decide_incident(
        "TARGET_CLEAN_OTHER_DISCREPANCY", ["C1"], [],
        valid_receipt_ids=[], budget_within_limits=True,
    )
    assert clean_target["verdict"] == "TARGET_CLEAN_OTHER_DISCREPANCY"


def _authority_receipt():
    now = datetime(2026, 12, 4, 12, 0, tzinfo=timezone.utc)
    exp = ReceiptExpectation(
        action_id="PATCH_SAFE", plan_id="P", run_id="R1", session_id="S1",
        incident_id="I1", candidate_id="C1", contract_digest="c" * 64,
        schema_digest="s" * 64, cohort_digest="h" * 64, metric_digest="m" * 64,
        snapshot_digest="p" * 64, template_digest="t" * 64,
        query_digest="q" * 64, ast_edit_digest="a" * 64, role="SANDBOX",
        result_columns=("k", "m01"),
    )
    rows = [["K1", 10]]
    payload = {
        **{name: getattr(exp, name) for name in (
            "action_id", "plan_id", "run_id", "session_id", "incident_id", "candidate_id",
            "contract_digest", "schema_digest", "cohort_digest", "metric_digest",
            "snapshot_digest", "template_digest", "query_digest", "ast_edit_digest", "role",
        )},
        "issuer": "DATASENTINEL_REMEDIATION_V2_BROKER", "execution_backend": "POSTGRESQL",
        "execution_status": "EXECUTED_SUCCESS", "transaction_read_only": True,
        "transaction_isolation": "repeatable read",
        "issued_at_utc": (now - timedelta(seconds=1)).isoformat(),
        "expires_at_utc": (now + timedelta(minutes=5)).isoformat(),
        "result_columns": ["k", "m01"], "result_rows": rows, "result_row_count": 1,
        "result_digest": digest({"columns": ["k", "m01"], "rows": rows}),
        "control_result_digests": ["d" * 64], "sql_executions": 1, "wall_ms": 2,
    }
    key = b"authority-unit-test-key"
    return now, key, exp, issue_receipt(payload, key)


def test_canonical_authority_requires_receipts_and_ignores_caller_verdict(tmp_path):
    now, key, exp, receipt = _authority_receipt()
    ledger = BudgetLedger(tmp_path / "authority.sqlite3")
    ledger.create_session("S1", "R1", "I1", Limits(2, 4, 10, 100))
    authority = CanonicalDecisionAuthority(ledger, key)
    reserved = authority.reserve_attempt("S1", "REQ-1", "digest-1", Cost(1, 1, 1, 2))
    proof = _proof("C1", "SUPPORTED", receipts=[receipt["receipt_id"]])
    proof["caller_verdict"] = "VERIFIED_IN_SCOPE"  # deliberately ignored
    complete = authority.finalize_attempt(
        reserved["reservation_id"], Cost(1, 1, 1, 2), outcome="EXECUTED_SUCCESS",
        receipts=[receipt], expectations=[exp], discrepancy="TARGET_DISCREPANT",
        candidate_inventory=["C1"], proofs=[proof], now=now,
    )
    assert complete["decision"]["verdict"] == "VERIFIED_IN_SCOPE"
    assert complete["caller_or_ranker_can_set_verdict"] is False

    reserved2 = authority.reserve_attempt("S1", "REQ-2", "digest-2", Cost(1, 1, 0, 1))
    missing = authority.finalize_attempt(
        reserved2["reservation_id"], Cost(1, 1, 0, 1), outcome="EXECUTED_FAILURE",
        receipts=[], expectations=[exp], discrepancy="TARGET_DISCREPANT",
        candidate_inventory=["C1"], proofs=[_proof("C1", "SUPPORTED")], now=now,
    )
    assert missing["receipt_graph"]["valid"] is False
    assert missing["decision"]["verdict"] != "VERIFIED_IN_SCOPE"


def test_canonical_authority_verifies_multi_candidate_incident_graph(tmp_path):
    now, key, first_exp, first_receipt = _authority_receipt()
    second_exp = ReceiptExpectation(
        action_id="PATCH_ALT", plan_id="P", run_id="R1", session_id="S2",
        incident_id="I2", candidate_id="C2", contract_digest="c" * 64,
        schema_digest="s" * 64, cohort_digest="h" * 64, metric_digest="m" * 64,
        snapshot_digest="p" * 64, template_digest="u" * 64,
        query_digest="r" * 64, ast_edit_digest="b" * 64, role="SANDBOX",
        result_columns=("k", "m01"),
    )
    # Rebind the first expectation to the same incident/session as the second
    # while keeping its own candidate identity.
    first_exp = ReceiptExpectation(
        action_id="PATCH_SAFE", plan_id="P", run_id="R1", session_id="S2",
        incident_id="I2", candidate_id="C1", contract_digest="c" * 64,
        schema_digest="s" * 64, cohort_digest="h" * 64, metric_digest="m" * 64,
        snapshot_digest="p" * 64, template_digest="t" * 64,
        query_digest="q" * 64, ast_edit_digest="a" * 64, role="SANDBOX",
        result_columns=("k", "m01"),
    )

    def receipt(expectation):
        rows = [["K1", 10]]
        payload = {
            **{name: getattr(expectation, name) for name in (
                "action_id", "plan_id", "run_id", "session_id", "incident_id", "candidate_id",
                "contract_digest", "schema_digest", "cohort_digest", "metric_digest",
                "snapshot_digest", "template_digest", "query_digest", "ast_edit_digest", "role",
            )},
            "issuer": "DATASENTINEL_REMEDIATION_V2_BROKER", "execution_backend": "POSTGRESQL",
            "execution_status": "EXECUTED_SUCCESS", "transaction_read_only": True,
            "transaction_isolation": "repeatable read",
            "issued_at_utc": (now - timedelta(seconds=1)).isoformat(),
            "expires_at_utc": (now + timedelta(minutes=5)).isoformat(),
            "result_columns": ["k", "m01"], "result_rows": rows, "result_row_count": 1,
            "result_digest": digest({"columns": ["k", "m01"], "rows": rows}),
            "control_result_digests": ["d" * 64], "sql_executions": 1, "wall_ms": 2,
        }
        return issue_receipt(payload, key)

    first_receipt, second_receipt = receipt(first_exp), receipt(second_exp)
    ledger = BudgetLedger(tmp_path / "multi.sqlite3")
    ledger.create_session("S2", "R1", "I2", Limits(2, 2, 10, 100))
    authority = CanonicalDecisionAuthority(ledger, key)
    reserved = authority.reserve_attempt("S2", "REQ-MULTI", "digest-multi", Cost(2, 2, 2, 4))
    completed = authority.finalize_attempt(
        reserved["reservation_id"], Cost(2, 2, 2, 4), outcome="EXECUTED_SUCCESS",
        receipts=[first_receipt, second_receipt], expectations=[first_exp, second_exp],
        discrepancy="TARGET_DISCREPANT", candidate_inventory=["C1", "C2"],
        proofs=[
            _proof("C1", "SUPPORTED", receipts=[first_receipt["receipt_id"]]),
            _proof("C2", "REFUTED", receipts=[second_receipt["receipt_id"]]),
        ], now=now,
    )
    assert completed["receipt_graph"]["valid"] is True
    assert completed["decision"]["verdict"] == "VERIFIED_IN_SCOPE"


def test_multi_candidate_graph_rejects_candidate_rebinding(tmp_path):
    now, key, expectation, receipt = _authority_receipt()
    rebound = dict(receipt)
    rebound["candidate_id"] = "C2"
    # Signature is deliberately recomputed: even a trusted issuer cannot use
    # a receipt under a different registered candidate expectation.
    rebound.pop("hmac_sha256")
    rebound = issue_receipt({key: value for key, value in rebound.items() if key != "receipt_id"}, key)
    from research.remediation_v2_trust.receipts import verify_receipt_graph
    result = verify_receipt_graph([rebound], [expectation], key, now=now)
    assert result["valid"] is False
    assert any("CANDIDATE_ID_MISMATCH" in reason for reason in result["reasons"])
