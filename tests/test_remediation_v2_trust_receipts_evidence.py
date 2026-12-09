from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json

from research.remediation_v2_trust.evidence import evaluate_inventory_bundle, evaluate_key_multiset
from research.remediation_v2_trust.receipts import (
    ReceiptExpectation,
    digest,
    issue_receipt,
    verify_receipt_graph,
)


NOW = datetime(2026, 12, 4, 12, 0, tzinfo=timezone.utc)
KEY = b"unit-test-key-not-a-repository-secret"


def expectation(action_id: str = "INVENTORY_ITEMS") -> ReceiptExpectation:
    return ReceiptExpectation(
        action_id=action_id,
        plan_id="PLAN-1",
        run_id="RUN-1",
        session_id="SESSION-1",
        incident_id="INC-1",
        candidate_id="DETECTION_ONLY",
        contract_digest="c" * 64,
        schema_digest="s" * 64,
        cohort_digest="h" * 64,
        metric_digest="m" * 64,
        snapshot_digest="p" * 64,
        template_digest="t" * 64,
        query_digest="q" * 64,
        ast_edit_digest="a" * 64,
        role="ITEMS",
        result_columns=("event_id", "cohort", "physical_count"),
    )


def receipt_payload(action_id: str = "INVENTORY_ITEMS") -> dict:
    exp = expectation(action_id)
    rows = [["A", "2026-12", 1], ["B", "2026-12", 1]]
    return {
        **{name: getattr(exp, name) for name in (
            "action_id", "plan_id", "run_id", "session_id", "incident_id",
            "candidate_id", "contract_digest", "schema_digest", "cohort_digest",
            "metric_digest", "snapshot_digest", "template_digest", "query_digest",
            "ast_edit_digest", "role",
        )},
        "issuer": "DATASENTINEL_REMEDIATION_V2_BROKER",
        "execution_backend": "POSTGRESQL",
        "execution_status": "EXECUTED_SUCCESS",
        "transaction_read_only": True,
        "transaction_isolation": "repeatable read",
        "issued_at_utc": (NOW - timedelta(seconds=1)).isoformat(),
        "expires_at_utc": (NOW + timedelta(minutes=5)).isoformat(),
        "result_columns": list(exp.result_columns),
        "result_rows": rows,
        "result_row_count": len(rows),
        "result_digest": digest({"columns": list(exp.result_columns), "rows": rows}),
        "control_result_digests": ["d" * 64],
        "sql_executions": 1,
        "wall_ms": 4,
    }


def test_receipt_graph_requires_exact_hmac_identity_result_and_action_inventory():
    row = issue_receipt(receipt_payload(), KEY)
    result = verify_receipt_graph([row], [expectation()], KEY, now=NOW)
    assert result["valid"] is True
    tampered = dict(row)
    tampered["incident_id"] = "OTHER"
    invalid = verify_receipt_graph([tampered], [expectation()], KEY, now=NOW)
    assert invalid["valid"] is False
    assert any("HMAC" in reason for reason in invalid["reasons"])
    assert any("INCIDENT_ID_MISMATCH" in reason for reason in invalid["reasons"])


def test_receipt_graph_rejects_reuse_missing_action_and_expired_receipt():
    row = issue_receipt(receipt_payload(), KEY)
    duplicate = verify_receipt_graph([row, row], [expectation()], KEY, now=NOW)
    assert "DUPLICATE_RECEIPT_ID" in duplicate["reasons"]
    missing = verify_receipt_graph([], [expectation()], KEY, now=NOW)
    assert missing["valid"] is False
    assert "RECEIPT_ACTION_INVENTORY_MISMATCH" in missing["reasons"]
    expired = verify_receipt_graph([row], [expectation()], KEY, now=NOW + timedelta(hours=1))
    assert any("EXPIRED_OR_NOT_YET_VALID" in reason for reason in expired["reasons"])


def _canonical_digest(value: dict) -> str:
    return hashlib.sha256(json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str
    ).encode("ascii")).hexdigest()


def inventory_fixture(observed_rows=None):
    contract = {
        "run_id": "RUN-1", "incident_id": "INC-1", "contract_id": "CONTRACT-1",
        "schema_digest": "s" * 64, "snapshot_id": "SNAP-1", "snapshot_digest": "p" * 64,
        "authorization_id": "AUTH-1", "source_id": "SOURCE-1", "role": "ITEMS",
        "cohort_scope": ["2026-12"], "evidence_level": "KEY_MULTISET",
        "relation": {
            "key_columns": [{"name": "event_id", "type": "STRING"}],
            "cohort_column": "cohort", "multiplicity_column": "physical_count",
        },
        "trusted_value_fields": [],
    }
    ledger = {
        **{key: contract[key] for key in (
            "run_id", "incident_id", "contract_id", "schema_digest", "snapshot_id",
            "snapshot_digest", "authorization_id", "source_id", "role",
        )},
        "sealed_before_mutation": True,
        "complete": True,
        "watermark_utc": (NOW - timedelta(minutes=2)).isoformat(),
        "provenance": "PROJECT_SYNTHETIC_SEALED_SOURCE",
        "expected_count_by_cohort": {"2026-12": 2},
        "watermark_by_cohort": {"2026-12": 2},
        "empty_cohorts_confirmed": {"2026-12": False},
        "events": [
            {"cohort": "2026-12", "key": {"event_id": "A"}, "multiplicity": 1, "source_sequence": 1},
            {"cohort": "2026-12", "key": {"event_id": "B"}, "multiplicity": 1, "source_sequence": 2},
        ],
    }
    ledger["ledger_digest"] = _canonical_digest(ledger)
    receipt = {
        **{key: contract[key] for key in (
            "run_id", "incident_id", "contract_id", "schema_digest", "snapshot_id",
            "snapshot_digest", "authorization_id", "source_id", "role",
        )},
        "receipt_id": "R-1", "session_id": "SESSION-1",
        "issued_at_utc": (NOW - timedelta(seconds=1)).isoformat(),
        "expires_at_utc": (NOW + timedelta(minutes=5)).isoformat(),
        "result_columns": ["event_id", "cohort", "physical_count"],
        "result_rows": observed_rows if observed_rows is not None else [
            ["A", "2026-12", 1], ["B", "2026-12", 1]
        ],
    }
    return contract, ledger, receipt


def test_key_multiset_catches_equal_count_substitution_a_b_vs_a_a():
    contract, ledger, receipt = inventory_fixture([["A", "2026-12", 2]])
    result = evaluate_key_multiset(contract, ledger, receipt, receipt_verified=True, now=NOW)
    assert result["status"] == "IDENTITY_INTEGRITY_DISCREPANCY"
    assert result["expected_total"] == result["observed_total"] == 2
    assert result["net_row_delta"] == 0
    assert result["equal_count_substitution"] is True
    assert result["missing"] == [{"cohort": "2026-12", "key": {"event_id": "B"}, "multiplicity": 1}]
    assert result["extra"] == [{"cohort": "2026-12", "key": {"event_id": "A"}, "multiplicity": 1}]


def test_key_multiset_fails_closed_for_count_only_stale_hash_and_partial_coverage():
    contract, ledger, receipt = inventory_fixture()
    count_only = dict(contract)
    count_only["evidence_level"] = "COUNT_ONLY"
    assert evaluate_key_multiset(count_only, ledger, receipt, receipt_verified=True, now=NOW)["reason"] == "COUNT_ONLY_NOT_COMPLETE"
    corrupt = dict(ledger)
    corrupt["expected_count_by_cohort"] = {"2026-12": 1}
    assert evaluate_key_multiset(contract, corrupt, receipt, receipt_verified=True, now=NOW)["reason"] == "LEDGER_DIGEST_MISMATCH"
    stale = dict(receipt)
    stale["expires_at_utc"] = (NOW - timedelta(seconds=2)).isoformat()
    assert evaluate_key_multiset(contract, ledger, stale, receipt_verified=True, now=NOW)["reason"] == "OBSERVATION_STALE_OR_FUTURE"
    assert evaluate_inventory_bundle(
        {"ITEMS": contract, "PAYMENTS": contract}, {"ITEMS": ledger}, {"ITEMS": receipt},
        verified_receipt_ids=["R-1"], now=NOW,
    )["reason"] == "ROLE_COVERAGE_INCOMPLETE"


def test_key_multiset_does_not_represent_synthetic_ledger_as_enterprise_source():
    contract, ledger, receipt = inventory_fixture()
    result = evaluate_key_multiset(contract, ledger, receipt, receipt_verified=True, now=NOW)
    assert result["status"] == "IDENTITY_INTEGRITY_MATCH"
    assert result["source_is_independent_enterprise_evidence"] is False
    assert result["value_status_reconciliation"] == "NOT_AUTHORIZED"


def test_authorized_status_and_timezone_values_are_reconciled_canonically():
    contract, ledger, receipt = inventory_fixture()
    contract["trusted_value_fields"] = [
        {"name": "status", "type": "STRING"},
        {"name": "event_at", "type": "TIMESTAMP"},
    ]
    for row in ledger["events"]:
        row["values"] = {"status": "POSTED", "event_at": "2026-12-04T12:00:00+07:00"}
    ledger["ledger_digest"] = _canonical_digest({key: value for key, value in ledger.items() if key != "ledger_digest"})
    receipt["result_columns"] += ["status", "event_at"]
    receipt["result_rows"] = [
        ["A", "2026-12", 1, "POSTED", "2026-12-04T05:00:00Z"],
        ["B", "2026-12", 1, "CANCELLED", "2026-12-04T05:00:00Z"],
    ]
    result = evaluate_key_multiset(contract, ledger, receipt, receipt_verified=True, now=NOW)
    assert result["status"] == "IDENTITY_INTEGRITY_DISCREPANCY"
    assert result["reason"] == "TRUSTED_VALUE_STATUS_DELTA"
    assert result["value_status_reconciliation"] == "MISMATCH"
    assert result["value_status_mismatches"][0]["key"] == {"event_id": "B"}
