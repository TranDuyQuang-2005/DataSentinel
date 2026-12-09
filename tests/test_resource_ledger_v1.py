from __future__ import annotations

from pathlib import Path

import pytest

from research.resource_ledger_v1 import (
    DurableSqlLedger,
    LedgerCursor,
    SqlBudgetExceeded,
)


class _Cursor:
    def __init__(self, *, fail: bool = False) -> None:
        self.fail = fail
        self.calls = 0

    def execute(self, _query, _params=None, **_kwargs):
        self.calls += 1
        if self.fail:
            raise RuntimeError("driver failure")
        return self


def _ledger(tmp_path: Path, cap: int = 3) -> DurableSqlLedger:
    return DurableSqlLedger(tmp_path / "ledger.sqlite", run_id="TEST-RUN", cap=cap)


def test_attempt_is_persisted_before_driver_dispatch(tmp_path: Path) -> None:
    ledger = _ledger(tmp_path)
    cursor = _Cursor()
    wrapped = LedgerCursor(cursor, ledger, lane="TEST", phase="QUERY")
    wrapped.execute("SELECT 1")

    summary = ledger.summary()
    assert cursor.calls == 1
    assert summary["sql_used_or_reserved"] == 1
    assert summary["status_counts"] == {"SUCCEEDED": 1}
    assert summary["durability_status"] == "PASS"


def test_failed_driver_attempt_is_reconciled_and_counted(tmp_path: Path) -> None:
    ledger = _ledger(tmp_path)
    wrapped = LedgerCursor(_Cursor(fail=True), ledger, lane="TEST", phase="QUERY")
    with pytest.raises(RuntimeError, match="driver failure"):
        wrapped.execute("SELECT broken")

    summary = ledger.summary()
    assert summary["sql_used_or_reserved"] == 1
    assert summary["status_counts"] == {"FAILED": 1}
    assert summary["unreconciled_attempt_count"] == 0


def test_budget_is_rejected_before_dispatch(tmp_path: Path) -> None:
    ledger = _ledger(tmp_path, cap=1)
    cursor = _Cursor()
    wrapped = LedgerCursor(cursor, ledger, lane="TEST", phase="QUERY")
    wrapped.execute("SELECT 1")
    with pytest.raises(SqlBudgetExceeded, match="PRE_DISPATCH_REJECTED"):
        wrapped.execute("SELECT 2")
    assert cursor.calls == 1


def test_known_preledger_attempt_is_not_misreported_as_durable(tmp_path: Path) -> None:
    ledger = _ledger(tmp_path)
    ledger.record_post_hoc_known_attempt(
        attempt_id="PRE-001", lane="PREFLIGHT", phase="CONNECTIVITY",
        query_sha256="a" * 64, actual_statements=1, status="FAILED",
        note="Known shell attempt recorded after dispatch.",
    )
    summary = ledger.summary()
    assert summary["post_hoc_known_attempt_count"] == 1
    assert summary["durability_status"] == "PARTIAL_PRE_LEDGER_ATTEMPT_RECORDED_POST_HOC"
