from __future__ import annotations

from decimal import Decimal
from hashlib import sha256

import pytest

from research.prerelease_v2.impact import (
    ImpactEvidenceError,
    ReportMeasurementSpec,
    measure_downstream_impact,
)
from research.prerelease_v2.registration import SelectPlan


KEYS = ("account_id", "ticket_id")
METRICS = ("metric_value",)
COLUMNS = (*KEYS, *METRICS)


def _plan(plan_id: str, role: str) -> SelectPlan:
    return SelectPlan(
        plan_id=plan_id,
        role=role,
        connector_id="UNIFIED-LIVE-CONNECTOR",
        contract_id="UNIFIED-LIVE-CONTRACT",
        contract_version="V1",
        statement=f"SELECT account_id, ticket_id, metric_value FROM registered.{plan_id.lower().replace('-', '_')}",
        query_digest=sha256(plan_id.encode("ascii")).hexdigest(),
        result_columns=COLUMNS,
        max_rows=100,
        timeout_ms=1000,
        tables=(plan_id.lower(),),
    )


def _spec(
    report_id: str = "REPORT-A", *, null_policy: str = "EXACT",
    absolute_tolerance: Decimal | str | int = Decimal("0"),
    unit: str = "cents", tolerance_unit: str | None = None,
) -> ReportMeasurementSpec:
    return ReportMeasurementSpec(
        report_id,
        _plan(report_id + "-BASE", "REPORT_BASELINE"),
        _plan(report_id + "-AFTER", "REPORT_COUNTERFACTUAL"),
        KEYS,
        METRICS,
        unit,
        None,
        null_policy,
        absolute_tolerance,
        tolerance_unit,
    )


def _document(rows: list[list[object]]) -> dict[str, object]:
    return {"columns": list(COLUMNS), "rows": rows}


def _executor(documents: dict[str, dict[str, object]], calls: list[str] | None = None):
    def execute(plan: SelectPlan, role: str) -> dict[str, object]:
        if calls is not None:
            calls.append(plan.plan_id)
        return {
            "plan_id": plan.plan_id,
            "query_digest": plan.query_digest,
            "snapshot_id": "SNAPSHOT-IMPACT-001",
            "receipt_id": "RECEIPT-" + plan.plan_id,
            "role": role,
            "document": documents[plan.plan_id],
        }

    return execute


def _measure(
    spec: ReportMeasurementSpec,
    before_rows: list[list[object]], after_rows: list[list[object]],
) -> dict[str, object]:
    assert spec.counterfactual_plan is not None
    documents = {
        spec.baseline_plan.plan_id: _document(before_rows),
        spec.counterfactual_plan.plan_id: _document(after_rows),
    }
    return measure_downstream_impact([spec], _executor(documents))


def test_decimal_zero_is_semantically_equal_across_scales() -> None:
    result = _measure(
        _spec(),
        [["A-1", "T-1", Decimal("1.0")]],
        [["A-1", "T-1", Decimal("1.00")]],
    )

    assert result["measured_unaffected_reports"] == ["REPORT-A"]
    delta = result["measurements"][0]["deltas"][0]
    assert delta["delta"] == "0.00"
    assert delta["changed"] is False


@pytest.mark.parametrize(
    ("before", "after", "expected_delta"),
    [
        ([["A-1", "T-1", None]], [], "ROW_REMOVED"),
        ([], [["A-1", "T-1", None]], "ROW_ADDED"),
    ],
)
def test_added_or_missing_row_with_null_metric_is_always_affected(
    before: list[list[object]], after: list[list[object]], expected_delta: str,
) -> None:
    result = _measure(_spec(null_policy="NULL_EQUALS_ZERO"), before, after)

    assert result["measured_affected_reports"] == ["REPORT-A"]
    delta = result["measurements"][0]["deltas"][0]
    assert delta["before_present"] is bool(before)
    assert delta["after_present"] is bool(after)
    assert delta["delta"] == expected_delta
    assert delta["changed"] is True


def test_null_policy_is_explicit_and_does_not_change_row_presence_semantics() -> None:
    exact = _measure(
        _spec(report_id="EXACT", null_policy="EXACT"),
        [["A-1", "T-1", None]], [["A-1", "T-1", 0]],
    )
    null_zero = _measure(
        _spec(report_id="NULL-ZERO", null_policy="NULL_EQUALS_ZERO"),
        [["A-1", "T-1", None]], [["A-1", "T-1", Decimal("0.00")]],
    )

    assert exact["measured_affected_reports"] == ["EXACT"]
    assert null_zero["measured_unaffected_reports"] == ["NULL-ZERO"]
    assert null_zero["measurements"][0]["comparison_policy"] == {
        "null_policy": "NULL_EQUALS_ZERO",
        "absolute_tolerance": "0",
        "unit": "cents",
        "tolerance_unit": "cents",
    }


def test_tolerance_is_numeric_and_bound_to_the_report_unit() -> None:
    within = _measure(
        _spec(absolute_tolerance="0.10", unit="hours", tolerance_unit="hours"),
        [["A-1", "T-1", "10.00"]], [["A-1", "T-1", "10.10"]],
    )
    assert within["measured_unaffected_reports"] == ["REPORT-A"]
    assert within["measurements"][0]["deltas"][0]["absolute_tolerance"] == "0.10"

    with pytest.raises(ImpactEvidenceError, match="TOLERANCE_UNIT_MISMATCH"):
        _spec(unit="hours", tolerance_unit="cents", absolute_tolerance="0.1")
    with pytest.raises(ImpactEvidenceError, match="TOLERANCE_INVALID"):
        _spec(absolute_tolerance="NaN")


@pytest.mark.parametrize(
    ("bad_value", "error"),
    [
        ("not-a-number", "MALFORMED"),
        (True, "MALFORMED"),
        (Decimal("NaN"), "NON_FINITE"),
        (float("inf"), "NON_FINITE"),
    ],
)
def test_malformed_and_non_finite_metrics_fail_closed(
    bad_value: object, error: str,
) -> None:
    with pytest.raises(ImpactEvidenceError, match=error):
        _measure(
            _spec(),
            [["A-1", "T-1", 1]], [["A-1", "T-1", bad_value]],
        )


def test_composite_key_is_preserved_and_duplicate_key_fails_closed() -> None:
    spec = _spec()
    result = _measure(
        spec,
        [["A-1", "T-1", 1], ["A-1", "T-2", 2]],
        [["A-1", "T-2", 2], ["A-1", "T-1", 1]],
    )
    assert result["measured_unaffected_reports"] == ["REPORT-A"]
    assert {tuple(row["key"]) for row in result["measurements"][0]["deltas"]} == {
        ("A-1", "T-1"), ("A-1", "T-2"),
    }

    with pytest.raises(ImpactEvidenceError, match="KEY_DUPLICATE"):
        _measure(
            spec,
            [["A-1", "T-1", 1], ["A-1", "T-1", 2]],
            [["A-1", "T-1", 1]],
        )


def test_output_accounts_for_affected_unaffected_and_not_measured_without_verdict() -> None:
    affected = _spec(report_id="AFFECTED")
    unaffected = _spec(report_id="UNAFFECTED")
    unsupported_base = _plan("UNSUPPORTED-BASE", "REPORT_BASELINE")
    unsupported = ReportMeasurementSpec(
        "UNSUPPORTED", unsupported_base, None, KEYS, METRICS, "cents",
        "SAFE_COUNTERFACTUAL_PLAN_MISSING",
    )
    assert affected.counterfactual_plan is not None
    assert unaffected.counterfactual_plan is not None
    documents = {
        affected.baseline_plan.plan_id: _document([["A-1", "T-1", 10]]),
        affected.counterfactual_plan.plan_id: _document([["A-1", "T-1", 9]]),
        unaffected.baseline_plan.plan_id: _document([["A-1", "T-1", 10]]),
        unaffected.counterfactual_plan.plan_id: _document([["A-1", "T-1", 10]]),
    }
    calls: list[str] = []

    result = measure_downstream_impact(
        [affected, unaffected, unsupported], _executor(documents, calls),
    )

    assert result["status"] == "PARTIAL"
    assert result["potential_reports"] == ["AFFECTED", "UNAFFECTED", "UNSUPPORTED"]
    assert result["measured_affected_reports"] == ["AFFECTED"]
    assert result["measured_unaffected_reports"] == ["UNAFFECTED"]
    assert result["not_measured_reports"] == ["UNSUPPORTED"]
    assert result["report_accounting"] == [
        {"report_id": "AFFECTED", "status": "MEASURED_AFFECTED"},
        {"report_id": "UNAFFECTED", "status": "MEASURED_UNAFFECTED"},
        {
            "report_id": "UNSUPPORTED", "status": "NOT_MEASURED",
            "reason": "SAFE_COUNTERFACTUAL_PLAN_MISSING",
        },
    ]
    assert result["verdict_used_as_impact_evidence"] is False
    assert result["impact_evidence_source"] == "REGISTERED_REPORT_QUERY_COMPARISON_ONLY"
    assert unsupported_base.plan_id not in calls
    assert len(calls) == 4


def test_original_constructor_materializes_exact_zero_tolerance_policy() -> None:
    original = ReportMeasurementSpec(
        "BACKWARD-COMPATIBLE",
        _plan("BACKWARD-BASE", "REPORT_BASELINE"),
        _plan("BACKWARD-AFTER", "REPORT_COUNTERFACTUAL"),
        KEYS,
        METRICS,
        "cents",
    )

    assert original.null_policy == "EXACT"
    assert original.absolute_tolerance == Decimal("0")
    assert original.tolerance_unit == "cents"
