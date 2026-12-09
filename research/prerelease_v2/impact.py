"""Receipt-bound downstream impact measurement for pre-release v2."""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from typing import Any, Callable, Mapping, Sequence

from .registration import SelectPlan
from .typed_detection import digest, document_digest, validate_result_document


class ImpactEvidenceError(ValueError):
    """Downstream evidence is cloned, unbound, stale, or malformed."""


@dataclass(frozen=True)
class ReportMeasurementSpec:
    report_id: str
    baseline_plan: SelectPlan
    counterfactual_plan: SelectPlan | None
    key_columns: tuple[str, ...]
    metric_columns: tuple[str, ...]
    unit: str
    unsupported_reason: str | None = None
    null_policy: str = "EXACT"
    absolute_tolerance: Decimal | str | int = Decimal("0")
    tolerance_unit: str | None = None

    def __post_init__(self) -> None:
        """Normalize and bind one report's semantic comparison policy.

        The defaults preserve the original exact-comparison constructor, while
        materializing an explicit policy on every instance.  A tolerance may
        never be silently interpreted in a unit other than the report metric.
        """

        if not isinstance(self.report_id, str) or not self.report_id:
            raise ImpactEvidenceError("IMPACT_REPORT_ID_INVALID")
        if (
            not self.key_columns
            or len(self.key_columns) != len(set(self.key_columns))
            or not self.metric_columns
            or len(self.metric_columns) != len(set(self.metric_columns))
            or set(self.key_columns) & set(self.metric_columns)
        ):
            raise ImpactEvidenceError("IMPACT_REPORT_COLUMN_POLICY_INVALID")
        if not isinstance(self.unit, str) or not self.unit:
            raise ImpactEvidenceError("IMPACT_UNIT_REQUIRED")
        policy = str(self.null_policy).upper()
        if policy not in {"EXACT", "NULL_EQUALS_ZERO"}:
            raise ImpactEvidenceError("IMPACT_NULL_POLICY_UNSUPPORTED")
        try:
            tolerance = Decimal(str(self.absolute_tolerance))
        except (InvalidOperation, TypeError, ValueError) as exc:
            raise ImpactEvidenceError("IMPACT_TOLERANCE_INVALID") from exc
        if not tolerance.is_finite() or tolerance < 0:
            raise ImpactEvidenceError("IMPACT_TOLERANCE_INVALID")
        tolerance_unit = self.unit if self.tolerance_unit is None else self.tolerance_unit
        if tolerance_unit != self.unit:
            raise ImpactEvidenceError("IMPACT_TOLERANCE_UNIT_MISMATCH")
        object.__setattr__(self, "null_policy", policy)
        object.__setattr__(self, "absolute_tolerance", tolerance)
        object.__setattr__(self, "tolerance_unit", tolerance_unit)


def _evidence(
    value: Mapping[str, Any], plan: SelectPlan, role: str,
) -> dict[str, Any]:
    required = {
        "plan_id", "query_digest", "snapshot_id", "receipt_id", "role", "document"
    }
    if not isinstance(value, Mapping) or set(value) != required:
        raise ImpactEvidenceError("IMPACT_EVIDENCE_FIELDS_INVALID")
    if (
        value["plan_id"] != plan.plan_id
        or value["query_digest"] != plan.query_digest
        or value["role"] != role
    ):
        raise ImpactEvidenceError("IMPACT_EVIDENCE_PLAN_BINDING_INVALID")
    document = validate_result_document(value["document"])
    if tuple(document["columns"]) != plan.result_columns:
        raise ImpactEvidenceError("IMPACT_EVIDENCE_RESULT_SCHEMA_INVALID")
    if len(document["rows"]) > plan.max_rows:
        raise ImpactEvidenceError("IMPACT_EVIDENCE_RESULT_CAP_EXCEEDED")
    if not value["snapshot_id"] or not value["receipt_id"]:
        raise ImpactEvidenceError("IMPACT_EVIDENCE_IDENTITY_MISSING")
    return {**dict(value), "document": document}


def _rows_by_key(
    document: Mapping[str, Any], key_columns: Sequence[str], metric_columns: Sequence[str],
) -> dict[tuple[Any, ...], dict[str, Any]]:
    value = validate_result_document(document)
    columns = value["columns"]
    required = [*key_columns, *metric_columns]
    if any(column not in columns for column in required):
        raise ImpactEvidenceError("IMPACT_DECLARED_COLUMN_MISSING")
    indexes = {column: columns.index(column) for column in required}
    result: dict[tuple[Any, ...], dict[str, Any]] = {}
    for row in value["rows"]:
        key = tuple(row[indexes[column]] for column in key_columns)
        if any(item is None for item in key):
            raise ImpactEvidenceError("IMPACT_KEY_NULL")
        try:
            hash(key)
        except TypeError as exc:
            raise ImpactEvidenceError("IMPACT_KEY_VALUE_INVALID") from exc
        if key in result:
            raise ImpactEvidenceError("IMPACT_KEY_DUPLICATE")
        result[key] = {column: row[indexes[column]] for column in metric_columns}
    return result


def _finite_decimal(value: Any) -> Decimal:
    if isinstance(value, bool):
        raise ImpactEvidenceError("IMPACT_METRIC_MALFORMED")
    try:
        result = Decimal(str(value))
    except (InvalidOperation, TypeError, ValueError) as exc:
        raise ImpactEvidenceError("IMPACT_METRIC_MALFORMED") from exc
    if not result.is_finite():
        raise ImpactEvidenceError("IMPACT_METRIC_NON_FINITE")
    return result


def _metric_comparison(
    before: Any, after: Any, *, null_policy: str, tolerance: Decimal,
) -> tuple[bool, Any]:
    """Return semantic change and a display delta without string comparison."""

    if null_policy == "EXACT" and (before is None or after is None):
        return before is not after, None if before is after else "NULL_TRANSITION"
    normalized_before = 0 if before is None else before
    normalized_after = 0 if after is None else after
    before_decimal = _finite_decimal(normalized_before)
    after_decimal = _finite_decimal(normalized_after)
    delta = after_decimal - before_decimal
    return abs(delta) > tolerance, format(delta, "f")


def _compare(
    before_document: Mapping[str, Any], after_document: Mapping[str, Any],
    key_columns: Sequence[str], metric_columns: Sequence[str], unit: str,
    null_policy: str, absolute_tolerance: Decimal, tolerance_unit: str,
) -> tuple[bool, list[dict[str, Any]]]:
    before = _rows_by_key(before_document, key_columns, metric_columns)
    after = _rows_by_key(after_document, key_columns, metric_columns)
    deltas: list[dict[str, Any]] = []
    affected = False
    for key in sorted(set(before) | set(after), key=digest):
        before_present = key in before
        after_present = key in after
        for metric in metric_columns:
            old = before[key][metric] if before_present else None
            new = after[key][metric] if after_present else None
            if not before_present or not after_present:
                # Presence is part of report semantics.  In particular, a row
                # containing NULL metrics must not disappear unnoticed.
                changed = True
                delta = "ROW_ADDED" if after_present else "ROW_REMOVED"
            else:
                changed, delta = _metric_comparison(
                    old, new, null_policy=null_policy,
                    tolerance=absolute_tolerance,
                )
            affected |= changed
            deltas.append({
                "key": list(key), "metric": metric, "before": old, "after": new,
                "before_present": before_present, "after_present": after_present,
                "delta": delta, "unit": unit, "changed": changed,
                "null_policy": null_policy,
                "absolute_tolerance": format(absolute_tolerance, "f"),
                "tolerance_unit": tolerance_unit,
            })
    return affected, deltas


def measure_downstream_impact(
    specs: Sequence[ReportMeasurementSpec],
    executor: Callable[[SelectPlan, str], Mapping[str, Any]],
) -> dict[str, Any]:
    """Execute distinct baseline/counterfactual report plans and compare them.

    Equal *result* digests are valid evidence for an unaffected control.  What
    is forbidden is cloned query/plan/receipt evidence masquerading as separate
    report measurements.
    """

    if not specs or len({row.report_id for row in specs}) != len(specs):
        raise ImpactEvidenceError("IMPACT_REPORT_INVENTORY_INVALID")
    supported = [row for row in specs if row.unsupported_reason is None]
    baseline_digests = [row.baseline_plan.query_digest for row in supported]
    if len(baseline_digests) != len(set(baseline_digests)):
        raise ImpactEvidenceError("CLONED_REPORT_BASELINE_QUERY_DIGEST")
    used_plan_ids: set[str] = set()
    used_receipts: set[str] = set()
    measurements: list[dict[str, Any]] = []
    not_measured: list[dict[str, str]] = []
    for spec in specs:
        if spec.unsupported_reason is not None or spec.counterfactual_plan is None:
            not_measured.append({
                "report_id": spec.report_id,
                "status": "NOT_MEASURED",
                "reason": spec.unsupported_reason or "SAFE_COUNTERFACTUAL_PLAN_MISSING",
            })
            continue
        baseline_plan = spec.baseline_plan
        counterfactual_plan = spec.counterfactual_plan
        if (
            baseline_plan.role != "REPORT_BASELINE"
            or counterfactual_plan.role != "REPORT_COUNTERFACTUAL"
            or baseline_plan.plan_id == counterfactual_plan.plan_id
            or baseline_plan.query_digest == counterfactual_plan.query_digest
        ):
            raise ImpactEvidenceError("CLONED_OR_UNBOUND_REPORT_PLAN")
        if {baseline_plan.plan_id, counterfactual_plan.plan_id} & used_plan_ids:
            raise ImpactEvidenceError("REPORT_PLAN_REUSED_ACROSS_MEASUREMENTS")
        used_plan_ids.update({baseline_plan.plan_id, counterfactual_plan.plan_id})
        baseline = _evidence(
            executor(baseline_plan, "DOWNSTREAM_BASELINE"), baseline_plan,
            "DOWNSTREAM_BASELINE",
        )
        counterfactual = _evidence(
            executor(counterfactual_plan, "DOWNSTREAM_COUNTERFACTUAL"),
            counterfactual_plan, "DOWNSTREAM_COUNTERFACTUAL",
        )
        if baseline["snapshot_id"] != counterfactual["snapshot_id"]:
            raise ImpactEvidenceError("IMPACT_SNAPSHOT_MISMATCH")
        receipts = {str(baseline["receipt_id"]), str(counterfactual["receipt_id"])}
        if len(receipts) != 2 or receipts & used_receipts:
            raise ImpactEvidenceError("CLONED_REPORT_RECEIPT")
        used_receipts.update(receipts)
        affected, deltas = _compare(
            baseline["document"], counterfactual["document"],
            spec.key_columns, spec.metric_columns, spec.unit,
            spec.null_policy, spec.absolute_tolerance, str(spec.tolerance_unit),
        )
        measurements.append({
            "report_id": spec.report_id,
            "status": "MEASURED",
            "affected": affected,
            "snapshot_id": baseline["snapshot_id"],
            "comparison_policy": {
                "null_policy": spec.null_policy,
                "absolute_tolerance": format(spec.absolute_tolerance, "f"),
                "unit": spec.unit,
                "tolerance_unit": spec.tolerance_unit,
            },
            "baseline": {
                "plan_id": baseline_plan.plan_id,
                "query_digest": baseline_plan.query_digest,
                "result_digest": document_digest(baseline["document"]),
                "receipt_id": baseline["receipt_id"],
            },
            "counterfactual": {
                "plan_id": counterfactual_plan.plan_id,
                "query_digest": counterfactual_plan.query_digest,
                "result_digest": document_digest(counterfactual["document"]),
                "receipt_id": counterfactual["receipt_id"],
            },
            "deltas": deltas,
        })
    if not measurements:
        status = "NOT_MEASURED"
    elif not_measured:
        status = "PARTIAL"
    else:
        status = "PASS_IN_SCOPE"
    measured_affected = [
        row["report_id"] for row in measurements if row["affected"]
    ]
    measured_unaffected = [
        row["report_id"] for row in measurements if not row["affected"]
    ]
    report_accounting = [
        {
            "report_id": row["report_id"],
            "status": "MEASURED_AFFECTED" if row["affected"] else "MEASURED_UNAFFECTED",
        }
        for row in measurements
    ] + [dict(row) for row in not_measured]
    return {
        "status": status,
        "measurement_scope": "DISTINCT_REGISTERED_REPORT_QUERIES_SAME_SNAPSHOT",
        "potential_reports": [row.report_id for row in specs],
        "measured_reports": [row["report_id"] for row in measurements],
        "affected_reports": measured_affected,
        "unaffected_reports": measured_unaffected,
        "not_measured": not_measured,
        "measured_affected_reports": measured_affected,
        "measured_unaffected_reports": measured_unaffected,
        "not_measured_reports": [row["report_id"] for row in not_measured],
        "report_accounting": report_accounting,
        "measurements": measurements,
        "measurement_complete": not not_measured and len(measurements) == len(specs),
        "affected_set_precision_recall": "NOT_MEASURED_NO_INDEPENDENT_AFFECTED_SET_REFERENCE",
        "verdict_used_as_impact_evidence": False,
        "impact_evidence_source": "REGISTERED_REPORT_QUERY_COMPARISON_ONLY",
    }
