"""Strict plan-bound detection over broker-issued observation receipts."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any, Iterable

from .models import ExecutionReceiptV4, MetricSpec, ReceiptPlan, plan_identity

EXPECTED_ACTION_ROLES = {"OBSERVE": "OBSERVED", "CHECK_ORDERS": "INVARIANT_ORDERS", "CHECK_ITEMS": "INVARIANT_ITEMS", "CHECK_PAYMENTS": "INVARIANT_PAYMENTS"}
MAX_RECEIPT_CLOCK_SKEW_SECONDS = 5


def _jsonable(value: Any) -> Any:
    if isinstance(value, Decimal):
        return {"decimal": format(value, "f")}
    if isinstance(value, (tuple, list)):
        return [_jsonable(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    return value


def _digest(columns: tuple[str, ...], rows: tuple[tuple[Any, ...], ...]) -> str:
    payload = json.dumps(_jsonable({"columns": columns, "rows": rows}), sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    return hashlib.sha256(payload).hexdigest()


def _unknown(reason: str, **details: Any) -> dict[str, Any]:
    return {"status": "UNKNOWN", "reason": reason, **details}


def _valid_metric(value: Any, spec: MetricSpec) -> bool:
    if value is None:
        return spec.nullable and spec.null_semantics != "FORBIDDEN"
    if isinstance(value, bool) or not isinstance(value, (int, Decimal)):
        return False
    if isinstance(value, Decimal) and not value.is_finite():
        return False
    if spec.value_type in {"INTEGER", "BIGINT"} and not isinstance(value, int):
        return False
    return not (spec.nonnegative and value < 0)


def evaluate_detection(plan: ReceiptPlan, receipts: Iterable[ExecutionReceiptV4], verified_receipt_ids: set[str], *, now: datetime | None = None) -> dict[str, Any]:
    rows = tuple(receipts)
    if plan.scope != "FULL_RELATIONAL" or plan.candidate_id != "DETECTION_ONLY":
        return _unknown("INVALID_OBSERVATION_PLAN_SCOPE")
    if plan.plan_id != plan_identity(plan):
        return _unknown("OBSERVATION_PLAN_IDENTITY_MISMATCH")
    if isinstance(plan.evidence_ttl_seconds, bool) or not isinstance(plan.evidence_ttl_seconds, int) or plan.evidence_ttl_seconds <= 0:
        return _unknown("OBSERVATION_EVIDENCE_POLICY_INVALID")
    expected = {action.action_id: action for action in plan.actions}
    extra_actions = set(expected) - set(EXPECTED_ACTION_ROLES)
    if (len(expected) != len(plan.actions) or not set(EXPECTED_ACTION_ROLES).issubset(expected)
            or any(expected[action].role != role for action, role in EXPECTED_ACTION_ROLES.items())
            or any(not action.startswith("EVENT_INVENTORY_") or expected[action].role != action for action in extra_actions)):
        return _unknown("INVALID_OBSERVATION_ACTION_PLAN")
    if len(rows) != len(expected) or set(row.action_id for row in rows) != set(expected):
        return _unknown("OBSERVATION_RECEIPT_INVENTORY_MISMATCH")
    if len({row.receipt_id for row in rows}) != len(rows):
        return _unknown("DUPLICATE_OBSERVATION_RECEIPT_ID")
    if len({row.action_id for row in rows}) != len(rows):
        return _unknown("DUPLICATE_OBSERVATION_ACTION")
    actual = {row.action_id: row for row in rows}
    observed_now = now or datetime.now(timezone.utc)
    if observed_now.tzinfo is None:
        return _unknown("OBSERVATION_EVIDENCE_POLICY_INVALID")
    contexts = set()
    for action_id, spec in expected.items():
        row = actual[action_id]
        if row.receipt_id not in verified_receipt_ids:
            return _unknown("OBSERVATION_RECEIPT_NOT_VERIFIED", action_id=action_id)
        if row.execution_status != "EXECUTED_SUCCESS":
            return _unknown("OBSERVATION_ACTION_FAILED", action_id=action_id, sqlstate=row.sqlstate)
        if (row.plan_id, row.incident_handle, row.candidate_id) != (plan.plan_id, plan.incident_handle, plan.candidate_id):
            return _unknown("OBSERVATION_CONTEXT_MISMATCH", action_id=action_id)
        if row.role != spec.role or row.template_sha256 != spec.template_sha256 or row.patch_sha256 != spec.patch_sha256:
            return _unknown("OBSERVATION_ROLE_OR_TEMPLATE_MISMATCH", action_id=action_id)
        if not row.run_id or row.issuer != "DATASENTINEL_BATCH09_BROKER":
            return _unknown("OBSERVATION_PROVENANCE_INVALID", action_id=action_id)
        if not row.execution_backend.startswith("POSTGRESQL_") or row.execution_path != "BATCH09_ISOLATED_HTTP_BROKER":
            return _unknown("OBSERVATION_BACKEND_INVALID", action_id=action_id)
        if not row.transaction_read_only or row.transaction_isolation.lower() != "repeatable read":
            return _unknown("OBSERVATION_TRANSACTION_INVALID", action_id=action_id)
        if not row.db_role.startswith(("ds_diag_b09_", "ds_diag_b10_", "ds_diag_b11_", "ds_diag_b12_", "ds_diag_b13_", "ds_diag_b14_")):
            return _unknown("OBSERVATION_DATABASE_ROLE_INVALID", action_id=action_id)
        if row.result_digest_sha256 != _digest(row.result_columns, row.result_rows):
            return _unknown("OBSERVATION_RESULT_DIGEST_MISMATCH", action_id=action_id)
        try:
            started, finished = datetime.fromisoformat(row.started_at_utc), datetime.fromisoformat(row.finished_at_utc)
        except ValueError:
            return _unknown("OBSERVATION_TIMESTAMP_INVALID", action_id=action_id)
        if started.tzinfo is None or finished.tzinfo is None or finished < started:
            return _unknown("OBSERVATION_TIMESTAMP_INVALID", action_id=action_id)
        age_seconds = (observed_now.astimezone(timezone.utc) - finished.astimezone(timezone.utc)).total_seconds()
        if age_seconds < -MAX_RECEIPT_CLOCK_SKEW_SECONDS:
            return _unknown("OBSERVATION_EVIDENCE_NOT_YET_VALID", action_id=action_id)
        if age_seconds > plan.evidence_ttl_seconds:
            return _unknown("OBSERVATION_EVIDENCE_EXPIRED", action_id=action_id)
        contexts.add((row.run_id, row.snapshot_sha256, row.snapshot_token_sha256, row.db_role))
    if len(contexts) != 1:
        return _unknown("OBSERVATION_SNAPSHOT_OR_RUN_MISMATCH")

    metric_specs = {spec.metric_id: spec for spec in plan.metric_specs}
    metric_columns = tuple(metric_specs)
    required = {
        "OBSERVE": plan.key_columns + metric_columns,
        "CHECK_ORDERS": plan.key_columns + tuple(x for x in metric_columns if x == "m01"),
        "CHECK_ITEMS": plan.key_columns + tuple(x for x in metric_columns if x in {"m02", "m03"}),
        "CHECK_PAYMENTS": plan.key_columns + tuple(x for x in metric_columns if x in {"m04", "m05"}),
    }
    keyed: dict[str, dict[tuple[Any, ...], dict[str, Any]]] = {}
    for action_id, row in actual.items():
        if action_id in extra_actions:
            continue
        if len(set(row.result_columns)) != len(row.result_columns) or row.result_columns != required[action_id]:
            return _unknown("OBSERVATION_RESULT_SCHEMA_INVALID", action_id=action_id)
        positions = {column: index for index, column in enumerate(row.result_columns)}
        values_by_key = {}
        for values in row.result_rows:
            if len(values) != len(row.result_columns):
                return _unknown("OBSERVATION_ROW_WIDTH_INVALID", action_id=action_id)
            key = tuple(values[positions[column]] for column in plan.key_columns)
            if any(value is None or not isinstance(value, str) or not value for value in key):
                return _unknown("OBSERVATION_COHORT_KEY_INVALID", action_id=action_id)
            if key in values_by_key:
                return _unknown("DUPLICATE_OBSERVATION_COHORT", action_id=action_id)
            mapped = dict(zip(row.result_columns, values))
            for metric in set(row.result_columns) & set(metric_specs):
                if not _valid_metric(mapped[metric], metric_specs[metric]):
                    return _unknown("OBSERVATION_METRIC_VALUE_INVALID", action_id=action_id, metric=metric)
            values_by_key[key] = mapped
        keyed[action_id] = values_by_key

    expected_keys = set(plan.expected_key_universe)
    references = ("CHECK_ORDERS", "CHECK_ITEMS", "CHECK_PAYMENTS")
    if not expected_keys:
        if plan.empty_scope_policy != "ALLOW_EMPTY" or any(keyed[action] for action in (*references, "OBSERVE")):
            return _unknown("EMPTY_SCOPE_NOT_AUTHORIZED")
        return {"status": "NO_OBSERVED_DISCREPANCY_IN_SCOPE", "discrepancies": [], "basis": "AUTHORIZED_EMPTY_SCOPE_CURRENT_SNAPSHOT"}
    if any(not keyed[action] for action in (*references, "OBSERVE")):
        return _unknown("OBSERVATION_EMPTY_RESULT_WITH_EXPECTED_SCOPE")
    if any(set(keyed[action]) != expected_keys for action in references):
        return _unknown("REFERENCE_COHORT_UNIVERSE_INCOMPLETE")
    observed_keys = set(keyed["OBSERVE"])
    if observed_keys != expected_keys:
        return {"status": "COHORT_GRAIN_DISCREPANCY", "reason": "OBSERVED_COHORT_UNIVERSE_MISMATCH", "missing_cohorts": sorted(expected_keys - observed_keys), "unexpected_cohorts": sorted(observed_keys - expected_keys), "basis": "AUTHORIZED_PUBLIC_CONTRACT_RECOMPUTATION_CURRENT_SNAPSHOT"}

    reference = {}
    for key in expected_keys:
        reference[key] = {}
        for action in references:
            for metric, value in keyed[action][key].items():
                if metric not in plan.key_columns:
                    if metric in reference[key] and reference[key][metric] != value:
                        return _unknown("CONTRADICTORY_REFERENCE_VALUES", metric=metric)
                    reference[key][metric] = value
        if set(reference[key]) != set(metric_columns):
            return _unknown("REFERENCE_METRIC_UNIVERSE_INCOMPLETE")
    discrepancies = []
    for key in sorted(expected_keys):
        observed = keyed["OBSERVE"][key]
        for metric in metric_columns:
            if observed[metric] != reference[key][metric]:
                discrepancies.append({"cohort": key[0] if len(key) == 1 else list(key), "metric": metric, "observed": observed[metric], "contract_recomputation": reference[key][metric]})
    return {"status": "DISCREPANCY_OBSERVED" if discrepancies else "NO_OBSERVED_DISCREPANCY_IN_SCOPE", "discrepancies": discrepancies, "basis": "AUTHORIZED_PUBLIC_CONTRACT_RECOMPUTATION_CURRENT_SNAPSHOT", "data_integrity_completeness_established": False}
