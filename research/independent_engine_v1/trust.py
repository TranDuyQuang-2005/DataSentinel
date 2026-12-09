"""Independent-engine evidence checks.

The helpers in this module deliberately recompute evidence properties from
signed receipts and reference documents.  Caller-supplied ``*_valid`` and
``*_passed`` booleans are never treated as evidence.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Iterable, Mapping, Sequence

from research.remediation_v2_trust.receipts import ReceiptExpectation, verify_receipt_graph

from .public import digest


def _document_projection(
    document: Mapping[str, Any], selected_columns: Sequence[str],
) -> dict[str, Any] | None:
    columns = document.get("columns")
    rows = document.get("rows")
    if (
        not isinstance(columns, list)
        or not isinstance(rows, list)
        or not all(isinstance(item, str) for item in columns)
        or len(columns) != len(set(columns))
        or any(not isinstance(row, list) or len(row) != len(columns) for row in rows)
    ):
        return None
    if any(column not in columns for column in selected_columns):
        return None
    indexes = [columns.index(column) for column in selected_columns]
    projected_rows = [[row[index] for index in indexes] for row in rows]
    projected_rows.sort(key=lambda row: digest(row))
    return {"columns": list(selected_columns), "rows": projected_rows}


def evaluate_reference_constraints(
    expected_document: Mapping[str, Any],
    observed_document: Mapping[str, Any],
    *,
    target_metric: str,
    protected_metrics: Iterable[str],
) -> dict[str, Any]:
    """Recompute target recovery and every protected constraint separately.

    The full-result equality is reported for diagnostics only.  It is not used
    as a shortcut for protected controls.  Each protected metric is compared
    with the non-metric key columns, and key/cohort inventory is checked as its
    own constraint.
    """

    protected = [str(value) for value in protected_metrics]
    if len(protected) != len(set(protected)) or target_metric in protected:
        return {
            "valid": False,
            "reason": "CONSTRAINT_INVENTORY_INVALID",
            "target_recovered": False,
            "protected_controls_passed": False,
            "checks": [],
        }
    expected_columns = expected_document.get("columns")
    observed_columns = observed_document.get("columns")
    if not isinstance(expected_columns, list) or not isinstance(observed_columns, list):
        return {
            "valid": False,
            "reason": "RESULT_DOCUMENT_INVALID",
            "target_recovered": False,
            "protected_controls_passed": False,
            "checks": [],
        }
    metric_columns = {target_metric, *protected}
    key_columns = [str(value) for value in expected_columns if str(value) not in metric_columns]
    if target_metric not in expected_columns or any(value not in expected_columns for value in protected):
        return {
            "valid": False,
            "reason": "REFERENCE_METRIC_COLUMN_MISSING",
            "target_recovered": False,
            "protected_controls_passed": False,
            "checks": [],
        }

    target_columns = [*key_columns, target_metric]
    expected_target = _document_projection(expected_document, target_columns)
    observed_target = _document_projection(observed_document, target_columns)
    target_recovered = expected_target is not None and observed_target is not None and digest(expected_target) == digest(observed_target)

    checks: list[dict[str, Any]] = []
    expected_keys = _document_projection(expected_document, key_columns)
    observed_keys = _document_projection(observed_document, key_columns)
    key_passed = expected_keys is not None and observed_keys is not None and digest(expected_keys) == digest(observed_keys)
    checks.append({
        "constraint_id": "KEY_COHORT_INVENTORY",
        "columns": key_columns,
        "expected_digest": digest(expected_keys) if expected_keys is not None else None,
        "observed_digest": digest(observed_keys) if observed_keys is not None else None,
        "passed": key_passed,
    })
    for metric in protected:
        columns = [*key_columns, metric]
        expected_projection = _document_projection(expected_document, columns)
        observed_projection = _document_projection(observed_document, columns)
        passed = (
            expected_projection is not None
            and observed_projection is not None
            and digest(expected_projection) == digest(observed_projection)
        )
        checks.append({
            "constraint_id": "PROTECTED_METRIC:" + metric,
            "columns": columns,
            "expected_digest": digest(expected_projection) if expected_projection is not None else None,
            "observed_digest": digest(observed_projection) if observed_projection is not None else None,
            "passed": passed,
        })
    return {
        "valid": True,
        "reason": "CONSTRAINTS_RECOMPUTED",
        "target_recovered": target_recovered,
        "protected_controls_passed": bool(checks) and all(row["passed"] is True for row in checks),
        "checks": checks,
        "full_result_match": digest(dict(expected_document)) == digest(dict(observed_document)),
    }


def verify_engine_receipts(
    receipts: Iterable[Mapping[str, Any]],
    expectations: Iterable[ReceiptExpectation],
    signing_key: bytes,
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    rows = [dict(row) for row in receipts]
    expected = list(expectations)
    result = verify_receipt_graph(rows, expected, signing_key, now=now)
    reasons = list(result["reasons"])
    actions = {str(row.get("action_id")) for row in rows}
    parents_by: dict[str, list[str]] = {}
    for row in rows:
        action = str(row.get("action_id"))
        parents = row.get("parent_action_ids")
        if not isinstance(parents, list) or any(not isinstance(item, str) for item in parents):
            reasons.append(f"{action}:PARENT_ACTION_IDS_INVALID")
            continue
        if len(parents) != len(set(parents)) or action in parents:
            reasons.append(f"{action}:PARENT_GRAPH_INVALID")
        missing = sorted(set(parents) - actions)
        if missing:
            reasons.append(f"{action}:PARENT_ACTION_MISSING:{','.join(missing)}")
        parents_by[action] = parents

    visiting: set[str] = set()
    visited: set[str] = set()

    def visit(action: str) -> None:
        if action in visiting:
            reasons.append("PARENT_GRAPH_CYCLE")
            return
        if action in visited:
            return
        visiting.add(action)
        for parent in parents_by.get(action, []):
            visit(parent)
        visiting.remove(action)
        visited.add(action)

    for action in sorted(actions):
        visit(action)

    # Baseline and every intervention must be executed in one broker-owned,
    # read-only repeatable-read transaction snapshot.  A logical source
    # snapshot digest alone does not prove that the database did not change
    # between separate transactions.
    transaction_ids = {row.get("transaction_snapshot_id") for row in rows}
    transaction_digests = {row.get("transaction_snapshot_digest") for row in rows}
    transaction_scopes = {row.get("transaction_scope") for row in rows}
    if rows:
        if len(transaction_ids) != 1 or not all(isinstance(value, str) and value for value in transaction_ids):
            reasons.append("GRAPH_TRANSACTION_SNAPSHOT_ID_INVALID")
        if len(transaction_digests) != 1 or not all(
            isinstance(value, str) and len(value) == 64 for value in transaction_digests
        ):
            reasons.append("GRAPH_TRANSACTION_SNAPSHOT_DIGEST_INVALID")
        if transaction_scopes != {"SHARED_REPEATABLE_READ_READ_ONLY"}:
            reasons.append("GRAPH_TRANSACTION_SCOPE_INVALID")
        for row in rows:
            expected_transaction_digest = digest({
                "transaction_snapshot_id": row.get("transaction_snapshot_id"),
                "source_snapshot_digest": row.get("snapshot_digest"),
                "run_id": row.get("run_id"),
                "session_id": row.get("session_id"),
                "incident_id": row.get("incident_id"),
            })
            if row.get("transaction_snapshot_digest") != expected_transaction_digest:
                reasons.append(str(row.get("action_id")) + ":TRANSACTION_SNAPSHOT_BINDING_INVALID")
        baseline_actions = {
            str(row.get("action_id")) for row in rows if row.get("role") == "OBSERVED_BASELINE"
        }
        if len(baseline_actions) != 1:
            reasons.append("BASELINE_ACTION_INVENTORY_INVALID")
        elif any(
            row.get("role") != "OBSERVED_BASELINE"
            and not baseline_actions.issubset(set(parents_by.get(str(row.get("action_id")), [])))
            for row in rows
        ):
            reasons.append("ACTION_NOT_BOUND_TO_BASELINE")
    result["reasons"] = sorted(set(reasons))
    result["valid"] = not result["reasons"]
    result["status"] = "VALID" if result["valid"] else "INVALID"
    result["parent_graph_checked"] = True
    result["shared_transaction_snapshot_checked"] = True
    result["transaction_snapshot_id"] = next(iter(transaction_ids), None) if len(transaction_ids) == 1 else None
    return result
