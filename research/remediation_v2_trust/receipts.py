"""Strict, plan-bound execution receipts for the remediation v2 boundary."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
from typing import Any, Iterable, Mapping


def canonical_bytes(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str
    ).encode("ascii")


def digest(value: Any) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def _utc(value: Any) -> datetime:
    if not isinstance(value, str):
        raise ValueError("RECEIPT_TIMESTAMP_INVALID")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("RECEIPT_TIMESTAMP_INVALID") from exc
    if parsed.tzinfo is None:
        raise ValueError("RECEIPT_TIMESTAMP_INVALID")
    return parsed.astimezone(timezone.utc)


@dataclass(frozen=True)
class ReceiptExpectation:
    action_id: str
    plan_id: str
    run_id: str
    session_id: str
    incident_id: str
    candidate_id: str
    contract_digest: str
    schema_digest: str
    cohort_digest: str
    metric_digest: str
    snapshot_digest: str
    template_digest: str
    query_digest: str
    ast_edit_digest: str
    role: str
    result_columns: tuple[str, ...]
    max_result_rows: int = 500
    compiled_plan_commitment_sha256: str | None = None


_BOUND_FIELDS = (
    "plan_id",
    "run_id",
    "session_id",
    "incident_id",
    "candidate_id",
    "contract_digest",
    "schema_digest",
    "cohort_digest",
    "metric_digest",
    "snapshot_digest",
    "template_digest",
    "query_digest",
    "ast_edit_digest",
    "role",
)


def issue_receipt(payload: Mapping[str, Any], signing_key: bytes) -> dict[str, Any]:
    """Issue a deterministic-ID HMAC receipt inside a trusted broker.

    This helper accepts a key explicitly so callers cannot accidentally load a
    repository secret.  The returned HMAC covers the receipt ID and every
    verdict/cost relevant field.
    """

    if not isinstance(signing_key, bytes) or not signing_key:
        raise ValueError("SIGNING_KEY_REQUIRED")
    body = dict(payload)
    if "receipt_id" in body or "hmac_sha256" in body:
        raise ValueError("RECEIPT_SIGNATURE_FIELDS_CALLER_CONTROLLED")
    body["receipt_id"] = "RV2-" + digest(body)[:32].upper()
    body["hmac_sha256"] = hmac.new(signing_key, canonical_bytes(body), hashlib.sha256).hexdigest()
    return body


def _verify_one(
    receipt: Mapping[str, Any], expectation: ReceiptExpectation, signing_key: bytes,
    now: datetime,
) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    value = dict(receipt)
    signature = value.pop("hmac_sha256", None)
    if not isinstance(signature, str) or not hmac.compare_digest(
        signature, hmac.new(signing_key, canonical_bytes(value), hashlib.sha256).hexdigest()
    ):
        reasons.append("RECEIPT_HMAC_INVALID")
    receipt_id = value.get("receipt_id")
    unsigned = {key: item for key, item in value.items() if key != "receipt_id"}
    expected_id = "RV2-" + digest(unsigned)[:32].upper()
    if receipt_id != expected_id:
        reasons.append("RECEIPT_ID_INVALID")
    if value.get("action_id") != expectation.action_id:
        reasons.append("ACTION_ID_MISMATCH")
    for field in _BOUND_FIELDS:
        if value.get(field) != getattr(expectation, field):
            reasons.append(field.upper() + "_MISMATCH")
    if value.get("issuer") != "DATASENTINEL_REMEDIATION_V2_BROKER":
        reasons.append("ISSUER_INVALID")
    if value.get("execution_backend") != "POSTGRESQL":
        reasons.append("BACKEND_INVALID")
    if value.get("execution_status") not in {
        "EXECUTED_SUCCESS", "EXECUTED_FAILURE", "TIMEOUT", "REJECTED_BEFORE_SQL"
    }:
        reasons.append("EXECUTION_STATUS_INVALID")
    if value.get("transaction_read_only") is not True:
        reasons.append("TRANSACTION_NOT_READ_ONLY")
    if str(value.get("transaction_isolation", "")).lower() != "repeatable read":
        reasons.append("TRANSACTION_ISOLATION_INVALID")
    try:
        issued = _utc(value.get("issued_at_utc"))
        expires = _utc(value.get("expires_at_utc"))
        if expires < issued or now < issued or now > expires:
            reasons.append("RECEIPT_EXPIRED_OR_NOT_YET_VALID")
    except ValueError as exc:
        reasons.append(str(exc))
    columns = value.get("result_columns")
    rows = value.get("result_rows")
    if columns != list(expectation.result_columns) or not isinstance(rows, list):
        reasons.append("RESULT_SCHEMA_INVALID")
    else:
        if len(rows) > expectation.max_result_rows or any(
            not isinstance(row, list) or len(row) != len(columns) for row in rows
        ):
            reasons.append("RESULT_ROWS_INVALID")
        if value.get("result_row_count") != len(rows):
            reasons.append("RESULT_ROW_COUNT_INVALID")
        if value.get("result_digest") != digest({"columns": columns, "rows": rows}):
            reasons.append("RESULT_DIGEST_INVALID")
    controls = value.get("control_result_digests")
    if not isinstance(controls, list) or not all(
        isinstance(item, str) and len(item) == 64 for item in controls
    ):
        reasons.append("CONTROL_RESULT_DIGESTS_INVALID")
    for field in ("sql_executions", "result_row_count"):
        item = value.get(field)
        if isinstance(item, bool) or not isinstance(item, int) or item < 0:
            reasons.append(field.upper() + "_INVALID")
    sql_executions = value.get("sql_executions")
    execution_status = value.get("execution_status")
    if execution_status == "REJECTED_BEFORE_SQL" and sql_executions != 0:
        reasons.append("PRE_SQL_REJECTION_COST_INVALID")
    if execution_status in {"EXECUTED_SUCCESS", "EXECUTED_FAILURE", "TIMEOUT"} and (
        not isinstance(sql_executions, int) or isinstance(sql_executions, bool) or sql_executions <= 0
    ):
        reasons.append("EXECUTED_RECEIPT_MUST_COUNT_SQL")
    wall = value.get("wall_ms")
    if isinstance(wall, bool) or not isinstance(wall, (int, float)) or wall < 0:
        reasons.append("WALL_MS_INVALID")
    return not reasons, sorted(set(reasons))


def verify_receipt_graph(
    receipts: Iterable[Mapping[str, Any]],
    expectations: Iterable[ReceiptExpectation],
    signing_key: bytes,
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Verify exact action inventory, HMAC, bindings, result digests and graph."""

    observed = [dict(row) for row in receipts]
    required = list(expectations)
    ids = [row.get("receipt_id") for row in observed]
    action_ids = [row.get("action_id") for row in observed]
    reasons: list[str] = []
    if len(ids) != len(set(ids)):
        reasons.append("DUPLICATE_RECEIPT_ID")
    if len(action_ids) != len(set(action_ids)):
        reasons.append("DUPLICATE_ACTION_RECEIPT")
    required_by = {row.action_id: row for row in required}
    if len(required_by) != len(required):
        reasons.append("DUPLICATE_EXPECTED_ACTION")
    observed_by = {str(row.get("action_id")): row for row in observed}
    if set(observed_by) != set(required_by):
        reasons.append("RECEIPT_ACTION_INVENTORY_MISMATCH")
    verified: list[str] = []
    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    for action_id, expectation in required_by.items():
        row = observed_by.get(action_id)
        if row is None:
            continue
        valid, local = _verify_one(row, expectation, signing_key, current)
        reasons.extend(f"{action_id}:{reason}" for reason in local)
        if valid:
            verified.append(str(row["receipt_id"]))
    if observed:
        # An incident graph may contain actions for several candidate-local
        # interventions.  Each receipt is still checked against its exact
        # candidate expectation above; requiring one candidate for the whole
        # graph would make alternative elimination impossible and encourage a
        # first-safe-candidate decision.  Only incident-level bindings must be
        # common across the complete graph.
        for field in (
            "plan_id", "run_id", "session_id", "incident_id",
            "contract_digest", "schema_digest", "cohort_digest", "metric_digest",
            "snapshot_digest",
        ):
            if len({row.get(field) for row in observed}) != 1:
                reasons.append("GRAPH_" + field.upper() + "_MISMATCH")
    return {
        "status": "VALID" if not reasons else "INVALID",
        "valid": not reasons,
        "verified_receipt_ids": sorted(verified),
        "required_action_ids": sorted(required_by),
        "reasons": sorted(set(reasons)),
    }
