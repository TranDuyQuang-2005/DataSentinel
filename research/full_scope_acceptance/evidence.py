"""Strict receipt registry and HMAC linkage checks for acceptance evidence."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
from typing import Any, Mapping


def canonical_bytes(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        allow_nan=False, default=str,
    ).encode("ascii")


def digest(value: Any) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


@dataclass(frozen=True)
class ReceiptExpectation:
    run_id: str
    incident_handle: str
    snapshot_sha256: str
    plan_id: str
    candidate_id: str
    action_id: str
    role: str
    candidate_identity_sha256: str
    patch_identity_sha256: str | None
    not_before_utc: str | None = None
    not_after_utc: str | None = None
    require_changed_intervention: bool = False


def _parse_utc(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("UTC_OFFSET_REQUIRED")
    return parsed.astimezone(timezone.utc)


def receipt_signature(receipt: Mapping[str, Any], key: bytes) -> str:
    unsigned = dict(receipt)
    unsigned.pop("hmac_sha256", None)
    return hmac.new(key, canonical_bytes(unsigned), hashlib.sha256).hexdigest()


def audit_registered_receipt(
    receipt: Mapping[str, Any],
    *,
    registry: Mapping[str, Mapping[str, Any]],
    expectation: ReceiptExpectation,
    key: bytes,
) -> dict[str, Any]:
    """Validate registry membership, signature, scope and SQL-level proof.

    A caller-supplied ID or boolean is never sufficient: the exact receipt must
    already exist in the broker registry and every verdict-relevant dimension
    must match.  The function returns reason codes rather than raising so an
    audit can retain every adverse row.
    """

    errors: list[str] = []
    receipt_id = str(receipt.get("receipt_id", ""))
    registered = registry.get(receipt_id)
    if not receipt_id or registered is None:
        errors.append("RECEIPT_ID_NOT_IN_REGISTRY")
    elif canonical_bytes(registered) != canonical_bytes(receipt):
        errors.append("RECEIPT_REGISTRY_CONTENT_MISMATCH")

    signature = str(receipt.get("hmac_sha256", ""))
    if not signature or not hmac.compare_digest(signature, receipt_signature(receipt, key)):
        errors.append("RECEIPT_HMAC_INVALID")

    expected = {
        "run_id": expectation.run_id,
        "incident_handle": expectation.incident_handle,
        "snapshot_sha256": expectation.snapshot_sha256,
        "plan_id": expectation.plan_id,
        "candidate_id": expectation.candidate_id,
        "action_id": expectation.action_id,
        "role": expectation.role,
        "candidate_identity_sha256": expectation.candidate_identity_sha256,
        "patch_identity_sha256": expectation.patch_identity_sha256,
    }
    for field, value in expected.items():
        if receipt.get(field) != value:
            errors.append(f"RECEIPT_LINKAGE_MISMATCH:{field}")

    if receipt.get("execution_status") != "EXECUTED_SUCCESS":
        errors.append("EXECUTION_NOT_SUCCESSFUL")
    if receipt.get("transaction_read_only") is not True:
        errors.append("TRANSACTION_NOT_READ_ONLY")

    columns = receipt.get("result_columns")
    rows = receipt.get("result_rows")
    if not isinstance(columns, list) or not isinstance(rows, list):
        errors.append("RESULT_PAYLOAD_INVALID")
    elif receipt.get("result_digest_sha256") != digest({"columns": columns, "rows": rows}):
        errors.append("RESULT_DIGEST_MISMATCH")

    try:
        started = _parse_utc(str(receipt.get("started_at_utc", "")))
        if expectation.not_before_utc and started < _parse_utc(expectation.not_before_utc):
            errors.append("RECEIPT_BEFORE_PLAN_WINDOW")
        if expectation.not_after_utc and started > _parse_utc(expectation.not_after_utc):
            errors.append("RECEIPT_AFTER_PLAN_WINDOW")
    except ValueError:
        errors.append("RECEIPT_TIMESTAMP_INVALID")

    if expectation.require_changed_intervention:
        if receipt.get("intervention_changed") is not True:
            errors.append("INTERVENTION_NOOP_OR_UNPROVEN")
        before = receipt.get("before_result_sha256")
        after = receipt.get("after_result_sha256")
        if not before or not after or before == after:
            errors.append("INTERVENTION_RESULT_UNCHANGED")
        if not expectation.patch_identity_sha256:
            errors.append("PATCH_IDENTITY_REQUIRED")

    return {
        "status": "VALID_SQL_LEVEL_PROOF" if not errors else "INVALID_OR_INSUFFICIENT",
        "receipt_id": receipt_id or None,
        "errors": errors,
    }


def issue_receipt(
    *,
    key: bytes,
    run_id: str,
    incident_handle: str,
    snapshot_sha256: str,
    plan_id: str,
    candidate_id: str,
    action_id: str,
    role: str,
    candidate_identity_sha256: str,
    patch_identity_sha256: str | None,
    result_columns: list[str],
    result_rows: list[list[Any]],
    started_at_utc: str,
    finished_at_utc: str,
    duration_ms: float,
    db_role: str,
    server_version: str,
    intervention_changed: bool = False,
    before_result_sha256: str | None = None,
) -> dict[str, Any]:
    result_digest = digest({"columns": result_columns, "rows": result_rows})
    body: dict[str, Any] = {
        "schema_version": "full-scope-acceptance-receipt-1.0.0",
        "run_id": run_id,
        "incident_handle": incident_handle,
        "snapshot_sha256": snapshot_sha256,
        "plan_id": plan_id,
        "candidate_id": candidate_id,
        "action_id": action_id,
        "role": role,
        "candidate_identity_sha256": candidate_identity_sha256,
        "patch_identity_sha256": patch_identity_sha256,
        "execution_status": "EXECUTED_SUCCESS",
        "transaction_read_only": True,
        "result_columns": result_columns,
        "result_rows": result_rows,
        "result_digest_sha256": result_digest,
        "before_result_sha256": before_result_sha256,
        "after_result_sha256": result_digest,
        "intervention_changed": bool(intervention_changed),
        "started_at_utc": started_at_utc,
        "finished_at_utc": finished_at_utc,
        "duration_ms": round(float(duration_ms), 3),
        "db_role": db_role,
        "server_version": server_version,
    }
    body["receipt_id"] = "FSA-RCPT-" + digest(body)[:24].upper()
    body["hmac_sha256"] = receipt_signature(body, key)
    return body
