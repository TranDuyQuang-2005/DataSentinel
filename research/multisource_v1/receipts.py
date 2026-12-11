"""Backend-portable receipt validation for the canonical Phase 06 broker."""

from __future__ import annotations

from dataclasses import asdict
from datetime import datetime, timezone
import hashlib
import hmac
from typing import Any, Iterable, Mapping

from research.remediation_v2_trust.receipts import (
    ReceiptExpectation,
    canonical_bytes,
    digest,
)


_BOUND = (
    "action_id", "plan_id", "run_id", "session_id", "incident_id",
    "candidate_id", "contract_digest", "schema_digest", "cohort_digest",
    "metric_digest", "snapshot_digest", "template_digest", "query_digest",
    "ast_edit_digest", "role",
)


def _utc(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return None if parsed.tzinfo is None else parsed.astimezone(timezone.utc)


def verify_multisource_receipt_graph(
    receipts: Iterable[Mapping[str, Any]],
    expectations: Iterable[ReceiptExpectation],
    signing_key: bytes,
    *,
    source_backend: str,
    execution_backend: str,
    adapter_version: str,
    sql_dialect: str,
) -> dict[str, Any]:
    rows = [dict(row) for row in receipts]
    required = list(expectations)
    expected_by = {row.action_id: row for row in required}
    observed_by = {str(row.get("action_id")): row for row in rows}
    reasons: list[str] = []
    verified: list[str] = []
    if len(expected_by) != len(required):
        reasons.append("DUPLICATE_EXPECTED_ACTION")
    if len(observed_by) != len(rows):
        reasons.append("DUPLICATE_ACTION_RECEIPT")
    if set(expected_by) != set(observed_by):
        reasons.append("RECEIPT_ACTION_INVENTORY_MISMATCH")
    if len({row.get("receipt_id") for row in rows}) != len(rows):
        reasons.append("DUPLICATE_RECEIPT_ID")

    now = datetime.now(timezone.utc)
    for action_id, expectation in expected_by.items():
        row = observed_by.get(action_id)
        if row is None:
            continue
        local: list[str] = []
        value = dict(row)
        signature = value.pop("hmac_sha256", None)
        if not isinstance(signature, str) or not hmac.compare_digest(
            signature,
            hmac.new(signing_key, canonical_bytes(value), hashlib.sha256).hexdigest(),
        ):
            local.append("RECEIPT_HMAC_INVALID")
        receipt_id = value.get("receipt_id")
        unsigned = {key: item for key, item in value.items() if key != "receipt_id"}
        if receipt_id != "RV2-" + digest(unsigned)[:32].upper():
            local.append("RECEIPT_ID_INVALID")
        expected_values = asdict(expectation)
        for field in _BOUND:
            if value.get(field) != expected_values[field]:
                local.append(field.upper() + "_MISMATCH")
        if value.get("issuer") != "DATASENTINEL_MULTISOURCE_BCRV_BROKER":
            local.append("ISSUER_INVALID")
        if value.get("source_backend") != source_backend:
            local.append("SOURCE_BACKEND_INVALID")
        if value.get("execution_backend") != execution_backend:
            local.append("EXECUTION_BACKEND_INVALID")
        if value.get("adapter_version") != adapter_version:
            local.append("ADAPTER_VERSION_INVALID")
        if value.get("sql_dialect") != sql_dialect:
            local.append("SQL_DIALECT_INVALID")
        if not isinstance(value.get("compiled_plan_commitment_sha256"), str) or len(value["compiled_plan_commitment_sha256"]) != 64:
            local.append("COMPILED_PLAN_COMMITMENT_INVALID")
        elif expectation.compiled_plan_commitment_sha256 is None:
            local.append("EXPECTED_COMPILED_PLAN_COMMITMENT_MISSING")
        elif value.get("compiled_plan_commitment_sha256") != expectation.compiled_plan_commitment_sha256:
            local.append("COMPILED_PLAN_COMMITMENT_MISMATCH")
        if value.get("transaction_read_only") is not True:
            local.append("TRANSACTION_NOT_READ_ONLY")
        if value.get("source_write_attempts") != 0:
            local.append("SOURCE_WRITE_ATTEMPT")
        if value.get("execution_status") not in {"EXECUTED_SUCCESS", "EXECUTED_FAILURE", "TIMEOUT", "REJECTED_BEFORE_SQL"}:
            local.append("EXECUTION_STATUS_INVALID")
        issued, expires = _utc(value.get("issued_at_utc")), _utc(value.get("expires_at_utc"))
        if issued is None or expires is None or expires < issued or now < issued or now > expires:
            local.append("RECEIPT_TIME_INVALID")
        columns, result_rows = value.get("result_columns"), value.get("result_rows")
        if columns != list(expectation.result_columns) or not isinstance(result_rows, list):
            local.append("RESULT_SCHEMA_INVALID")
        else:
            if len(result_rows) > expectation.max_result_rows or any(
                not isinstance(item, list) or len(item) != len(columns) for item in result_rows
            ):
                local.append("RESULT_ROWS_INVALID")
            if value.get("result_row_count") != len(result_rows):
                local.append("RESULT_ROW_COUNT_INVALID")
            if value.get("result_digest") != digest({"columns": columns, "rows": result_rows}):
                local.append("RESULT_DIGEST_INVALID")
        if value.get("sql_executions") != 1 or not isinstance(value.get("wall_ms"), (int, float)):
            local.append("RESOURCE_ACCOUNTING_INVALID")
        reasons.extend(action_id + ":" + item for item in local)
        if not local:
            verified.append(str(receipt_id))

    incident_fields = (
        "plan_id", "run_id", "session_id", "incident_id", "contract_digest",
        "schema_digest", "cohort_digest", "metric_digest", "snapshot_digest",
        "transaction_snapshot_id", "transaction_snapshot_digest",
    )
    for field in incident_fields:
        if rows and len({row.get(field) for row in rows}) != 1:
            reasons.append("GRAPH_" + field.upper() + "_MISMATCH")
    extraction_fields = (
        "extraction_policy_id", "extraction_plan_sha256", "extracted_data_sha256",
        "closure_certificate_sha256", "closure_complete", "verification_scope",
    )
    for field in extraction_fields:
        if rows and len({str(row.get(field)) for row in rows}) != 1:
            reasons.append("GRAPH_" + field.upper() + "_MISMATCH")
    for row in rows:
        policy = row.get("extraction_policy_id")
        if policy is None:
            # Historical Phase 06 receipts predate the versioned extraction
            # binding. They remain valid under their original schema.
            continue
        if policy == "S0_FULL_SCOPE":
            if row.get("verification_scope") != "FULL_ELIGIBLE_SCOPE":
                reasons.append(str(row.get("action_id")) + ":FULL_SCOPE_BINDING_INVALID")
        else:
            for field in (
                "extraction_plan_sha256", "extracted_data_sha256",
                "closure_certificate_sha256",
            ):
                if not isinstance(row.get(field), str) or len(str(row.get(field))) != 64:
                    reasons.append(str(row.get("action_id")) + ":" + field.upper() + "_INVALID")
            if row.get("closure_complete") is not True:
                reasons.append(str(row.get("action_id")) + ":CLOSURE_INCOMPLETE")
            resource = row.get("extraction_resource")
            if not isinstance(resource, Mapping) or any(
                not isinstance(resource.get(name), int) or int(resource[name]) < 0
                for name in ("source_rows_read", "rows_materialized", "extracted_bytes", "sql_attempts")
            ):
                reasons.append(str(row.get("action_id")) + ":EXTRACTION_RESOURCE_INVALID")
    actions = {str(row.get("action_id")) for row in rows}
    baselines = {str(row.get("action_id")) for row in rows if row.get("role") == "OBSERVED_BASELINE"}
    if len(baselines) != 1:
        reasons.append("BASELINE_ACTION_INVENTORY_INVALID")
    parents_by: dict[str, list[str]] = {}
    for row in rows:
        action = str(row.get("action_id"))
        parents = row.get("parent_action_ids")
        if not isinstance(parents, list) or len(parents) != len(set(parents)) or action in parents:
            reasons.append(action + ":PARENT_GRAPH_INVALID")
            parents = []
        if set(parents) - actions:
            reasons.append(action + ":PARENT_ACTION_MISSING")
        parents_by[action] = list(parents)
        expected_transaction = digest({
            "transaction_snapshot_id": row.get("transaction_snapshot_id"),
            "source_snapshot_digest": row.get("snapshot_digest"),
            "run_id": row.get("run_id"),
            "session_id": row.get("session_id"),
            "incident_id": row.get("incident_id"),
        })
        if row.get("transaction_snapshot_digest") != expected_transaction:
            reasons.append(action + ":TRANSACTION_SNAPSHOT_BINDING_INVALID")
    if len(baselines) == 1:
        baseline = next(iter(baselines))
        for row in rows:
            if row.get("role") != "OBSERVED_BASELINE" and baseline not in parents_by.get(str(row.get("action_id")), []):
                reasons.append(str(row.get("action_id")) + ":ACTION_NOT_BOUND_TO_BASELINE")

    reasons = sorted(set(reasons))
    return {
        "status": "VALID" if not reasons else "INVALID",
        "valid": not reasons,
        "verified_receipt_ids": sorted(verified),
        "required_action_ids": sorted(expected_by),
        "reasons": reasons,
        "parent_graph_checked": True,
        "shared_transaction_snapshot_checked": True,
        "transaction_snapshot_id": rows[0].get("transaction_snapshot_id") if rows else None,
        "source_backend": source_backend,
        "execution_backend": execution_backend,
        "extraction_binding_checked": True,
        "verification_scope": rows[0].get("verification_scope") if rows else None,
    }
