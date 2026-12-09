"""Immutable plan/evidence binding for BCRV v5.

The types in this module contain public identifiers and digests only.  They do
not load a ledger registry, a private world or an evaluator.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
import hashlib
import json
from typing import Any, Mapping


PLAN_SCHEMA_VERSION = "5.0.0"


class PlanBindingError(ValueError):
    """Raised when a plan or receipt is not exactly bound."""


@dataclass(frozen=True)
class ActionBindingV5:
    action_id: str
    role: str
    template_identity_sha256: str
    read_only: bool
    patch_identity_sha256: str | None = None


@dataclass(frozen=True)
class EvidenceBindingV5:
    artifact_identity_sha256: str
    contract_identity_sha256: str
    source_snapshot_sha256: str
    ledger_registry_provenance_sha256: str
    operator_paths: tuple[str, ...]
    relation_roles: tuple[str, ...]
    schema_names: tuple[str, ...]
    cohorts: tuple[str, ...]
    metric_ids: tuple[str, ...]
    action_ids: tuple[str, ...]
    session_id: str
    issued_at_utc: str
    expires_at_utc: str


@dataclass(frozen=True)
class BoundPlanV5:
    plan_id: str
    schema_version: str
    incident_handle: str
    candidate_id: str
    scope: str
    evidence: EvidenceBindingV5
    actions: tuple[ActionBindingV5, ...]
    max_sql_executions: int
    max_wall_ms: int
    max_result_rows: int

    def public_dict(self) -> dict[str, Any]:
        return asdict(self)


def _canonical_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def _digest_is_valid(value: str) -> bool:
    if not isinstance(value, str) or len(value) != 64:
        return False
    try:
        int(value, 16)
    except ValueError:
        return False
    return True


def _parse_utc(value: str) -> datetime:
    if not isinstance(value, str):
        raise PlanBindingError("INVALID_UTC_TIMESTAMP")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise PlanBindingError("INVALID_UTC_TIMESTAMP") from exc
    if parsed.tzinfo is None:
        raise PlanBindingError("UTC_OFFSET_REQUIRED")
    return parsed.astimezone(timezone.utc)


def plan_identity(plan: BoundPlanV5) -> str:
    value = asdict(plan)
    value.pop("plan_id", None)
    digest = hashlib.sha256(_canonical_bytes(value)).hexdigest()[:32].upper()
    return f"PLAN5-{digest}"


def _validate_plan_fields(plan: BoundPlanV5) -> None:
    if plan.schema_version != PLAN_SCHEMA_VERSION:
        raise PlanBindingError("UNSUPPORTED_PLAN_SCHEMA")
    if not plan.incident_handle or not plan.candidate_id or not plan.scope:
        raise PlanBindingError("MISSING_PLAN_SUBJECT")
    if min(plan.max_sql_executions, plan.max_wall_ms, plan.max_result_rows) <= 0:
        raise PlanBindingError("INVALID_RESOURCE_LIMIT")
    evidence = plan.evidence
    for value in (
        evidence.artifact_identity_sha256,
        evidence.contract_identity_sha256,
        evidence.source_snapshot_sha256,
        evidence.ledger_registry_provenance_sha256,
    ):
        if not _digest_is_valid(value):
            raise PlanBindingError("INVALID_EVIDENCE_DIGEST")
    if not all((evidence.operator_paths, evidence.relation_roles, evidence.schema_names,
                evidence.cohorts, evidence.metric_ids, evidence.action_ids, evidence.session_id)):
        raise PlanBindingError("INCOMPLETE_EVIDENCE_BINDING")
    if len(set(evidence.action_ids)) != len(evidence.action_ids):
        raise PlanBindingError("DUPLICATE_ACTION_ID")
    if tuple(row.action_id for row in plan.actions) != evidence.action_ids:
        raise PlanBindingError("ACTION_INVENTORY_MISMATCH")
    if any(not row.read_only for row in plan.actions):
        raise PlanBindingError("NON_READ_ONLY_ACTION")
    if any(not _digest_is_valid(row.template_identity_sha256) for row in plan.actions):
        raise PlanBindingError("INVALID_ACTION_TEMPLATE_DIGEST")
    issued = _parse_utc(evidence.issued_at_utc)
    expires = _parse_utc(evidence.expires_at_utc)
    if expires <= issued:
        raise PlanBindingError("INVALID_EVIDENCE_TTL")


def seal_plan(plan: BoundPlanV5) -> BoundPlanV5:
    """Validate and assign the deterministic plan identity."""

    candidate = replace(plan, plan_id="")
    _validate_plan_fields(candidate)
    return replace(candidate, plan_id=plan_identity(candidate))


def validate_receipt_binding(
    plan: BoundPlanV5,
    receipt: Mapping[str, Any],
    *,
    now: datetime | None = None,
    future_skew_seconds: int = 5,
) -> None:
    """Fail closed unless one receipt matches every immutable plan dimension."""

    _validate_plan_fields(plan)
    if plan.plan_id != plan_identity(replace(plan, plan_id="")):
        raise PlanBindingError("PLAN_IDENTITY_MISMATCH")
    if not isinstance(receipt, Mapping):
        raise PlanBindingError("RECEIPT_MUST_BE_MAPPING")
    evidence = plan.evidence
    expected = {
        "schema_version": PLAN_SCHEMA_VERSION,
        "plan_id": plan.plan_id,
        "incident_handle": plan.incident_handle,
        "candidate_id": plan.candidate_id,
        "session_id": evidence.session_id,
        "artifact_identity_sha256": evidence.artifact_identity_sha256,
        "contract_identity_sha256": evidence.contract_identity_sha256,
        "source_snapshot_sha256": evidence.source_snapshot_sha256,
        "ledger_registry_provenance_sha256": evidence.ledger_registry_provenance_sha256,
        "operator_paths": list(evidence.operator_paths),
        "relation_roles": list(evidence.relation_roles),
        "schema_names": list(evidence.schema_names),
        "cohorts": list(evidence.cohorts),
        "metric_ids": list(evidence.metric_ids),
        "action_ids": list(evidence.action_ids),
    }
    for key, value in expected.items():
        if receipt.get(key) != value:
            raise PlanBindingError(f"RECEIPT_BINDING_MISMATCH:{key}")

    action_id = receipt.get("action_id")
    actions = {row.action_id: row for row in plan.actions}
    action = actions.get(str(action_id))
    if action is None:
        raise PlanBindingError("UNREGISTERED_ACTION")
    if (
        receipt.get("role") != action.role
        or receipt.get("template_identity_sha256") != action.template_identity_sha256
        or receipt.get("patch_identity_sha256") != action.patch_identity_sha256
        or receipt.get("transaction_read_only") is not True
    ):
        raise PlanBindingError("ACTION_BINDING_MISMATCH")

    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    issued = _parse_utc(evidence.issued_at_utc)
    expires = _parse_utc(evidence.expires_at_utc)
    receipt_started = _parse_utc(str(receipt.get("started_at_utc", "")))
    if current.timestamp() + future_skew_seconds < issued.timestamp():
        raise PlanBindingError("PLAN_NOT_YET_VALID")
    if current > expires:
        raise PlanBindingError("PLAN_EVIDENCE_EXPIRED")
    if receipt_started < issued or receipt_started > expires:
        raise PlanBindingError("RECEIPT_OUTSIDE_PLAN_TTL")
