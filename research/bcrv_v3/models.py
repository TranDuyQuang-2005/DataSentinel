"""Typed plans, receipts and decisions for the Batch 08 boundary."""
from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True)
class ActionSpec:
    action_id: str
    role: str
    template_sha256: str
    mandatory: bool = True
    patch_sha256: str | None = None


@dataclass(frozen=True)
class ReceiptPlan:
    plan_id: str
    version: str
    incident_handle: str
    candidate_id: str
    scope: str
    key_columns: tuple[str, ...]
    target_metrics: tuple[str, ...]
    metric_columns: tuple[str, ...]
    actions: tuple[ActionSpec, ...]
    untested_plausible_candidates: tuple[str, ...]
    max_round_trips: int
    max_wall_ms: int

    def public_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ExecutionReceiptV3:
    receipt_id: str
    schema_version: str
    plan_id: str
    run_id: str
    incident_handle: str
    candidate_id: str
    action_id: str
    role: str
    mandatory: bool
    issuer: str
    execution_backend: str
    execution_path: str
    template_sha256: str
    patch_sha256: str | None
    snapshot_sha256: str
    snapshot_token_sha256: str
    execution_status: str
    sqlstate: str | None
    error_class: str | None
    result_columns: tuple[str, ...]
    result_rows: tuple[tuple[Any, ...], ...]
    result_digest_sha256: str | None
    started_at_utc: str
    finished_at_utc: str
    duration_ms: float
    physical_round_trips: int
    db_role: str
    server_version: str
    transaction_isolation: str
    transaction_read_only: bool
    signature_sha256: str

    def public_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class VerificationDecisionV3:
    policy_version: str
    verdict: str
    target_recovered: bool
    target_was_discrepant: bool
    all_independent_constraints_passed: bool
    mandatory_receipts_complete: bool
    ambiguity_resolved: bool
    target_only_harmful_verdict: str
    noop_control_verdict: str
    reasons: tuple[str, ...]
    receipt_ids: tuple[str, ...]

    def public_dict(self) -> dict[str, Any]:
        return asdict(self)
