"""Typed contracts, plans, evidence assessments and receipts for Batch 09."""
from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
from typing import Any


@dataclass(frozen=True)
class MetricSpec:
    metric_id: str
    value_type: str
    nullable: bool = False
    null_semantics: str = "FORBIDDEN"
    nonnegative: bool = True


@dataclass(frozen=True)
class CandidateAssessment:
    candidate_id: str
    status: str
    evidence_ids: tuple[str, ...]
    reason: str


@dataclass(frozen=True)
class EvidenceProof:
    """Broker-built, plan-bound proof for one alternative assessment."""

    evidence_id: str
    candidate_id: str
    proof_type: str
    artifact_sha256: str
    contract_sha256: str
    required_action_ids: tuple[str, ...]
    source_ledger_sha256: str | None = None
    observed_inventory_sha256: str | None = None
    source_receipt_ids: tuple[str, ...] = ()
    source_plan_id: str | None = None
    source_snapshot_sha256: str | None = None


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
    expected_key_universe: tuple[tuple[Any, ...], ...]
    target_metrics: tuple[str, ...]
    metric_specs: tuple[MetricSpec, ...]
    actions: tuple[ActionSpec, ...]
    candidate_assessments: tuple[CandidateAssessment, ...]
    intervention_scope_status: str
    max_sql_executions: int
    max_wall_ms: int
    max_result_rows: int
    candidate_inventory: tuple[str, ...] = ()
    evidence_inventory: tuple[EvidenceProof, ...] = ()
    empty_scope_policy: str = "FORBIDDEN"
    evidence_ttl_seconds: int = 300

    @property
    def metric_columns(self) -> tuple[str, ...]:
        return tuple(row.metric_id for row in self.metric_specs)

    def public_dict(self) -> dict[str, Any]:
        return asdict(self)


def plan_identity(plan: ReceiptPlan) -> str:
    """Return a deterministic identity over every verdict-relevant plan field."""

    value = asdict(plan)
    value.pop("plan_id", None)
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode()
    return "PLAN4-" + hashlib.sha256(payload).hexdigest()[:24].upper()


@dataclass(frozen=True)
class ExecutionReceiptV4:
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
    sql_executions: int
    db_role: str
    server_version: str
    transaction_isolation: str
    transaction_read_only: bool
    signature_sha256: str

    def public_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class VerificationDecisionV4:
    policy_version: str
    verdict: str
    target_recovered: bool
    target_was_discrepant: bool
    any_contract_discrepancy: bool
    contract_check_complete: bool
    all_independent_constraints_passed: bool
    mandatory_receipts_complete: bool
    ambiguity_resolved: bool
    intervention_exactly_scoped: bool
    target_only_harmful_verdict: str
    noop_control_verdict: str
    reasons: tuple[str, ...]
    receipt_ids: tuple[str, ...]

    def public_dict(self) -> dict[str, Any]:
        return asdict(self)
