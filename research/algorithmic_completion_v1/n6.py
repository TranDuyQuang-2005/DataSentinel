"""Snapshot-bound incremental evidence and safe adaptive investigation."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Iterable

from .identity import CausalIdentity


def _now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True)
class EvidenceKey:
    incident_id: str
    source_id: str
    snapshot_id: str
    candidate_commitment: str
    probe_id: str
    scope: str
    authority_id: str


@dataclass(frozen=True)
class ProbeReceipt:
    key: EvidenceKey
    receipt_id: str
    state: str
    result_commitment: str
    issued_at_utc: datetime
    expires_at_utc: datetime
    actual_sql_attempts: int
    accounting_units: int

    def valid_at(self, now: datetime) -> bool:
        return bool(
            self.receipt_id
            and self.result_commitment
            and self.state in {"SUPPORTED", "REFUTED", "UNKNOWN"}
            and self.issued_at_utc <= now < self.expires_at_utc
            and self.actual_sql_attempts > 0
            and self.accounting_units > 0
        )


class EvidenceCache:
    def __init__(self) -> None:
        self._rows: dict[EvidenceKey, ProbeReceipt] = {}

    def put(self, receipt: ProbeReceipt) -> None:
        if not receipt.valid_at(_now()):
            raise ValueError("N6_RECEIPT_INVALID_OR_STALE")
        existing = self._rows.get(receipt.key)
        if existing is not None and existing.result_commitment != receipt.result_commitment:
            raise ValueError("N6_RECEIPT_CONFLICT")
        self._rows[receipt.key] = receipt

    def get(self, key: EvidenceKey, *, now: datetime | None = None) -> ProbeReceipt | None:
        value = self._rows.get(key)
        return value if value is not None and value.valid_at(now or _now()) else None


@dataclass
class AlternativeState:
    identity: CausalIdentity
    state: str = "UNRESOLVED"
    receipt_ids: set[str] = field(default_factory=set)


class IncrementalInvestigationSession:
    """Controller may request probes, but only canonical verifier can decide."""

    def __init__(
        self,
        *,
        incident_id: str,
        source_id: str,
        snapshot_id: str,
        scope: str,
        authority_id: str,
        candidates: Iterable[CausalIdentity],
        budget_units: int,
        cache: EvidenceCache | None = None,
    ) -> None:
        if budget_units <= 0:
            raise ValueError("N6_SESSION_BUDGET_INVALID")
        self.incident_id = incident_id
        self.source_id = source_id
        self.snapshot_id = snapshot_id
        self.scope = scope
        self.authority_id = authority_id
        self.alternatives = {row.canonical: AlternativeState(row) for row in candidates}
        self.budget_units = budget_units
        self.used_units = 0
        self.cache = cache or EvidenceCache()
        self.receipt_reuse_count = 0
        self.executed_probe_count = 0

    def key(self, identity: CausalIdentity, probe_id: str) -> EvidenceKey:
        return EvidenceKey(
            self.incident_id, self.source_id, self.snapshot_id,
            identity.structural_commitment, probe_id, self.scope, self.authority_id,
        )

    def consume_probe(
        self,
        identity: CausalIdentity,
        probe_id: str,
        *,
        estimated_units: int,
        executor: Callable[[EvidenceKey], ProbeReceipt],
    ) -> ProbeReceipt | None:
        key = self.key(identity, probe_id)
        cached = self.cache.get(key)
        if cached is not None:
            self.receipt_reuse_count += 1
            receipt = cached
        else:
            if self.used_units + estimated_units > self.budget_units:
                return None
            receipt = executor(key)
            if receipt.key != key or receipt.accounting_units != estimated_units:
                raise ValueError("N6_RECEIPT_BINDING_OR_COST_MISMATCH")
            self.cache.put(receipt)
            self.used_units += receipt.accounting_units
            self.executed_probe_count += 1
        alternative = self.alternatives[identity.canonical]
        if alternative.state != receipt.state and alternative.state in {"SUPPORTED", "REFUTED"}:
            alternative.state = "UNRESOLVED"
        else:
            alternative.state = receipt.state
        alternative.receipt_ids.add(receipt.receipt_id)
        return receipt

    def decision(self) -> dict[str, Any]:
        supported = sorted(key for key, value in self.alternatives.items() if value.state == "SUPPORTED")
        unresolved = sorted(key for key, value in self.alternatives.items() if value.state in {"UNKNOWN", "UNRESOLVED"})
        if unresolved:
            action = "CONTINUE_OR_ABSTAIN_BUDGET"
        elif len(supported) == 1:
            action = "REQUEST_CANONICAL_FINAL_VERIFICATION"
        elif len(supported) > 1:
            action = "REQUEST_MULTI_CAUSE_OR_ABSTAIN_UNSUPPORTED"
        else:
            action = "ABSTAIN_NO_SUPPORTED_CAUSE"
        return {
            "action": action,
            "supported_identities": supported,
            "unresolved_identities": unresolved,
            "budget_units": self.budget_units,
            "used_units": self.used_units,
            "receipt_reuse_count": self.receipt_reuse_count,
            "executed_probe_count": self.executed_probe_count,
            "can_issue_verified_in_scope": False,
        }
