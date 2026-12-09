"""Oracle-blind bounded multi-cause hypothesis and intervention compilation."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import itertools
import json
from typing import Any, Iterable, Mapping

from .identity import CausalIdentity, identity_set_commitment


STATES = {"SUPPORTED", "REFUTED", "UNKNOWN", "UNRESOLVED"}


@dataclass(frozen=True)
class RuntimeCandidate:
    candidate_id: str
    identity: CausalIdentity
    state: str
    evidence_ids: tuple[str, ...]
    intervention_kind: str
    intervention_payload: Mapping[str, Any]
    dependency_tokens: tuple[str, ...]

    def __post_init__(self) -> None:
        if not self.candidate_id or self.state not in STATES:
            raise ValueError("N4_RUNTIME_CANDIDATE_INVALID")
        if self.state in {"SUPPORTED", "REFUTED"} and not self.evidence_ids:
            raise ValueError("N4_DECISIVE_EVIDENCE_REQUIRED")


def _compatible(rows: tuple[RuntimeCandidate, ...]) -> bool:
    ids = [row.candidate_id for row in rows]
    if len(ids) != len(set(ids)):
        return False
    payloads = [dict(row.intervention_payload) for row in rows]
    writes: dict[tuple[str, str], Any] = {}
    for row, payload in zip(rows, payloads):
        for key, value in payload.get("writes", {}).items():
            token = (str(payload.get("object_id", row.identity.object_id)), str(key))
            if token in writes and writes[token] != value:
                return False
            writes[token] = value
    return True


class HypothesisGenerator:
    """Bounded search over public runtime candidates; no reference input exists."""

    def __init__(self, *, maximum_size: int = 2, search_budget: int = 64, beam_width: int = 32) -> None:
        if maximum_size < 1 or search_budget < 1 or beam_width < 1:
            raise ValueError("N4_SEARCH_LIMIT_INVALID")
        self.maximum_size = maximum_size
        self.search_budget = search_budget
        self.beam_width = beam_width

    def generate(self, candidates: Iterable[RuntimeCandidate]) -> dict[str, Any]:
        rows = sorted(candidates, key=lambda row: row.candidate_id)
        decisive = [row for row in rows if row.state == "SUPPORTED"]
        unresolved = [row for row in rows if row.state in {"UNKNOWN", "UNRESOLVED"}]
        hypotheses: list[tuple[RuntimeCandidate, ...]] = []
        considered = 0
        for size in range(1, min(self.maximum_size, len(decisive)) + 1):
            for value in itertools.combinations(decisive, size):
                considered += 1
                if considered > self.search_budget:
                    break
                if _compatible(value):
                    hypotheses.append(value)
            if considered > self.search_budget:
                break
        hypotheses = hypotheses[: self.beam_width]
        records = [{
            "candidate_ids": [row.candidate_id for row in value],
            "identity_commitment_sha256": identity_set_commitment(row.identity for row in value),
            "size": len(value),
            "combined": len(value) > 1,
        } for value in hypotheses]
        output = {
            "hypotheses": records,
            "supported_candidate_ids": [row.candidate_id for row in decisive],
            "unresolved_candidate_ids": [row.candidate_id for row in unresolved],
            "search": {
                "maximum_hypothesis_size": self.maximum_size,
                "search_budget": self.search_budget,
                "beam_width": self.beam_width,
                "combinations_considered": considered,
                "complete_over_registered_bounds": considered <= self.search_budget,
                "globally_exhaustive": False,
            },
            "unknown_hypothesis_retained": bool(unresolved),
            "reference_input_accepted": False,
        }
        output["runtime_output_commitment_sha256"] = sha256(json.dumps(
            output, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        ).encode("ascii")).hexdigest()
        return output


@dataclass(frozen=True)
class CompiledIntervention:
    supported: bool
    ordered_candidate_ids: tuple[str, ...]
    operations: tuple[dict[str, Any], ...]
    reason: str | None
    proper_subset_required: bool


class CombinedInterventionCompiler:
    """Compile only explicitly supported, non-conflicting local operations."""

    order = {"DELETE_DUPLICATE_ROWS": 10, "INSERT_MISSING_ROWS": 20}

    def compile(self, candidates: Iterable[RuntimeCandidate]) -> CompiledIntervention:
        rows = tuple(candidates)
        if len(rows) < 2:
            return CompiledIntervention(False, tuple(row.candidate_id for row in rows), (), "COMBINED_SET_REQUIRES_TWO_OR_MORE", False)
        if not _compatible(rows):
            return CompiledIntervention(False, tuple(row.candidate_id for row in rows), (), "CONFLICTING_INTERVENTIONS", True)
        if any(row.intervention_kind not in self.order for row in rows):
            return CompiledIntervention(False, tuple(row.candidate_id for row in rows), (), "UNSUPPORTED_INTERVENTION_KIND", True)
        objects = {row.identity.object_id for row in rows}
        if len(objects) != 1:
            return CompiledIntervention(False, tuple(row.candidate_id for row in rows), (), "CROSS_OBJECT_COMPOSITION_NOT_SUPPORTED", True)
        ordered = tuple(sorted(rows, key=lambda row: (self.order[row.intervention_kind], row.candidate_id)))
        operations = tuple({
            "candidate_id": row.candidate_id,
            "kind": row.intervention_kind,
            "object_id": row.identity.object_id,
            "payload": dict(row.intervention_payload),
            "read_only_source": True,
            "disposable_replay_only": True,
        } for row in ordered)
        return CompiledIntervention(True, tuple(row.candidate_id for row in ordered), operations, None, True)
