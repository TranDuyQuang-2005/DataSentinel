"""Fail-closed N6 scheduler state for exposed development experiments.

The controller preserves independent cause atoms.  It may schedule registered
read-only probes and request canonical verification, but it cannot issue a
causal verdict.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable


POLICIES = ("FIXED_ORDER", "CHEAPEST_FIRST", "STRONG_GREEDY", "ADAPTIVE")
CAUSES = ("F01", "F02")


@dataclass(frozen=True)
class ProbeEvidence:
    probe_id: str
    atom: str
    state: str
    evidence_ids: tuple[str, ...]
    actual_sql: int
    cost_units: float

    def __post_init__(self) -> None:
        if self.atom not in CAUSES:
            raise ValueError("N6_UNKNOWN_CAUSE_ATOM")
        if self.state not in {"SUPPORTED", "REFUTED", "UNKNOWN"}:
            raise ValueError("N6_EVIDENCE_STATE_INVALID")
        if self.state != "UNKNOWN" and not self.evidence_ids:
            raise ValueError("N6_DECISIVE_EVIDENCE_ID_REQUIRED")
        if self.actual_sql <= 0 or self.cost_units <= 0:
            raise ValueError("N6_ACTUAL_COST_MUST_BE_POSITIVE")


@dataclass
class AdaptiveState:
    """Independent atom state; one supported cause never refutes another."""

    atoms: dict[str, str] = field(default_factory=lambda: {cause: "UNRESOLVED" for cause in CAUSES})
    contradictions: set[str] = field(default_factory=set)
    observations: list[ProbeEvidence] = field(default_factory=list)

    def seed(self, atom: str, state: str, evidence_id: str) -> None:
        if atom not in CAUSES or state not in {"SUPPORTED", "REFUTED", "UNKNOWN"}:
            raise ValueError("N6_SEED_INVALID")
        if state != "UNKNOWN" and not evidence_id:
            raise ValueError("N6_SEED_EVIDENCE_REQUIRED")
        self._merge(atom, state)

    def observe(self, evidence: ProbeEvidence) -> None:
        if any(row.probe_id == evidence.probe_id for row in self.observations):
            raise ValueError("N6_REPEATED_PROBE_FORBIDDEN")
        self.observations.append(evidence)
        self._merge(evidence.atom, evidence.state)

    def _merge(self, atom: str, state: str) -> None:
        previous = self.atoms[atom]
        if {previous, state} == {"SUPPORTED", "REFUTED"}:
            self.contradictions.add(atom)
            self.atoms[atom] = "UNRESOLVED"
        elif state == "UNKNOWN":
            if previous == "UNRESOLVED":
                self.atoms[atom] = "UNKNOWN"
        elif previous in {"UNRESOLVED", "UNKNOWN", state}:
            self.atoms[atom] = state

    def controller_decision(self) -> dict[str, Any]:
        supported = sorted(atom for atom, state in self.atoms.items() if state == "SUPPORTED")
        unresolved = sorted(atom for atom, state in self.atoms.items() if state in {"UNRESOLVED", "UNKNOWN"})
        if self.contradictions:
            action = "ABSTAIN_CONTRADICTORY_EVIDENCE"
        elif len(supported) > 1:
            action = "ABSTAIN_CONCURRENT_CAUSES_UNSUPPORTED"
        elif unresolved:
            action = "ABSTAIN_INSUFFICIENT_ALTERNATIVE_RESOLUTION"
        elif len(supported) == 1:
            action = "REQUEST_CANONICAL_VERIFICATION"
        else:
            action = "ABSTAIN_NO_SUPPORTED_CAUSE"
        return {
            "action": action,
            "supported_atoms": supported,
            "unresolved_atoms": unresolved,
            "contradictory_atoms": sorted(self.contradictions),
            "can_issue_causal_verdict": False,
        }


def probe_order(policy: str, *, observed: Iterable[ProbeEvidence] = ()) -> tuple[str, ...]:
    """Return a deterministic legal order without using evaluator labels."""

    if policy not in POLICIES:
        raise ValueError("N6_POLICY_UNKNOWN")
    prior = tuple(observed)
    if policy == "FIXED_ORDER":
        return ("P_MULTIPLICITY", "P_KEY_COVERAGE")
    if policy == "CHEAPEST_FIRST":
        return ("P_MULTIPLICITY", "P_KEY_COVERAGE")
    if policy == "STRONG_GREEDY":
        return ("P_KEY_COVERAGE", "P_MULTIPLICITY")
    # Adaptive may change the second step's priority, but it must retain the
    # alternative-resolution probe.  A first support is never a stop signal.
    if prior and prior[0].atom == "F01" and prior[0].state == "SUPPORTED":
        return ("P_KEY_COVERAGE",)
    return ("P_MULTIPLICITY", "P_KEY_COVERAGE")


def candidate_order(candidate_rows: Iterable[dict[str, Any]], state: AdaptiveState) -> list[str]:
    """Rank supported atoms first while preserving an exact full permutation."""

    rows = list(candidate_rows)
    priority = {atom: index for index, atom in enumerate(state.controller_decision()["supported_atoms"])}
    ordered = sorted(
        rows,
        key=lambda row: (
            0 if str(row.get("family")) in priority else 1,
            priority.get(str(row.get("family")), 999),
            str(row.get("candidate_id")),
        ),
    )
    return [str(row["candidate_id"]) for row in ordered]


def score_case(
    *, reference_causes: set[str] | None, state: AdaptiveState,
    canonical_verdict: str, canonical_family: str | None,
) -> dict[str, int]:
    """Legacy family-level evaluator kept for historical artifact replay.

    New evaluations must use
    :func:`research.algorithmic_completion_v1.identity.score_verification`
    because this legacy record has no operator/object identity.  The legacy
    path still must count every wrong-family or wrong-set verified claim as a
    false verification; the previous implementation counted only claims on
    non-identifiable incidents.
    """

    supported = set(state.controller_decision()["supported_atoms"])
    identifiable = reference_causes is not None
    exact_verified = bool(
        identifiable and len(reference_causes) == 1
        and canonical_verdict == "VERIFIED_IN_SCOPE"
        and canonical_family in reference_causes
    )
    false_verification = bool(
        canonical_verdict == "VERIFIED_IN_SCOPE"
        and (
            not identifiable
            or len(reference_causes) != 1
            or canonical_family not in reference_causes
        )
    )
    false_unique = bool(
        identifiable and len(reference_causes) > 1 and len(supported) == 1
        and state.controller_decision()["action"] == "REQUEST_CANONICAL_VERIFICATION"
    )
    abstained = canonical_verdict != "VERIFIED_IN_SCOPE"
    return {
        "exact_verified_correct": int(exact_verified),
        "false_verification": int(false_verification),
        "false_unique_confirmation": int(false_unique),
        "correct_abstention": int(not identifiable and abstained),
        "false_abstention": int(identifiable and len(reference_causes) == 1 and abstained),
    }
