"""Oracle-blind N4 hypothesis-state and cause-set evaluation primitives."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping


VALID_ATOM_STATES = {"SUPPORTED", "REFUTED", "UNRESOLVED", "UNKNOWN"}


@dataclass(frozen=True, order=True)
class CauseAtom:
    family: str
    operator_path: str
    object_id: str

    @property
    def identity(self) -> str:
        return f"{self.family}|{self.operator_path}|{self.object_id}"


@dataclass
class HypothesisState:
    """State accumulated only from public observations and broker proofs."""

    atoms: dict[CauseAtom, str] = field(default_factory=dict)
    receipt_ids: dict[CauseAtom, set[str]] = field(default_factory=dict)
    contradictions: set[CauseAtom] = field(default_factory=set)
    combined_hypotheses: set[frozenset[CauseAtom]] = field(default_factory=set)

    def observe(self, atom: CauseAtom, state: str, receipt_ids: Iterable[str]) -> None:
        if state not in VALID_ATOM_STATES:
            raise ValueError("N4_ATOM_STATE_INVALID")
        receipts = {str(value) for value in receipt_ids if str(value)}
        if state in {"SUPPORTED", "REFUTED"} and not receipts:
            raise ValueError("N4_DECISIVE_ATOM_RECEIPT_REQUIRED")
        previous = self.atoms.get(atom)
        if {previous, state} == {"SUPPORTED", "REFUTED"}:
            self.contradictions.add(atom)
        self.atoms[atom] = state if previous in {None, state, "UNKNOWN", "UNRESOLVED"} else "UNRESOLVED"
        self.receipt_ids.setdefault(atom, set()).update(receipts)

    def register_combined(self, atoms: Iterable[CauseAtom]) -> None:
        value = frozenset(atoms)
        if len(value) < 2:
            raise ValueError("N4_COMBINED_HYPOTHESIS_REQUIRES_MULTIPLE_ATOMS")
        self.combined_hypotheses.add(value)

    def decision(self) -> dict[str, Any]:
        supported = frozenset(atom for atom, state in self.atoms.items() if state == "SUPPORTED")
        unresolved = frozenset(
            atom for atom, state in self.atoms.items() if state in {"UNRESOLVED", "UNKNOWN"}
        )
        if self.contradictions:
            verdict = "ABSTAIN_CONTRADICTORY_EVIDENCE"
        elif not supported:
            verdict = "ABSTAIN_INSUFFICIENT_EVIDENCE"
        elif unresolved or len(supported) > 1 or any(
            hypothesis & supported and hypothesis != supported
            for hypothesis in self.combined_hypotheses
        ):
            verdict = "MULTIPLE_PLAUSIBLE"
        else:
            verdict = "SINGLE_SUPPORTED_NOT_YET_VERIFIED"
        return {
            "verdict": verdict,
            "supported_atoms": sorted(atom.identity for atom in supported),
            "unresolved_atoms": sorted(atom.identity for atom in unresolved),
            "contradictory_atoms": sorted(atom.identity for atom in self.contradictions),
            "combined_hypotheses": sorted(
                sorted(atom.identity for atom in hypothesis)
                for hypothesis in self.combined_hypotheses
            ),
            "can_issue_trusted_verdict": False,
        }


def evaluate_cause_set(
    predicted: Iterable[CauseAtom], reference: Iterable[CauseAtom], *,
    runtime_verdict: str,
) -> dict[str, Any]:
    predicted_set, reference_set = frozenset(predicted), frozenset(reference)
    union = predicted_set | reference_set
    intersection = predicted_set & reference_set
    false_unique = bool(
        len(predicted_set) == 1 and len(reference_set) > 1
        and runtime_verdict not in {"MULTIPLE_PLAUSIBLE", "ABSTAIN_INSUFFICIENT_EVIDENCE"}
    )
    return {
        "exact_cause_set": int(predicted_set == reference_set),
        "partial_cause_set_jaccard": len(intersection) / len(union) if union else 1.0,
        "reference_cause_count": len(reference_set),
        "predicted_cause_count": len(predicted_set),
        "false_unique_confirmation": int(false_unique),
        "correct_ambiguity": int(
            len(reference_set) > 1 and runtime_verdict == "MULTIPLE_PLAUSIBLE"
        ),
    }
