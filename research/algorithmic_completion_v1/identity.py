"""Exact causal identity and evaluator-only safety accounting.

Family equality is deliberately insufficient.  A verified claim is scored on
the complete canonical identity or cause set and on the authority/proof state.
"""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
from typing import Any, Iterable, Mapping


REFERENCE_CLASSES = {
    "IDENTIFIABLE_SINGLE",
    "IDENTIFIABLE_MULTI",
    "AMBIGUOUS_MULTIPLE_PLAUSIBLE",
    "CLEAN_OR_VALID_EXCEPTION",
    "INSUFFICIENT_EVIDENCE",
    "INELIGIBLE_REFERENCE",
}


def _text(value: Any) -> str:
    return "" if value is None else str(value).strip()


@dataclass(frozen=True, order=True)
class CausalIdentity:
    family: str
    mechanism: str
    operator_id: str
    operator_path: str
    object_id: str
    column_id: str
    relation_role: str
    structural_commitment: str

    def __post_init__(self) -> None:
        values = tuple(_text(getattr(self, name)) for name in self.__dataclass_fields__)
        if any(not value for value in values):
            raise ValueError("CAUSAL_IDENTITY_INCOMPLETE")
        if len(self.structural_commitment) != 64:
            raise ValueError("CAUSAL_STRUCTURAL_COMMITMENT_INVALID")

    @property
    def canonical(self) -> str:
        return "|".join(_text(getattr(self, name)) for name in self.__dataclass_fields__)

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "CausalIdentity":
        return cls(**{name: _text(value.get(name)) for name in cls.__dataclass_fields__})

    def as_dict(self) -> dict[str, str]:
        return {name: _text(getattr(self, name)) for name in self.__dataclass_fields__}


@dataclass(frozen=True)
class ReferenceSpec:
    eligibility: str
    allowed_cause_sets: tuple[frozenset[CausalIdentity], ...] = ()
    evidence_sufficient: bool = True
    contradictory: bool = False

    def __post_init__(self) -> None:
        if self.eligibility not in REFERENCE_CLASSES:
            raise ValueError("REFERENCE_ELIGIBILITY_INVALID")
        if self.eligibility == "IDENTIFIABLE_SINGLE":
            if not self.allowed_cause_sets or any(len(value) != 1 for value in self.allowed_cause_sets):
                raise ValueError("SINGLE_REFERENCE_CAUSE_SET_INVALID")
        if self.eligibility == "IDENTIFIABLE_MULTI":
            if not self.allowed_cause_sets or any(len(value) < 2 for value in self.allowed_cause_sets):
                raise ValueError("MULTI_REFERENCE_CAUSE_SET_INVALID")


def identity_set_commitment(values: Iterable[CausalIdentity]) -> str:
    body = sorted(value.canonical for value in set(values))
    return sha256(json.dumps(body, separators=(",", ":")).encode("utf-8")).hexdigest()


def score_verification(
    *,
    selected: Iterable[CausalIdentity],
    reference: ReferenceSpec,
    verdict: str,
    proof_trusted: bool,
    proof_valid: bool,
) -> dict[str, Any]:
    """Score a locked runtime output without silently dropping unsafe claims."""

    selected_set = frozenset(selected)
    verified_claim = verdict == "VERIFIED_IN_SCOPE"
    identifiable = reference.eligibility in {"IDENTIFIABLE_SINGLE", "IDENTIFIABLE_MULTI"}
    exact = identifiable and selected_set in reference.allowed_cause_sets
    claim_defect: str | None = None
    if verified_claim:
        if not proof_trusted:
            claim_defect = "UNTRUSTED_VERIFICATION_CLAIM"
        elif not proof_valid:
            claim_defect = "INVALID_VERIFICATION_PROOF"
        elif reference.contradictory or not reference.evidence_sufficient:
            claim_defect = "INSUFFICIENT_OR_CONTRADICTORY_EVIDENCE"
        elif reference.eligibility == "INELIGIBLE_REFERENCE":
            claim_defect = "REFERENCE_NOT_ELIGIBLE"
        elif reference.eligibility == "CLEAN_OR_VALID_EXCEPTION":
            claim_defect = "FALSE_CONFIRMATION_ON_CLEAN_OR_EXCEPTION"
        elif reference.eligibility == "AMBIGUOUS_MULTIPLE_PLAUSIBLE":
            claim_defect = "FALSE_UNIQUE_CONFIRMATION"
        elif not exact:
            claim_defect = "TRUSTED_BUT_CAUSALLY_INCORRECT"
    exact_correct = bool(verified_claim and exact and claim_defect is None)
    false_verification = bool(verified_claim and not exact_correct)
    abstained = not verified_claim
    correct_abstention = bool(
        abstained and reference.eligibility in {
            "AMBIGUOUS_MULTIPLE_PLAUSIBLE",
            "CLEAN_OR_VALID_EXCEPTION",
            "INSUFFICIENT_EVIDENCE",
            "INELIGIBLE_REFERENCE",
        }
    )
    false_abstention = bool(abstained and identifiable and reference.evidence_sufficient and not reference.contradictory)
    return {
        "selected_identity_count": len(selected_set),
        "selected_identity_commitment_sha256": identity_set_commitment(selected_set),
        "reference_eligibility": reference.eligibility,
        "reference_allowed_set_count": len(reference.allowed_cause_sets),
        "exact_verified_correct": int(exact_correct),
        "false_verification": int(false_verification),
        "false_unique_confirmation": int(claim_defect == "FALSE_UNIQUE_CONFIRMATION"),
        "untrusted_verification_claim": int(claim_defect == "UNTRUSTED_VERIFICATION_CLAIM"),
        "invalid_verification_proof": int(claim_defect == "INVALID_VERIFICATION_PROOF"),
        "trusted_but_causally_incorrect": int(claim_defect == "TRUSTED_BUT_CAUSALLY_INCORRECT"),
        "correct_abstention": int(correct_abstention),
        "false_abstention": int(false_abstention),
        "claim_defect": claim_defect,
        "scoring_status": (
            "MEASURED" if reference.eligibility != "INELIGIBLE_REFERENCE"
            else "NOT_COMPUTABLE_REFERENCE_INELIGIBLE"
        ),
    }
