"""Outcome-blind N1 challenger for exposed development and new-data testing."""

from __future__ import annotations

from typing import Any, Mapping, Sequence


def score_candidate(candidate: Mapping[str, Any], *, ablation: str = "TECHNICAL_BUSINESS") -> float:
    """Score public pre-replay fields only.

    The challenger deliberately remains a deterministic ranking policy.  It
    cannot issue a verdict and has no access to labels, mutation provenance,
    reference identity, replay outcomes, or evaluator state.
    """

    details = candidate.get("details", {})
    if not isinstance(details, Mapping):
        details = {}
    technical = float(candidate.get("technical_score", 0.0))
    business = 0.0
    grain_cardinality = 0.0
    protected = 0.0
    roles = list(candidate.get("relation_roles", []))
    objects = list(candidate.get("resolved_objects", []))

    # Observable evidence declarations and fully resolved typed locations are
    # stronger than family priors; no expected family appears here.
    business += min(8.0, 2.0 * len(roles))
    business += min(6.0, float(len(objects)))
    if details.get("evidence_declaration_id"):
        business += 9.0
    if details.get("unresolved_columns") or details.get("unresolved_predicates"):
        business -= 14.0
    if details.get("predicate_present") is False:
        business += 8.0
        protected += 3.0
    if details.get("group_matches") is False:
        grain_cardinality += 10.0
    key_pairs = details.get("key_pairs", [])
    join_paths = details.get("join_paths", [])
    if isinstance(key_pairs, list) and isinstance(join_paths, list):
        grain_cardinality += min(12.0, 2.0 * len(key_pairs) + 2.0 * len(join_paths))
    if candidate.get("family") in {"F03", "F04", "F05"}:
        protected += 2.0

    if ablation == "TECHNICAL_ONLY":
        return technical
    if ablation == "BUSINESS_ONLY":
        return business + grain_cardinality + protected
    if ablation == "NO_GRAIN_CARDINALITY":
        return technical + business + protected
    if ablation == "NO_BUSINESS_ROLE":
        return technical + grain_cardinality + protected
    if ablation == "NO_PROTECTED_CONSTRAINT":
        return technical + business + grain_cardinality
    if ablation != "TECHNICAL_BUSINESS":
        raise ValueError("N1_ABLATION_UNKNOWN")
    return technical + business + grain_cardinality + protected


def ordered_candidate_ids(
    candidates: Sequence[Mapping[str, Any]], *, ablation: str = "TECHNICAL_BUSINESS",
) -> tuple[str, ...]:
    rows = [
        (score_candidate(candidate, ablation=ablation), str(candidate["candidate_id"]))
        for candidate in candidates
    ]
    return tuple(candidate_id for _, candidate_id in sorted(rows, key=lambda row: (-row[0], row[1])))
