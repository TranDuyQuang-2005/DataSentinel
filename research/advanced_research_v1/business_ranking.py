"""Outcome-blind business-context candidate ranking for N1/N2 development.

The scorer uses only the public semantic contract, the observed AST-derived
candidate and explicitly authorized evidence declarations.  It does not use a
fault-family prior, private labels, reference SQL, replay outcomes or a gold
candidate.  The numeric score is a deterministic ordering heuristic, not a
probability and never a verification verdict.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from math import isfinite
from typing import Any, Mapping, Sequence

import sqlglot
from sqlglot import exp

from research.independent_engine_v1.public import PublicIncident, validate_public_incident
from research.remediation_v2_core.contracts import validate_contract


class BusinessRankingError(ValueError):
    """Public inputs are malformed or the candidate inventory is inconsistent."""


@dataclass(frozen=True)
class CandidateBusinessScore:
    candidate_id: str
    business_score: float
    technical_score: float
    contributions: tuple[dict[str, Any], ...]
    unresolved_context: tuple[str, ...]

    def public_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class BusinessRankingResult:
    ordered_candidate_ids: tuple[str, ...]
    scores: tuple[CandidateBusinessScore, ...]
    role: str = "RANKING_ONLY"
    can_set_verdict: bool = False
    score_semantics: str = "DETERMINISTIC_HEURISTIC_NOT_PROBABILITY"

    def public_dict(self) -> dict[str, Any]:
        return {
            "ordered_candidate_ids": list(self.ordered_candidate_ids),
            "scores": [row.public_dict() for row in self.scores],
            "role": self.role,
            "can_set_verdict": self.can_set_verdict,
            "score_semantics": self.score_semantics,
        }


def _incident(value: PublicIncident | Mapping[str, Any]) -> PublicIncident:
    return value if isinstance(value, PublicIncident) else validate_public_incident(value)


def _normalized_expression(value: str) -> str:
    try:
        node = sqlglot.parse_one(value, read="postgres", into=exp.Condition)
    except Exception as exc:
        raise BusinessRankingError("CONTRACT_EXPRESSION_PARSE_ERROR") from exc
    return node.sql(dialect="postgres", normalize=True, pretty=False)


def _add(
    rows: list[dict[str, Any]], name: str, value: float, evidence: Any,
) -> float:
    if not isfinite(value):
        raise BusinessRankingError("NON_FINITE_BUSINESS_CONTRIBUTION")
    rows.append({"feature": name, "value": value, "evidence": evidence})
    return value


def score_business_context(
    incident_value: PublicIncident | Mapping[str, Any],
    candidates: Sequence[Mapping[str, Any]],
) -> tuple[CandidateBusinessScore, ...]:
    """Compute public, candidate-local business-semantic contributions.

    The function deliberately scores every supplied candidate.  Missing or
    unresolved context produces an explicit penalty/missingness marker; it
    never removes the candidate from the denominator.
    """

    incident = _incident(incident_value)
    contract = validate_contract(incident.contract)
    candidate_ids = [str(row.get("candidate_id", "")) for row in candidates]
    if not candidate_ids or any(not value for value in candidate_ids):
        raise BusinessRankingError("CANDIDATE_ID_REQUIRED")
    if len(candidate_ids) != len(set(candidate_ids)):
        raise BusinessRankingError("DUPLICATE_CANDIDATE_ID")

    relation_by_role = contract.relation_by_role
    relation_tables = {row.table.lower(): row for row in contract.relations}
    target_metric = str(incident.symptom.get("target_metric", ""))
    metric_by_id = {row.metric_id: row for row in contract.metrics}
    target = metric_by_id.get(target_metric)
    protected_ids = {str(value) for value in incident.contract.get("protected_metrics", [])}
    protected_roles = {
        role
        for metric in contract.metrics
        if metric.metric_id in protected_ids
        for role in metric.source_roles
    }
    target_roles = set(target.source_roles) if target is not None else set()
    inventories = {
        str(row.get("role")): row
        for row in incident.authorized_evidence.get("role_inventories", [])
        if isinstance(row, Mapping) and row.get("role")
    }
    normalized_required_predicates = {
        _normalized_expression(str(row["predicate_sql"]))
        for row in incident.contract.get("required_predicates", [])
        if isinstance(row, Mapping) and row.get("predicate_sql")
    }
    normalized_required_group = {
        _normalized_expression(str(value))
        for value in incident.contract.get("required_group_by", [])
    }

    result: list[CandidateBusinessScore] = []
    for candidate in candidates:
        candidate_id = str(candidate["candidate_id"])
        details = candidate.get("details", {})
        if not isinstance(details, Mapping):
            details = {}
        roles = {str(value) for value in candidate.get("relation_roles", [])}
        objects = {str(value).lower() for value in candidate.get("resolved_objects", [])}
        # Object identity is deliberately occurrence-scoped (table@alias.column).
        # Business lookup uses only the physical-table projection while the full
        # scoped identity remains in the candidate and its audit trail.
        object_tables = {
            value.split("@", 1)[0].split(".", 1)[0]
            for value in objects
        }
        family = str(candidate.get("family", "UNKNOWN"))
        contributions: list[dict[str, Any]] = []
        unresolved: list[str] = []
        score = 0.0

        exact_roles = roles & set(relation_by_role)
        exact_tables = object_tables & set(relation_tables)
        score += _add(contributions, "declared_role_coverage", 3.0 * len(exact_roles), sorted(exact_roles))
        score += _add(contributions, "declared_object_coverage", 2.0 * len(exact_tables), sorted(exact_tables))
        if roles - set(relation_by_role):
            unresolved.append("UNDECLARED_RELATION_ROLE")
            score += _add(contributions, "undeclared_role_penalty", -4.0, sorted(roles - set(relation_by_role)))

        target_overlap = roles & target_roles
        protected_overlap = roles & protected_roles
        score += _add(contributions, "target_metric_lineage", 5.0 * len(target_overlap), sorted(target_overlap))
        if protected_overlap and not target_overlap:
            score += _add(
                contributions, "protected_only_lineage_penalty", -3.0 * len(protected_overlap),
                sorted(protected_overlap),
            )
        if target is None:
            unresolved.append("TARGET_METRIC_LINEAGE_UNDECLARED")

        if target_overlap and protected_overlap:
            score += _add(
                contributions, "target_and_protected_joint_lineage", 2.0,
                sorted(target_overlap | protected_overlap),
            )

        relation_kinds = {
            relation_by_role[role].kind for role in exact_roles
            if role in relation_by_role
        }
        if family == "F03":
            has_parent = any("PARENT" in value for value in relation_kinds)
            child_count = sum(
                value in {"CHILD", "FACT", "EVENT_FACT", "BRIDGE"}
                for value in relation_kinds
            )
            if has_parent and child_count >= 2:
                score += _add(
                    contributions, "declared_parent_multi_child_topology", 7.0,
                    sorted(relation_kinds),
                )
            else:
                unresolved.append("FANOUT_CARDINALITY_TOPOLOGY_INCOMPLETE")
                score += _add(
                    contributions, "fanout_topology_penalty", -5.0,
                    sorted(relation_kinds),
                )

        source_semantics = str(incident.contract.get("source_semantics", "")).upper()
        if any(token in source_semantics for token in ("INTENTIONAL", "AUTHORIZED_MANY", "VALID_EXCEPTION")):
            score += _add(
                contributions, "declared_valid_exception_caution", -7.0,
                source_semantics,
            )

        temporal_tokens = ("time", "date", "timestamp", "effective", "valid_from", "valid_to")
        temporal_contract = [
            value for value in normalized_required_predicates
            if any(token in value.lower() for token in temporal_tokens)
        ]
        if temporal_contract:
            temporal_bound = family == "F04" and any(
                value == str(details.get("required_predicate", ""))
                for value in temporal_contract
            )
            score += _add(
                contributions, "temporal_constraint_binding",
                5.0 if temporal_bound else -3.0,
                temporal_contract,
            )
            if not temporal_bound:
                unresolved.append("TEMPORAL_CONSTRAINT_NOT_LOCALIZED")

        complete_inventory_roles = {
            role for role in roles
            if isinstance(inventories.get(role), Mapping)
            and inventories[role].get("complete") is True
            and bool(inventories[role].get("declaration_id"))
        }
        score += _add(
            contributions, "authorized_complete_inventory", 6.0 * len(complete_inventory_roles),
            sorted(complete_inventory_roles),
        )
        incomplete_inventory_roles = {
            role for role in roles
            if role in inventories and role not in complete_inventory_roles
        }
        if incomplete_inventory_roles:
            unresolved.append("INCOMPLETE_AUTHORIZED_INVENTORY")
            score += _add(
                contributions, "incomplete_inventory_penalty", -5.0 * len(incomplete_inventory_roles),
                sorted(incomplete_inventory_roles),
            )

        if family in {"F01", "F02"}:
            declared_keys = details.get("key_columns", [])
            if isinstance(declared_keys, list) and declared_keys:
                score += _add(contributions, "declared_event_key", 3.0, list(map(str, declared_keys)))
            else:
                unresolved.append("EVENT_KEY_UNDECLARED")
                score += _add(contributions, "missing_event_key_penalty", -5.0, None)

        if family == "F03":
            join_paths = details.get("join_paths", [])
            key_pairs = details.get("key_pairs", [])
            unresolved_predicates = details.get("unresolved_predicates", [])
            join_count = len(join_paths) if isinstance(join_paths, list) else 0
            pair_count = len(key_pairs) if isinstance(key_pairs, list) else 0
            unresolved_count = len(unresolved_predicates) if isinstance(unresolved_predicates, list) else 1
            score += _add(contributions, "resolved_join_paths", 2.0 * join_count, join_count)
            score += _add(contributions, "resolved_join_key_pairs", 2.0 * pair_count, pair_count)
            if unresolved_count:
                unresolved.append("UNRESOLVED_JOIN_PREDICATE")
                score += _add(contributions, "unresolved_join_penalty", -6.0 * unresolved_count, unresolved_count)

        if family == "F04":
            required = str(details.get("required_predicate", ""))
            observed = {
                str(value) for value in details.get("observed_predicates", [])
            } if isinstance(details.get("observed_predicates", []), list) else set()
            if required and required in normalized_required_predicates:
                mismatch = required not in observed
                score += _add(
                    contributions, "contract_predicate_mismatch" if mismatch else "contract_predicate_already_present",
                    8.0 if mismatch else -4.0,
                    required,
                )
            else:
                unresolved.append("PREDICATE_NOT_BOUND_TO_CONTRACT")
                score += _add(contributions, "predicate_binding_penalty", -6.0, required or None)

        if family == "F05":
            required = {
                str(value) for value in details.get("required_group_by", [])
            } if isinstance(details.get("required_group_by", []), list) else set()
            bound = bool(required) and required == normalized_required_group
            if bound:
                mismatch = details.get("group_matches") is not True
                score += _add(
                    contributions, "contract_grain_mismatch" if mismatch else "contract_grain_already_matches",
                    8.0 if mismatch else -4.0,
                    sorted(required),
                )
            else:
                unresolved.append("GRAIN_NOT_BOUND_TO_CONTRACT")
                score += _add(contributions, "grain_binding_penalty", -6.0, sorted(required))

        technical_raw = candidate.get("technical_score", 0)
        if isinstance(technical_raw, bool):
            raise BusinessRankingError("TECHNICAL_SCORE_INVALID")
        try:
            technical = float(technical_raw)
        except (TypeError, ValueError) as exc:
            raise BusinessRankingError("TECHNICAL_SCORE_INVALID") from exc
        if not isfinite(technical):
            raise BusinessRankingError("TECHNICAL_SCORE_INVALID")
        result.append(CandidateBusinessScore(
            candidate_id=candidate_id,
            business_score=score,
            technical_score=technical,
            contributions=tuple(contributions),
            unresolved_context=tuple(sorted(set(unresolved))),
        ))
    return tuple(result)


def rank_business_aware(
    incident_value: PublicIncident | Mapping[str, Any],
    candidates: Sequence[Mapping[str, Any]],
) -> BusinessRankingResult:
    scores = score_business_context(incident_value, candidates)
    ordered = tuple(
        row.candidate_id
        for row in sorted(
            scores,
            key=lambda row: (-row.business_score, -row.technical_score, row.candidate_id),
        )
    )
    return BusinessRankingResult(ordered, scores)


def rank_technical(candidates: Sequence[Mapping[str, Any]]) -> tuple[str, ...]:
    """Strong technical-only baseline using the same public candidate pool."""

    ids = [str(row.get("candidate_id", "")) for row in candidates]
    if not ids or any(not value for value in ids) or len(ids) != len(set(ids)):
        raise BusinessRankingError("CANDIDATE_INVENTORY_INVALID")
    try:
        return tuple(
            str(row["candidate_id"])
            for row in sorted(
                candidates,
                key=lambda row: (
                    -float(row["technical_score"]),
                    str(row.get("operator_path", "")),
                    str(row["candidate_id"]),
                ),
            )
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise BusinessRankingError("TECHNICAL_SCORE_INVALID") from exc
