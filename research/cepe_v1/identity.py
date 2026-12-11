"""Backend-neutral causal identity and ranking records.

Family equality is deliberately insufficient.  Canonicalization removes only
backend namespaces that are proven representational (schema prefixes and the
hashed suffix on typed operator locations); it preserves object, column,
business-role, grain, join, filter and candidate-content distinctions.
"""

from __future__ import annotations

from hashlib import sha256
import json
import re
from typing import Any, Iterable, Mapping, Sequence


_SCHEMA_PREFIX = re.compile(r"^(?:ds_phase\d+_[a-z0-9_]+\.)", re.IGNORECASE)
_CAUSAL_DETAIL_FIELDS = {
    "F01": ("table", "key_columns"),
    "F02": ("table", "key_columns"),
    "F03": ("join_types", "key_pairs", "unresolved_predicates"),
    "F04": ("policy_id", "required_predicate", "resolved_column_origins", "unresolved_columns"),
    "F05": ("required_group_by", "resolved_column_origins", "unresolved_columns"),
}


def _bytes(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        allow_nan=False, default=str,
    ).encode("ascii")


def digest(value: Any) -> str:
    return sha256(_bytes(value)).hexdigest()


def _operator(value: Any) -> str:
    # Exact operator identity is preserved.  Cross-engine equivalence requires
    # an explicit committed mapping and must never be inferred by truncation.
    return str(value or "")


def _object(value: Any) -> str:
    text = str(value)
    # Schema names in the three Phase 06 representations are transport
    # namespaces.  Table, alias and column identity remain intact.
    return _SCHEMA_PREFIX.sub("", text)


def _normalize(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(key): _normalize(value[key]) for key in sorted(value)}
    if isinstance(value, (list, tuple, set)):
        rows = [_normalize(item) for item in value]
        return sorted(rows, key=lambda item: _bytes(item))
    return value


def canonical_causal_identity(value: Mapping[str, Any] | None) -> dict[str, Any] | None:
    """Return the exact cause-discriminating identity or ``None``.

    Candidate IDs, scores and evidence IDs are provenance and are committed
    separately.  They cannot substitute for the causal fields below.
    """

    if not isinstance(value, Mapping):
        return None
    required = ("family", "mechanism", "operator_path", "resolved_objects")
    if any(name not in value for name in required):
        return None
    objects = value.get("resolved_objects")
    roles = value.get("relation_roles", value.get("resolved_roles", []))
    if not isinstance(objects, (list, tuple)) or not objects:
        return None
    if not isinstance(roles, (list, tuple)):
        return None
    details = value.get("details", value.get("structural_context", {}))
    if not isinstance(details, Mapping):
        return None
    family = str(value["family"])
    fields = _CAUSAL_DETAIL_FIELDS.get(family)
    if fields is None:
        return None
    causal_details = {name: details[name] for name in fields if name in details}
    identity = {
        "family": family,
        "mechanism": str(value["mechanism"]),
        "operator_path": _operator(value["operator_path"]),
        "resolved_objects": sorted({_object(item) for item in objects}),
        "relation_roles": sorted({str(item) for item in roles}),
        # Provenance-only fields such as evidence declaration IDs are bound by
        # the candidate commitment, but are not part of causal equivalence.
        "details": _normalize(causal_details),
    }
    for optional in (
        "logical_query_identity", "operator_occurrence", "column_bindings",
        "business_role", "join_semantics", "filter_semantics",
        "grain_semantics", "scope",
    ):
        if optional in value:
            identity[optional] = _normalize(value[optional])
    if not all(identity[name] for name in ("family", "mechanism", "operator_path", "resolved_objects")):
        return None
    return identity


def candidate_commitment(value: Mapping[str, Any]) -> str:
    identity = canonical_causal_identity(value)
    if identity is None:
        raise ValueError("CANONICAL_CAUSAL_IDENTITY_REQUIRED")
    return digest({
        "candidate_id": str(value.get("candidate_id", "")),
        "identity": identity,
        "technical_score": value.get("technical_score"),
    })


def ranking_records(
    ordered_candidate_ids: Sequence[str],
    candidates: Iterable[Mapping[str, Any]],
    *,
    method_id: str,
    scores: Mapping[str, float] | None = None,
    feature_commitments: Mapping[str, str] | None = None,
    tie_breaking_rule: str,
) -> list[dict[str, Any]]:
    candidate_rows = [dict(row) for row in candidates]
    by_id = {str(row.get("candidate_id")): row for row in candidate_rows}
    if len(by_id) != len(candidate_rows) or set(ordered_candidate_ids) != set(by_id):
        raise ValueError("RANKING_CANDIDATE_INVENTORY_MISMATCH")
    result: list[dict[str, Any]] = []
    for position, candidate_id in enumerate(ordered_candidate_ids, start=1):
        candidate = by_id[str(candidate_id)]
        identity = canonical_causal_identity(candidate)
        if identity is None:
            raise ValueError("RANKING_CAUSAL_IDENTITY_INVALID")
        result.append({
            "actual_backend_candidate_id": str(candidate_id),
            "canonical_causal_identity": identity,
            "candidate_commitment_sha256": candidate_commitment(candidate),
            "model_or_policy_id": str(method_id),
            "actual_rank_position": position,
            "actual_score": None if scores is None else scores.get(str(candidate_id)),
            "feature_commitment_sha256": None if feature_commitments is None else feature_commitments.get(str(candidate_id)),
            "tie_breaking_rule": str(tie_breaking_rule),
        })
    return result


def compare_ordered_rankings(rows: Sequence[Sequence[Mapping[str, Any]]], *, top_k: int = 3) -> dict[str, Any]:
    canonical_orders = [
        [digest(item.get("canonical_causal_identity")) for item in lane]
        for lane in rows
    ]
    pools = [sorted(order) for order in canonical_orders]
    top_sets = [sorted(order[:top_k]) for order in canonical_orders]
    return {
        "candidate_pool_set_equivalent": len({_bytes(item) for item in pools}) == 1,
        "exact_ordered_ranking_concordant": len({_bytes(item) for item in canonical_orders}) == 1,
        "top_k": int(top_k),
        "top_k_set_concordant": len({_bytes(item) for item in top_sets}) == 1,
        "tie_aware_concordance": "NOT_APPLICABLE_UNLESS_ACTUAL_EQUAL_SCORES_RECORDED",
        "canonical_order_commitments": [digest(item) for item in canonical_orders],
    }
