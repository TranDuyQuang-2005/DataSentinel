"""Observable-only candidate generation and deterministic ranking."""
from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass
from typing import Any

import sqlglot
from sqlglot import exp


@dataclass(frozen=True)
class CandidateV3:
    candidate_id: str
    mechanism: str
    operator_paths: tuple[str, ...]
    relation_aliases: tuple[str, ...]
    structural_artifact_sha256: str
    patch_plan_id: str | None
    technical_score: int
    business_score: int
    reasons: tuple[str, ...]

    def public_dict(self) -> dict[str, Any]:
        return asdict(self)


def _canonical_sql(sql: str) -> str:
    tree = sqlglot.parse_one(sql, read="postgres")
    for table in tree.find_all(exp.Table):
        if table.db:
            table.set("db", exp.to_identifier("logical_schema"))
        if table.catalog:
            table.set("catalog", None)
    return tree.sql(dialect="postgres", normalize=True, pretty=False)


def _candidate_id(artifact: str, mechanism: str, paths: tuple[str, ...]) -> str:
    value = f"{artifact}|{mechanism}|{'|'.join(paths)}"
    return "C3-" + hashlib.sha256(value.encode()).hexdigest()[:20].upper()


def derive_candidates(public_incident: dict[str, Any]) -> list[CandidateV3]:
    sql = public_incident["observed_sql"]
    tree = sqlglot.parse_one(sql, read="postgres")
    canonical = _canonical_sql(sql)
    artifact = hashlib.sha256(canonical.encode()).hexdigest()
    joins: list[tuple[str, str]] = []
    where_paths: list[str] = []
    group_paths: list[str] = []
    for ordinal, node in enumerate(tree.walk()):
        if isinstance(node, exp.Join):
            alias = node.this.alias_or_name
            joins.append((f"ast/{ordinal:04d}/join/{alias}", alias))
        elif isinstance(node, exp.Where):
            where_paths.append(f"ast/{ordinal:04d}/where")
        elif isinstance(node, exp.Group):
            group_paths.append(f"ast/{ordinal:04d}/group")

    contract = public_incident["contract"]
    child_aliases = tuple(contract.get("one_to_many_aliases", ()))
    result: list[CandidateV3] = []
    for path, alias in joins:
        result.append(CandidateV3(
            _candidate_id(artifact, "SINGLE_JOIN_CARDINALITY", (path,)),
            "SINGLE_JOIN_CARDINALITY", (path,), (alias,), artifact, None,
            80, 70, ("OBSERVED_JOIN", "SINGLE_OPERATOR_ONLY"),
        ))
    if len(joins) >= 2 and set(child_aliases).issubset({alias for _, alias in joins}):
        paths = tuple(path for path, alias in joins if alias in child_aliases)
        aliases = tuple(alias for _, alias in joins if alias in child_aliases)
        result.append(CandidateV3(
            _candidate_id(artifact, "JOIN_INTERACTION_FANOUT", paths),
            "JOIN_INTERACTION_FANOUT", paths, aliases, artifact,
            "PATCH3-O-JOIN-PREAGG", 85, 120,
            ("MULTIPLE_ONE_TO_MANY_CHILDREN", "ADDITIVE_METRICS_CROSS_CHILDREN", "COMPOSITE_INTERVENTION_REQUIRED"),
        ))
    for path in where_paths:
        result.append(CandidateV3(
            _candidate_id(artifact, "FILTER_MISMATCH", (path,)),
            "FILTER_MISMATCH", (path,), (), artifact, None,
            95, 40, ("OBSERVED_FILTER", "PREDICATE_MATCHES_DECLARED_STATUS_CONTRACT"),
        ))
    for path in group_paths:
        result.append(CandidateV3(
            _candidate_id(artifact, "GRAIN_MISMATCH", (path,)),
            "GRAIN_MISMATCH", (path,), (), artifact, None,
            70, 50, ("OBSERVED_GROUP", "GROUP_KEYS_MATCH_DECLARED_GRAIN"),
        ))
    return sorted(result, key=lambda row: (-row.business_score, row.operator_paths, row.mechanism))


def technical_ranking(candidates: list[CandidateV3]) -> list[CandidateV3]:
    return sorted(candidates, key=lambda row: (-row.technical_score, row.operator_paths, row.mechanism))
