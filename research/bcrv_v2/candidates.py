"""Candidate derivation from observable SQL with exact stable operator locations."""
from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass
from typing import Any

import sqlglot
from sqlglot import exp

from .templates import INTERVENTIONS


@dataclass(frozen=True)
class Candidate:
    candidate_id: str
    mechanism: str
    artifact_sha256: str
    operator_type: str
    operator_path: str
    operator_sql_sha256: str
    relation_alias: str | None
    intervention_id: str | None
    technical_score: int
    business_score: int

    def public_dict(self) -> dict[str, Any]:
        return asdict(self)


def _stable_id(artifact_hash: str, operator_type: str, path: str, mechanism: str) -> str:
    digest = hashlib.sha256(f"{artifact_hash}|{operator_type}|{path}|{mechanism}".encode()).hexdigest()
    return "C2-" + digest[:18].upper()


def _operator_path(node: exp.Expression, ordinal: int) -> str:
    alias = ""
    if isinstance(node, exp.Table):
        alias = node.alias_or_name
    elif isinstance(node, exp.Join):
        alias = node.this.alias_or_name if isinstance(node.this, exp.Expression) else ""
    return f"ast/{ordinal:04d}/{node.key}/{alias or 'none'}"


def derive_candidates(sql: str, family: str) -> list[Candidate]:
    tree = sqlglot.parse_one(sql, read="postgres")
    normalized = tree.sql(dialect="postgres", pretty=False, normalize=True)
    artifact_hash = hashlib.sha256(normalized.encode()).hexdigest()
    candidates: list[Candidate] = []
    for ordinal, node in enumerate(tree.walk()):
        path = _operator_path(node, ordinal)
        operator_sql_hash = hashlib.sha256(node.sql(dialect="postgres", normalize=True).encode()).hexdigest()
        rows: list[tuple[str, str | None, int, int]] = []
        if isinstance(node, exp.Table):
            rows.extend((("DUPLICATE_RECORD", node.alias_or_name, 30, 35), ("MISSING_RECORD", node.alias_or_name, 20, 25)))
        elif isinstance(node, exp.Join):
            rows.append(("JOIN_FANOUT", node.this.alias_or_name, 50, 60))
        elif isinstance(node, exp.Where):
            rows.append(("INCORRECT_FILTER", None, 45, 55))
        elif isinstance(node, exp.Group):
            rows.append(("WRONG_GRAIN", None, 40, 50))
        for mechanism, alias, technical, business in rows:
            intervention = None if mechanism == "MISSING_RECORD" else INTERVENTIONS[mechanism][family]
            candidates.append(Candidate(
                candidate_id=_stable_id(artifact_hash, node.key.upper(), path, mechanism),
                mechanism=mechanism,
                artifact_sha256=artifact_hash,
                operator_type=node.key.upper(),
                operator_path=path,
                operator_sql_sha256=operator_sql_hash,
                relation_alias=alias,
                intervention_id=intervention,
                technical_score=technical,
                business_score=business,
            ))
    return sorted(candidates, key=lambda row: (-row.business_score, row.operator_path, row.mechanism))
