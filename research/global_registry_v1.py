"""Canonical, evidence-conservative registry identities for exposed designs."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
import hashlib
import json
from typing import Any, Iterable, Mapping

from research.bcrv_v5.identity import (
    AST_IDENTITY_VERSION,
    StructuralIdentityError,
    canonical_ast_document,
    canonical_contract_identity,
    canonical_sql_identity,
)


REGISTRY_NORMALIZER_VERSION = "DATASENTINEL-GLOBAL-REGISTRY-1"


def canonical_bytes(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        allow_nan=False, default=str,
    ).encode("ascii")


def digest(value: Any) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def _list(value: Any) -> list[Any]:
    return list(value) if isinstance(value, list) else []


def _key_arity(relation: Mapping[str, Any]) -> int | None:
    for name in ("key_columns", "event_key_columns", "primary_key", "grain"):
        value = relation.get(name)
        if isinstance(value, list):
            return len(value)
        if isinstance(value, str) and value:
            return 1
    if isinstance(relation.get("parent_key"), str) and relation.get("parent_key"):
        return 1
    return None


def normalized_contract_for_ast(contract: Mapping[str, Any]) -> dict[str, Any]:
    """Preserve physical table mapping while replacing author role labels."""

    result = dict(contract)
    relations: list[dict[str, Any]] = []
    kind_counts: dict[str, int] = defaultdict(int)
    for row in _list(contract.get("relations")):
        if not isinstance(row, Mapping):
            continue
        kind = str(row.get("kind", "RELATION")).upper()
        index = kind_counts[kind]
        kind_counts[kind] += 1
        copy = dict(row)
        copy["role"] = f"{kind}_{index:02d}"
        relations.append(copy)
    result["relations"] = relations
    return result


def semantic_contract_document(contract: Mapping[str, Any]) -> dict[str, Any]:
    """Return name-insensitive catalog, grain and metric semantics.

    This is a broad structural comparison, not proof of causal independence or
    SQL equivalence.  Unknown fields are retained as explicit missingness.
    """

    relations = []
    for row in _list(contract.get("relations")):
        if not isinstance(row, Mapping):
            continue
        metric_specs = row.get("metrics") if isinstance(row.get("metrics"), Mapping) else {}
        relations.append({
            "kind": str(row.get("kind", "UNKNOWN")).upper(),
            "key_arity": _key_arity(row),
            "cardinality_to_parent": row.get("cardinality_to_parent"),
            "metric_operators": sorted(
                str(spec.get("kind", spec.get("aggregation", "UNKNOWN"))).upper()
                for spec in metric_specs.values() if isinstance(spec, Mapping)
            ),
        })
    relations.sort(key=lambda row: canonical_bytes(row))

    metrics = []
    raw_metrics = contract.get("metrics")
    if isinstance(raw_metrics, list):
        for item in raw_metrics:
            if isinstance(item, Mapping):
                grain = item.get("grain")
                metrics.append({
                    "aggregation": str(item.get("aggregation", item.get("kind", "UNKNOWN"))).upper(),
                    "grain_arity": len(grain) if isinstance(grain, list) else None,
                })
            else:
                metrics.append({"aggregation": "UNDECLARED", "grain_arity": None})
    metric_specs = contract.get("metric_specs")
    if isinstance(metric_specs, list):
        for item in metric_specs:
            if isinstance(item, Mapping):
                metrics.append({
                    "aggregation": str(item.get("aggregation", item.get("kind", "UNDECLARED"))).upper(),
                    "grain_arity": len(item.get("grain", [])) if isinstance(item.get("grain"), list) else None,
                    "value_type": item.get("value_type"),
                    "nullable": item.get("nullable"),
                })
    metrics.sort(key=lambda row: canonical_bytes(row))
    grain = contract.get("grain", contract.get("base_grain"))
    return {
        "normalizer_version": REGISTRY_NORMALIZER_VERSION,
        "relations": relations,
        "relation_count": len(relations),
        "metrics": metrics,
        "target_metric_count": len(_list(contract.get("target_metrics"))),
        "protected_metric_count": len(_list(contract.get("protected_metrics"))),
        "contract_grain_arity": len(grain) if isinstance(grain, list) else None,
        "cohort_declared": any(key in contract for key in ("cohort_column", "cohort_date_column", "cohort_scope")),
        "status_filter_declared": any(key in contract for key in ("status_column", "eligible_status", "delivered_status")),
    }


def design_identities(sql: str | None, contract: Mapping[str, Any] | None) -> dict[str, Any]:
    result: dict[str, Any] = {
        "normalizer_version": REGISTRY_NORMALIZER_VERSION,
        "ast_identity_version": AST_IDENTITY_VERSION,
        "exact_sql_bytes_sha256": hashlib.sha256(sql.encode("utf-8")).hexdigest() if isinstance(sql, str) else None,
        "exact_ast_sha256": None,
        "role_normalized_ast_sha256": None,
        "common_ast_sha256": None,
        "exact_contract_sha256": None,
        "semantic_contract_sha256": None,
        "structural_signature_sha256": None,
        "identity_status": "UNKNOWN",
        "unsupported_reasons": [],
    }
    semantic = None
    if isinstance(contract, Mapping):
        result["exact_contract_sha256"] = canonical_contract_identity(contract)
        semantic = semantic_contract_document(contract)
        result["semantic_contract_sha256"] = digest(semantic)
    else:
        result["unsupported_reasons"].append("CONTRACT_MISSING_OR_NON_MAPPING")
    if not isinstance(sql, str) or not sql.strip():
        result["unsupported_reasons"].append("SQL_MISSING")
    else:
        try:
            result["exact_ast_sha256"] = canonical_sql_identity(sql, None)
        except StructuralIdentityError as exc:
            result["unsupported_reasons"].append("EXACT_AST:" + str(exc))
        if isinstance(contract, Mapping):
            try:
                result["role_normalized_ast_sha256"] = canonical_sql_identity(sql, contract)
                normalized = normalized_contract_for_ast(contract)
                result["common_ast_sha256"] = canonical_sql_identity(sql, normalized)
            except StructuralIdentityError as exc:
                result["unsupported_reasons"].append("ROLE_AST:" + str(exc))
    if result["common_ast_sha256"] and result["semantic_contract_sha256"]:
        result["structural_signature_sha256"] = digest({
            "ast": result["common_ast_sha256"],
            "contract": result["semantic_contract_sha256"],
        })
        result["identity_status"] = "COMPLETE_STRUCTURAL_IDENTITY"
    elif result["exact_ast_sha256"] or result["exact_contract_sha256"]:
        result["identity_status"] = "PARTIAL_IDENTITY"
    return result


def record_dependency_tokens(record: Mapping[str, Any]) -> dict[str, list[str]]:
    token_names = {
        "parent": ("parent_world_id", "parent_world", "parent_scenario", "parent_case", "parent_id"),
        "recipe": ("recipe_id", "template_id", "blueprint_id", "mutation_recipe", "pipeline_key"),
        "snapshot": ("snapshot_id", "base_snapshot", "source_snapshot_id"),
        "declared_component": ("dependency_component_id", "dependency_cluster", "component_id"),
    }
    result: dict[str, list[str]] = {}
    for category, names in token_names.items():
        values = sorted({str(record[name]) for name in names if record.get(name) not in (None, "")})
        if values:
            result[category] = values
    return result


@dataclass
class UnionFind:
    parent: dict[str, str]

    @classmethod
    def create(cls, nodes: Iterable[str]) -> "UnionFind":
        return cls({str(node): str(node) for node in nodes})

    def find(self, node: str) -> str:
        current = self.parent[node]
        if current != node:
            self.parent[node] = self.find(current)
        return self.parent[node]

    def union(self, left: str, right: str) -> None:
        root_left = self.find(left)
        root_right = self.find(right)
        if root_left != root_right:
            self.parent[max(root_left, root_right)] = min(root_left, root_right)


def dependency_components(
    designs: Iterable[Mapping[str, Any]],
) -> tuple[list[dict[str, Any]], dict[str, str]]:
    rows = [dict(row) for row in designs]
    nodes = [str(row["registry_design_id"]) for row in rows]
    uf = UnionFind.create(nodes)
    edges: list[dict[str, Any]] = []
    indexes: dict[tuple[str, str], list[str]] = defaultdict(list)
    for row in rows:
        node = str(row["registry_design_id"])
        identities = row.get("identities", {})
        structural = identities.get("structural_signature_sha256") if isinstance(identities, Mapping) else None
        if structural:
            indexes[("STRUCTURAL_SIGNATURE", str(structural))].append(node)
        for category, values in row.get("dependency_tokens", {}).items():
            for value in values:
                indexes[(category.upper(), str(value))].append(node)
        # If parent/recipe/snapshot provenance is unavailable, records from the
        # same authored artifact remain conservatively dependent.
        if not row.get("dependency_tokens"):
            indexes[("UNKNOWN_SHARED_SOURCE_ARTIFACT", str(row.get("primary_source_path")))].append(node)
    for (kind, token), members in sorted(indexes.items()):
        unique = sorted(set(members))
        for left, right in zip(unique, unique[1:]):
            uf.union(left, right)
            edges.append({
                "left": left, "right": right, "relation": kind,
                "token_sha256": digest(token),
            })
    component_roots = {node: uf.find(node) for node in nodes}
    root_to_id = {
        root: "GBR-COMP-" + digest(sorted(node for node, value in component_roots.items() if value == root))[:16].upper()
        for root in sorted(set(component_roots.values()))
    }
    components = {node: root_to_id[root] for node, root in component_roots.items()}
    return edges, components
