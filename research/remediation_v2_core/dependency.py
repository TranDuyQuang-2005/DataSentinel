"""Outcome-blind dependency grouping and near-duplicate audit."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
from typing import Any, Iterable, Mapping, Sequence

from research.bcrv_v5.identity import canonical_sql_identity

from .ir import build_typed_ir, structural_fingerprint


def _digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")).hexdigest()


def _observable_shape(rows: Sequence[Mapping[str, Any]] | None) -> str | None:
    """Affine/name-insensitive shape; never includes label or private fields."""

    if rows is None:
        return None
    columns = sorted({str(key) for row in rows for key in row})
    shape: list[dict[str, Any]] = []
    for column in columns:
        values = [row.get(column) for row in rows]
        numeric = [float(value) for value in values if isinstance(value, (int, float)) and not isinstance(value, bool)]
        entry: dict[str, Any] = {
            "column_class": "IDENTIFIER" if "id" in column.lower() or "name" in column.lower() else "VALUE",
            "rows": len(values),
            "nulls": sum(value is None for value in values),
            "types": sorted({type(value).__name__ for value in values}),
            "unique_count": len({json.dumps(value, sort_keys=True, default=str) for value in values}),
        }
        if numeric:
            low, high = min(numeric), max(numeric)
            scale = high - low
            entry["affine_profile"] = sorted(round((value - low) / scale, 8) if scale else 0.0 for value in numeric)
            entry["sign_profile"] = [sum(value < 0 for value in numeric), sum(value == 0 for value in numeric), sum(value > 0 for value in numeric)]
        shape.append(entry)
    return _digest(shape)


@dataclass(frozen=True)
class DependencyInput:
    group_id: str
    split: str
    sql: str
    contract: Mapping[str, Any]
    parent_history: str | None = None
    source_lineage: str | None = None
    mutation_sibling: str | None = None
    observable_rows: Sequence[Mapping[str, Any]] | None = None


@dataclass(frozen=True)
class DependencyRecord:
    group_id: str
    split: str
    exact_ast_sha256: str
    structural_fingerprint_sha256: str
    observable_shape_sha256: str | None
    component_id: str


class _UnionFind:
    def __init__(self, keys: Iterable[str]) -> None:
        self.parent = {key: key for key in keys}

    def find(self, key: str) -> str:
        while self.parent[key] != key:
            self.parent[key] = self.parent[self.parent[key]]
            key = self.parent[key]
        return key

    def union(self, left: str, right: str) -> None:
        first, second = self.find(left), self.find(right)
        if first != second:
            low, high = sorted((first, second))
            self.parent[high] = low


def audit_dependencies(values: Iterable[DependencyInput]) -> dict[str, Any]:
    """Group exact/near duplicates before fitting without reading outcomes."""

    inputs = list(values)
    if len({row.group_id for row in inputs}) != len(inputs):
        raise ValueError("DUPLICATE_GROUP_ID")
    prepared: dict[str, dict[str, Any]] = {}
    for row in inputs:
        ir = build_typed_ir(row.sql, row.contract)
        # Exact dependency identity binds the normalized SQL AST to the public
        # contract topology.  SQL that touches only a projection of a richer
        # bridge/fact contract must not collapse into a simpler parent/child
        # component merely because the visible AST subset is identical.
        exact_ast = canonical_sql_identity(row.sql, row.contract)
        prepared[row.group_id] = {
            "row": row,
            "exact": _digest({
                "normalized_sql_ast_sha256": exact_ast,
                "contract_topology": ir.contract_topology,
            }),
            "structure": structural_fingerprint(ir),
            "observable": _observable_shape(row.observable_rows),
        }
    union = _UnionFind(prepared)
    reasons: list[dict[str, str]] = []
    ids = sorted(prepared)
    for index, left_id in enumerate(ids):
        left = prepared[left_id]
        for right_id in ids[index + 1:]:
            right = prepared[right_id]
            matches: list[str] = []
            left_row: DependencyInput = left["row"]
            right_row: DependencyInput = right["row"]
            for field, code in (
                ("parent_history", "SHARED_PARENT_HISTORY"),
                ("source_lineage", "SHARED_SOURCE_LINEAGE"),
                ("mutation_sibling", "MUTATION_SIBLING"),
            ):
                first, second = getattr(left_row, field), getattr(right_row, field)
                if first and first == second:
                    matches.append(code)
            if left["exact"] == right["exact"]:
                matches.append("EXACT_AST")
            if left["structure"] == right["structure"]:
                matches.append("NEAR_DUPLICATE_STRUCTURE")
                if left["observable"] and left["observable"] == right["observable"]:
                    matches.append("RENAMED_OR_AFFINE_OBSERVABLE_SHAPE")
            if matches:
                union.union(left_id, right_id)
                reasons.append({"left": left_id, "right": right_id, "reasons": ",".join(matches)})

    components: dict[str, list[str]] = {}
    for group_id in ids:
        components.setdefault(union.find(group_id), []).append(group_id)
    component_ids = {
        root: "DEP-" + _digest(sorted(members))[:16].upper()
        for root, members in components.items()
    }
    records: list[DependencyRecord] = []
    for group_id in ids:
        item = prepared[group_id]
        records.append(DependencyRecord(
            group_id,
            item["row"].split,
            item["exact"],
            item["structure"],
            item["observable"],
            component_ids[union.find(group_id)],
        ))
    split_by_component: dict[str, set[str]] = {}
    for row in records:
        split_by_component.setdefault(row.component_id, set()).add(row.split)
    overlaps = {
        component: sorted(splits)
        for component, splits in sorted(split_by_component.items())
        if len(splits) > 1
    }
    return {
        "schema_version": "remediation-v2-dependency-audit-1.0.0",
        "claim_status": "MEASURED_FROM_PUBLIC_INPUTS",
        "records": [asdict(row) for row in records],
        "component_count": len(components),
        "largest_component": max((len(value) for value in components.values()), default=0),
        "cross_split_component_overlaps": overlaps,
        "dependency_integrity": "PASS" if not overlaps else "FAIL",
        "pair_links": reasons,
        "outcomes_or_hidden_labels_read": False,
        "absolute_ids_used_as_structural_features": False,
    }
