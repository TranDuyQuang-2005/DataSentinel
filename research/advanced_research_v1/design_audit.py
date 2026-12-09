"""Static audit for the locked 30-group advanced holdout inventory.

This audit intentionally does not materialize data.  Descriptor comparison is
only a pre-materialization concordance check; exact AST/contract/content and
dependency checks must be repeated after materialization and before opening a
private reference.
"""

from __future__ import annotations

from collections import Counter
import json
from pathlib import Path
import re
from typing import Any, Mapping


EXPECTED_CLASSES = {
    "F01": 4,
    "F02": 4,
    "F03": 4,
    "F04": 4,
    "F05": 4,
    "CLEAN_VALID_EXCEPTION": 4,
    "AMBIGUOUS": 2,
    "INSUFFICIENT_EVIDENCE": 2,
    "MULTI_FAULT": 2,
}

_STOP = {
    "a", "an", "and", "as", "at", "by", "case", "event", "fact", "for",
    "from", "group", "in", "join", "of", "on", "or", "the", "to", "with",
}


def _tokens(value: str) -> frozenset[str]:
    return frozenset(
        token for token in re.findall(r"[a-z0-9]+", value.lower())
        if token not in _STOP and len(token) > 1
    )


def _similarity(left: str, right: str) -> float:
    a, b = _tokens(left), _tokens(right)
    return len(a & b) / len(a | b) if a or b else 1.0


def _load(path: Path) -> Mapping[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, Mapping):
        raise ValueError("JSON_DOCUMENT_MUST_BE_MAPPING")
    return value


def audit_locked_design_inventory(
    protocol_path: str | Path,
    *,
    global_registry_path: str | Path | None = None,
    prior_public_design_path: str | Path | None = None,
) -> dict[str, Any]:
    protocol = _load(Path(protocol_path))
    designs = protocol.get("holdout_design_inventory")
    if not isinstance(designs, list):
        raise ValueError("HOLDOUT_DESIGN_INVENTORY_MISSING")
    ids = [str(row.get("id", "")) for row in designs if isinstance(row, Mapping)]
    classes = Counter(str(row.get("class", "")) for row in designs if isinstance(row, Mapping))
    structures = [str(row.get("structure", "")) for row in designs if isinstance(row, Mapping)]
    failures: list[str] = []
    if len(designs) != 30:
        failures.append("DESIGN_COUNT_NOT_30")
    if len(ids) != len(designs) or any(not value for value in ids) or len(set(ids)) != len(ids):
        failures.append("DESIGN_IDS_INVALID_OR_DUPLICATE")
    if classes != Counter(EXPECTED_CLASSES):
        failures.append("CLASS_QUOTA_MISMATCH")
    if any(not value for value in structures) or len(set(structures)) != len(structures):
        failures.append("STRUCTURE_DESCRIPTOR_EMPTY_OR_DUPLICATE")

    prior_rows: list[dict[str, str]] = []
    if prior_public_design_path is not None:
        prior = _load(Path(prior_public_design_path))
        for row in prior.get("designs", []):
            if not isinstance(row, Mapping):
                continue
            text = " ".join(
                str(row.get(name, ""))
                for name in ("slug", "description", "mechanism", "topology", "allocation")
            )
            prior_rows.append({"id": str(row.get("design_handle", "")), "text": text})
    near: list[dict[str, Any]] = []
    for row in designs:
        if not isinstance(row, Mapping):
            continue
        current = str(row.get("structure", ""))
        if prior_rows:
            best = max(
                ((item, _similarity(current, item["text"])) for item in prior_rows),
                key=lambda item: item[1],
            )
            if best[1] >= 0.65:
                near.append({
                    "design_id": row.get("id"),
                    "prior_design_id": best[0]["id"],
                    "descriptor_jaccard": round(best[1], 6),
                    "classification": "POTENTIAL_SEMANTIC_NEAR_OVERLAP_REQUIRES_POST_MATERIALIZATION_AUDIT",
                })

    registry_summary: dict[str, Any] = {
        "available": False,
        "identity_unknown_count": None,
        "registry_design_count": None,
        "global_zero_overlap_claim_permitted": False,
    }
    if global_registry_path is not None:
        registry = _load(Path(global_registry_path))
        unknown = int(registry.get("identity_status_counts", {}).get("UNKNOWN", 0))
        registry_summary = {
            "available": True,
            "identity_unknown_count": unknown,
            "registry_design_count": int(registry.get("design_record_count", 0)),
            "registry_status": registry.get("registry_status"),
            "global_zero_overlap_claim_permitted": False,
            "reason": "HISTORICAL_UNKNOWN_IDENTITIES" if unknown else "DESCRIPTOR_AUDIT_IS_NOT_POST_MATERIALIZATION_IDENTITY_AUDIT",
        }

    return {
        "schema_version": "datasentinel-advanced-static-design-audit-1.0.0",
        "claim_status": "MEASURED",
        "audit_stage": "PRE_MATERIALIZATION_DESCRIPTOR_ONLY",
        "design_count": len(designs),
        "class_counts": dict(sorted(classes.items())),
        "unique_structure_descriptor_count": len(set(structures)),
        "potential_prior_near_overlaps": near,
        "global_registry": registry_summary,
        "post_materialization_audits_required": [
            "DDL_AND_CATALOG_IDENTITY",
            "ROLE_NORMALIZED_AST",
            "SEMANTIC_CONTRACT",
            "MUTATION_AND_REFERENCE_DEPENDENCY",
            "SNAPSHOT_CONTENT",
            "GLOBAL_REGISTRY_EXACT_AND_NEAR_OVERLAP",
        ],
        "failures": failures,
        "status": "PASS_STATIC_ONLY" if not failures else "FAIL",
    }
