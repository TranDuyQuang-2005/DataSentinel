"""Pre-generation capacity and candidate-level R3 admission protocol."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Iterable, Mapping


@dataclass(frozen=True)
class R3Policy:
    schema_version: str = "remediation-v2-r3-policy-1.0.0"
    max_new_parent_groups: int = 120
    planned_train_groups: int = 80
    planned_validation_groups: int = 40
    max_exposed_engineering_groups: int = 24
    minimum_total_structural_families: int = 6
    minimum_strict_usable_total: int = 45
    minimum_strict_train: int = 30
    minimum_strict_validation: int = 15
    minimum_train_components: int = 3
    minimum_validation_components: int = 2
    require_candidate_miss_zero: bool = True
    allow_unknown_candidates_in_supervised_loss: bool = False


def assess_capacity_plan(planned: Iterable[Mapping[str, Any]], policy: R3Policy | None = None) -> dict[str, Any]:
    """Outcome-blind capacity check that must precede dataset generation."""

    policy = policy or R3Policy()
    rows = list(planned)
    failures: list[str] = []
    ids = [str(row.get("group_id", "")) for row in rows]
    if any(not value for value in ids) or len(set(ids)) != len(ids):
        failures.append("GROUP_IDS_MISSING_OR_DUPLICATE")
    if len(rows) > policy.max_new_parent_groups:
        failures.append("NEW_PARENT_GROUP_CAP_EXCEEDED")
    by_split = {
        split: sum(str(row.get("split")) == split for row in rows)
        for split in ("TRAIN", "VALIDATION")
    }
    if by_split["TRAIN"] != policy.planned_train_groups:
        failures.append("TRAIN_PLAN_NOT_80")
    if by_split["VALIDATION"] != policy.planned_validation_groups:
        failures.append("VALIDATION_PLAN_NOT_40")
    families = {str(row.get("structural_family")) for row in rows if row.get("structural_family")}
    if len(families) < policy.minimum_total_structural_families:
        failures.append("INSUFFICIENT_PLANNED_STRUCTURAL_FAMILIES")
    engineering = sum(bool(row.get("exposed_engineering")) for row in rows)
    if engineering > policy.max_exposed_engineering_groups:
        failures.append("EXPOSED_ENGINEERING_CAP_EXCEEDED")
    invalid_slots = [
        str(row.get("group_id"))
        for row in rows
        if row.get("intended_slot") not in {
            "RANKABLE_INTENDED",
            "CLEAN_CONTROL",
            "AMBIGUOUS_OR_INSUFFICIENT",
            "MISSING_OR_VALID_EXCEPTION",
            "MULTIFAULT_OR_UNSUPPORTED",
        }
    ]
    if invalid_slots:
        failures.append("UNREGISTERED_INTENDED_SLOT")
    return {
        "schema_version": policy.schema_version,
        "claim_status": "PROJECT_DESIGN",
        "status": "PASS" if not failures else "FAIL",
        "planned_groups": len(rows),
        "split_counts": by_split,
        "structural_family_count": len(families),
        "exposed_engineering_groups": engineering,
        "failures": failures,
        "outcomes_read": False,
        "policy": asdict(policy),
    }


def assess_r3(
    candidates: Iterable[Mapping[str, Any]],
    dependency_audit: Mapping[str, Any],
    *,
    policy: R3Policy | None = None,
) -> dict[str, Any]:
    """Assess supervised-data readiness without treating UNKNOWN as negative."""

    policy = policy or R3Policy()
    rows = list(candidates)
    dependencies = {
        str(row["group_id"]): row
        for row in dependency_audit.get("records", ())
        if isinstance(row, Mapping) and row.get("group_id")
    }
    groups: dict[str, list[Mapping[str, Any]]] = {}
    for row in rows:
        group_id = str(row.get("group_id", ""))
        groups.setdefault(group_id, []).append(row)
    strict: dict[str, dict[str, Any]] = {}
    excluded: dict[str, list[str]] = {}
    label_counts = {"VERIFIED_POSITIVE": 0, "VERIFIED_NEGATIVE": 0, "UNKNOWN": 0, "INVALID": 0}
    candidate_misses = 0
    forbidden_feature_fields = {"case_id", "recipe_id", "private_label", "gold", "correct_mechanism", "answer_hash"}
    shortcut_fields: set[str] = set()
    for group_id, group_rows in sorted(groups.items()):
        reasons: list[str] = []
        counts = {status: sum(str(row.get("label_status")) == status for row in group_rows) for status in label_counts}
        for status, count in counts.items():
            label_counts[status] += count
        positives = [row for row in group_rows if row.get("label_status") == "VERIFIED_POSITIVE"]
        negatives = [row for row in group_rows if row.get("label_status") == "VERIFIED_NEGATIVE"]
        if not positives:
            reasons.append("NO_VERIFIED_POSITIVE")
        elif len(positives) != 1:
            reasons.append("VERIFIED_POSITIVE_COUNT_NOT_ONE")
        if not negatives:
            reasons.append("NO_INDEPENDENTLY_EXCLUDED_NEGATIVE")
        if any(row.get("candidate_generation_miss") is True for row in group_rows):
            candidate_misses += 1
            reasons.append("CANDIDATE_GENERATION_MISS")
        if any(row.get("proof_identity_valid") is not True for row in positives + negatives):
            reasons.append("INVALID_OR_MISSING_CANDIDATE_PROOF")
        if any(row.get("source_provenance_valid") is not True for row in positives + negatives):
            reasons.append("SOURCE_PROVENANCE_NOT_VALID")
        if group_id not in dependencies:
            reasons.append("DEPENDENCY_COMPONENT_MISSING")
        for row in group_rows:
            fields = row.get("feature_fields", ())
            if isinstance(fields, (list, tuple, set)):
                shortcut_fields.update(str(field) for field in fields if str(field).lower() in forbidden_feature_fields)
        if reasons:
            excluded[group_id] = sorted(set(reasons))
        else:
            dependency = dependencies[group_id]
            strict[group_id] = {
                "split": str(dependency.get("split")),
                "component_id": str(dependency.get("component_id")),
                "structural_family": str(group_rows[0].get("structural_family", "")),
                "positive": len(positives),
                "negative": len(negatives),
                "unknown_excluded_from_loss": counts["UNKNOWN"],
            }

    by_split = {
        split: sum(row["split"] == split for row in strict.values())
        for split in ("TRAIN", "VALIDATION")
    }
    components = {
        split: {row["component_id"] for row in strict.values() if row["split"] == split}
        for split in ("TRAIN", "VALIDATION")
    }
    # Split integrity is a property of the complete dependency manifest, not
    # only of groups that survive label/candidate admission.  Otherwise a
    # candidate miss could hide a cross-split component by excluding the one
    # record that proves the overlap.
    declared_components = {
        split: {
            str(row.get("component_id"))
            for row in dependencies.values()
            if str(row.get("split")) == split and row.get("component_id")
        }
        for split in ("TRAIN", "VALIDATION")
    }
    structural_families = {row["structural_family"] for row in strict.values() if row["structural_family"]}
    failures: list[str] = []
    if dependency_audit.get("dependency_integrity") != "PASS":
        failures.append("DEPENDENCY_INTEGRITY_FAIL")
    if len(strict) < policy.minimum_strict_usable_total:
        failures.append("STRICT_USABLE_TOTAL_BELOW_45")
    if by_split["TRAIN"] < policy.minimum_strict_train:
        failures.append("STRICT_TRAIN_BELOW_30")
    if by_split["VALIDATION"] < policy.minimum_strict_validation:
        failures.append("STRICT_VALIDATION_BELOW_15")
    if len(components["TRAIN"]) < policy.minimum_train_components:
        failures.append("TRAIN_COMPONENT_DIVERSITY_INSUFFICIENT")
    if len(components["VALIDATION"]) < policy.minimum_validation_components:
        failures.append("VALIDATION_COMPONENT_DIVERSITY_INSUFFICIENT")
    component_overlap = declared_components["TRAIN"] & declared_components["VALIDATION"]
    if component_overlap:
        failures.append("TRAIN_VALIDATION_COMPONENT_OVERLAP")
    if len(structural_families) < policy.minimum_total_structural_families:
        failures.append("STRICT_STRUCTURAL_FAMILY_DIVERSITY_INSUFFICIENT")
    if policy.require_candidate_miss_zero and candidate_misses:
        failures.append("CANDIDATE_GENERATION_MISS_PRESENT")
    if shortcut_fields:
        failures.append("FORBIDDEN_IDENTITY_OR_GOLD_FEATURE")

    return {
        "schema_version": policy.schema_version,
        "claim_status": "MEASURED_FROM_ADMISSION_RECORDS",
        "status": "PASS" if not failures else "FAIL",
        "model_fit_authorized": not failures,
        "candidate_claims": len(rows),
        "groups_total": len(groups),
        "strict_usable_groups": len(strict),
        "strict_split_counts": by_split,
        "component_counts": {key: len(value) for key, value in components.items()},
        "declared_component_counts": {
            key: len(value) for key, value in declared_components.items()
        },
        "cross_split_component_ids": sorted(component_overlap),
        "strict_structural_family_count": len(structural_families),
        "candidate_generation_miss_groups": candidate_misses,
        "label_counts": label_counts,
        "unknown_candidates_excluded_from_supervised_loss": label_counts["UNKNOWN"],
        "excluded_groups": excluded,
        "forbidden_feature_fields": sorted(shortcut_fields),
        "failures": failures,
        "policy": asdict(policy),
    }
