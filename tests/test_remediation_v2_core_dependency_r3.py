from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path

from research.remediation_v2_core import (
    DependencyInput,
    R3Policy,
    assess_capacity_plan,
    assess_r3,
    audit_dependencies,
)


ROOT = Path(__file__).resolve().parents[1]


def _o2c_direct() -> list[dict]:
    rows = json.loads(
        (ROOT / "data/derived/independent_science/public_incidents.json").read_text(encoding="utf-8")
    )["incidents"]
    return [
        row for row in rows
        if row["contract"]["pipeline"] == "O2C"
        and not row["observed_sql"].lstrip().lower().startswith("with")
    ]


def test_public_near_duplicate_structure_and_affine_observations_cannot_cross_split():
    first, second = _o2c_direct()[:2]
    audit = audit_dependencies([
        DependencyInput(
            "G-A",
            "TRAIN",
            first["observed_sql"],
            first["contract"],
            observable_rows=[{"order_id": "A", "amount": 10}, {"order_id": "B", "amount": 20}],
        ),
        DependencyInput(
            "G-B",
            "VALIDATION",
            second["observed_sql"],
            second["contract"],
            observable_rows=[{"order_id": "X", "amount": 110}, {"order_id": "Y", "amount": 210}],
        ),
    ])

    assert audit["dependency_integrity"] == "FAIL"
    assert audit["component_count"] == 1
    assert list(audit["cross_split_component_overlaps"].values()) == [["TRAIN", "VALIDATION"]]
    reasons = audit["pair_links"][0]["reasons"]
    assert "NEAR_DUPLICATE_STRUCTURE" in reasons
    assert "RENAMED_OR_AFFINE_OBSERVABLE_SHAPE" in reasons
    assert audit["outcomes_or_hidden_labels_read"] is False


def test_contract_bridge_topology_is_not_collapsed_by_same_projection_wrapper():
    simple_contract = {
        "contract_id": "SIMPLE",
        "relations": [
            {"role": "P", "kind": "PARENT", "table": "parent_a", "key_columns": ["id"]},
            {"role": "C", "kind": "CHILD", "table": "child_a", "key_columns": ["id"]},
        ],
        "metrics": [{"metric_id": "m", "source_roles": ["C"]}],
    }
    bridge_contract = {
        "contract_id": "BRIDGE",
        "relations": [
            {"role": "P", "kind": "PARENT", "table": "parent_b", "key_columns": ["id"]},
            {"role": "B", "kind": "BRIDGE", "table": "bridge_b", "key_columns": ["id", "fact_id"]},
            {"role": "F", "kind": "FACT", "table": "fact_b", "key_columns": ["fact_id"]},
        ],
        "metrics": [{"metric_id": "m", "source_roles": ["F"]}],
    }
    audit = audit_dependencies([
        DependencyInput("S", "TRAIN", "WITH x AS (SELECT id, 1 AS m FROM parent_a) SELECT * FROM x", simple_contract),
        DependencyInput("B", "TRAIN", "WITH x AS (SELECT id, 1 AS m FROM parent_b) SELECT * FROM x", bridge_contract),
    ])
    assert audit["component_count"] == 2
    assert audit["pair_links"] == []


def test_capacity_plan_is_outcome_blind_and_enforces_80_40_six_families_and_caps():
    planned = []
    for index in range(120):
        planned.append({
            "group_id": f"PLAN-{index:03d}",
            "split": "TRAIN" if index < 80 else "VALIDATION",
            "structural_family": f"STRUCT-{index % 6}",
            "intended_slot": "RANKABLE_INTENDED" if index < 90 else "CLEAN_CONTROL",
            "exposed_engineering": index < 24,
        })
    result = assess_capacity_plan(planned)

    assert result["status"] == "PASS"
    assert result["planned_groups"] == 120
    assert result["split_counts"] == {"TRAIN": 80, "VALIDATION": 40}
    assert result["outcomes_read"] is False

    planned[-1] = {**planned[-1], "structural_family": None, "intended_slot": "UNREGISTERED"}
    failed = assess_capacity_plan(planned[:-40])
    assert failed["status"] == "FAIL"
    assert "VALIDATION_PLAN_NOT_40" in failed["failures"]


def _dependency_records(groups: list[tuple[str, str, str]]) -> dict:
    return {
        "dependency_integrity": "PASS",
        "records": [
            {
                "group_id": group_id,
                "split": split,
                "component_id": component,
            }
            for group_id, split, component in groups
        ],
    }


def _candidate_rows(groups: list[tuple[str, str, str]]) -> list[dict]:
    rows: list[dict] = []
    for index, (group_id, _split, _component) in enumerate(groups):
        common = {
            "group_id": group_id,
            "structural_family": f"STRUCT-{index % 6}",
            "proof_identity_valid": True,
            "source_provenance_valid": True,
            "candidate_generation_miss": False,
            "feature_fields": ["graph_distance", "evidence_support"],
        }
        rows.extend([
            {**common, "candidate_id": f"{group_id}-P", "label_status": "VERIFIED_POSITIVE"},
            {**common, "candidate_id": f"{group_id}-N", "label_status": "VERIFIED_NEGATIVE"},
            {**common, "candidate_id": f"{group_id}-U", "label_status": "UNKNOWN"},
        ])
    return rows


def test_r3_passes_only_grouped_candidate_proof_and_excludes_unknown_from_loss():
    groups = [
        ("TR-1", "TRAIN", "C-TR-1"),
        ("TR-2", "TRAIN", "C-TR-2"),
        ("TR-3", "TRAIN", "C-TR-3"),
        ("VA-1", "VALIDATION", "C-VA-1"),
        ("VA-2", "VALIDATION", "C-VA-2"),
        ("VA-3", "VALIDATION", "C-VA-3"),
    ]
    policy = R3Policy(
        minimum_total_structural_families=6,
        minimum_strict_usable_total=6,
        minimum_strict_train=3,
        minimum_strict_validation=3,
        minimum_train_components=3,
        minimum_validation_components=2,
    )
    result = assess_r3(_candidate_rows(groups), _dependency_records(groups), policy=policy)

    assert result["status"] == "PASS"
    assert result["model_fit_authorized"] is True
    assert result["strict_usable_groups"] == 6
    assert result["unknown_candidates_excluded_from_supervised_loss"] == 6
    assert result["label_counts"] == {
        "VERIFIED_POSITIVE": 6,
        "VERIFIED_NEGATIVE": 6,
        "UNKNOWN": 6,
        "INVALID": 0,
    }


def test_r3_fails_cross_split_dependency_candidate_miss_and_identity_shortcut():
    groups = [
        ("TR-1", "TRAIN", "C-SHARED"),
        ("TR-2", "TRAIN", "C-TR-2"),
        ("TR-3", "TRAIN", "C-TR-3"),
        ("VA-1", "VALIDATION", "C-SHARED"),
        ("VA-2", "VALIDATION", "C-VA-2"),
        ("VA-3", "VALIDATION", "C-VA-3"),
    ]
    rows = _candidate_rows(groups)
    rows[0] = {**rows[0], "candidate_generation_miss": True, "feature_fields": ["recipe_id"]}
    dependency = _dependency_records(groups)
    dependency["dependency_integrity"] = "FAIL"
    policy = replace(
        R3Policy(),
        minimum_total_structural_families=1,
        minimum_strict_usable_total=5,
        minimum_strict_train=2,
        minimum_strict_validation=3,
        minimum_train_components=2,
        minimum_validation_components=2,
    )
    result = assess_r3(rows, dependency, policy=policy)

    assert result["status"] == "FAIL"
    assert result["model_fit_authorized"] is False
    assert "DEPENDENCY_INTEGRITY_FAIL" in result["failures"]
    assert "TRAIN_VALIDATION_COMPONENT_OVERLAP" in result["failures"]
    assert "CANDIDATE_GENERATION_MISS_PRESENT" in result["failures"]
    assert "FORBIDDEN_IDENTITY_OR_GOLD_FEATURE" in result["failures"]
    assert result["forbidden_feature_fields"] == ["recipe_id"]


def test_r3_excludes_multicausal_group_with_multiple_verified_positives():
    groups = [("TR-MULTI", "TRAIN", "C-TR-MULTI")]
    rows = _candidate_rows(groups)
    rows.insert(1, {**rows[0], "candidate_id": "TR-MULTI-P2"})
    policy = replace(
        R3Policy(),
        minimum_total_structural_families=1,
        minimum_strict_usable_total=1,
        minimum_strict_train=1,
        minimum_strict_validation=0,
        minimum_train_components=1,
        minimum_validation_components=0,
    )
    result = assess_r3(rows, _dependency_records(groups), policy=policy)

    assert "TR-MULTI" in result["excluded_groups"]
    assert "VERIFIED_POSITIVE_COUNT_NOT_ONE" in result["excluded_groups"]["TR-MULTI"]
