from __future__ import annotations

from collections import Counter
from copy import deepcopy
import json
from pathlib import Path

from research.independent_engine_v1.compiler import compile_candidate_action
from research.independent_engine_v1.public import derive_public_candidates, digest
from research.structural_diversity_v1 import (
    DOMAINS,
    FAMILIES,
    diversity_cases,
    static_concordance,
)


ROOT = Path(__file__).resolve().parents[1]


def _incident(case: object) -> dict:
    value = {
        "incident_id": case.incident_id,
        "source": {
            "connector_id": "SD-R3-STATIC-TEST",
            "snapshot_id": "SD-R3-STATIC-SNAPSHOT",
            "snapshot_digest": "1" * 64,
            "catalog_digest": "2" * 64,
            "source_type": "SYNTHETIC_LOCAL",
        },
        "observed_sql": case.observed_sql,
        "contract": deepcopy(case.contract),
        "symptom": {
            "target_metric": case.target_metric,
            "state": "TARGET_DISCREPANT",
            "observed_result_digest": "3" * 64,
            "authorized_expected_result": None,
        },
        "authorized_evidence": deepcopy(case.authorized_evidence),
        "registration": {
            "plan_id": "PLAN-" + case.incident_id,
            "contract_version": case.contract["contract_id"],
            "registered_at_utc": "2026-12-06T00:00:00+00:00",
            "allowed_families": list(FAMILIES),
        },
    }
    assert digest(value["contract"])
    return value


def test_design_has_six_real_dependency_components_and_full_family_coverage() -> None:
    cases = diversity_cases()
    assert len(cases) == 30
    assert Counter(case.split for case in cases) == {"TRAIN": 20, "VALIDATION": 10}
    assert Counter(case.family for case in cases) == {family: 6 for family in FAMILIES}
    assert len({case.actual_structural_fingerprint for case in cases}) == 30
    for domain in DOMAINS:
        rows = [case for case in cases if case.parent_world_id.endswith(domain.domain_id)]
        assert {case.family for case in rows} == set(FAMILIES)
        assert {case.dependency_component_id for case in rows} == {domain.component_id}
        assert all(case.split == domain.split for case in rows)


def test_static_concordance_checks_all_registry_records_and_fails_closed_on_unknown() -> None:
    registry = json.loads((
        ROOT / "runs/20261206_fresh_development_reproducibility_01/GLOBAL_BENCHMARK_REGISTRY.json"
    ).read_text(encoding="utf-8"))
    audit = static_concordance(registry["designs"])
    assert audit["status"] == "PASS"
    assert audit["registry_records_checked"] == 810
    assert audit["historical_incomplete_or_unknown_records"] == 120
    assert audit["global_zero_overlap_claim"] == "NOT_VERIFIED_HISTORICAL_IDENTITY_GAPS"
    assert audit["current_registry_structural_signature_overlaps"] == []
    assert len(audit["projected_dependency_graph"]["TRAIN_components"]) == 4
    assert len(audit["projected_dependency_graph"]["VALIDATION_components"]) == 2
    assert audit["projected_dependency_graph"]["component_overlap"] == []
    assert all(audit["normalizer_controls"].values())


def test_every_family_has_a_candidate_local_compiler_path_without_reference_input() -> None:
    for case in diversity_cases():
        incident = _incident(case)
        candidates = derive_public_candidates(incident)
        positives = [row for row in candidates if row["family"] == case.family]
        assert len(positives) == 1, case.blueprint_id
        compiled = compile_candidate_action(incident, positives[0])
        assert compiled.status == "COMPILED", (case.blueprint_id, compiled.reason)
        assert compiled.candidate_local is True
        assert compiled.actions
        assert all("reference" not in action.sql.lower() for action in compiled.actions)
