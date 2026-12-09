from __future__ import annotations

from dataclasses import replace
import hashlib
import json
from pathlib import Path

import pytest

from research.independent_engine_v1 import benchmark_readiness as readiness


def _canonical_digest(value: object) -> str:
    return hashlib.sha256(json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str,
    ).encode("ascii")).hexdigest()


def _file_hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _actual_pipeline_artifact() -> dict:
    value = {
        "schema_version": "datasentinel-independent-engine-gate-b-actual-pipeline-1.0.0",
        "claim_status": "MEASURED",
        "run_id": "UNIT-B-T-ACTUAL-PIPELINE",
        "gate_layer": "B-T",
        "technical_status": "PASS_ACTUAL_PIPELINE",
        "scope": "ACTUAL_ISOLATED_PIPELINE_POSTGRESQL_ONE_WAY_SCORING",
        "benchmark_or_training_run": False,
        "protocol_binding": {
            "protocol_id": "IEV1-20261204-01",
            "amendment_id": "IEV1-GATE-B-AMENDMENT-02",
            "protocol_sha256": _file_hash(readiness.PROTOCOL_PATH),
            "amendment_sha256": _file_hash(readiness.AMENDMENT_PATH),
        },
        "technical_checks": {
            name: True for name in readiness._REQUIRED_TECHNICAL_CHECKS
        },
        "actual_pipeline": {
            "isolated_role_processes": 4,
            "postgresql_receipt_graphs": 1,
            "locked_prediction_bundles": 1,
            "negative_access_attempts": 5,
            "runtime_reference_accesses": 0,
            "runtime_private_label_accesses": 0,
            "runtime_reference_sql_accesses": 0,
            "evaluator_verdict_creation_count": 0,
            "source_write_attempts": 0,
            "prediction_commitment_precedes_reference_access": True,
        },
    }
    value["artifact_commitment_sha256"] = _canonical_digest(value)
    return value


def _write_json(path: Path, value: dict) -> Path:
    path.write_text(json.dumps(value, sort_keys=True), encoding="utf-8")
    return path


def _strict_manifest() -> dict:
    groups = []
    for index, blueprint in enumerate(readiness.structural_blueprints()):
        groups.append({
            "group_id": f"UNIT-METADATA-{index:03d}",
            "blueprint_id": blueprint.blueprint_id,
            "structural_fingerprint": blueprint.structural_fingerprint,
            "family": blueprint.family,
            "split": blueprint.split,
            "dependency_component_id": blueprint.dependency_component_id,
            "rights_audit": {
                "status": "PASS",
                "data_class": "PROJECT_AUTHORED_SYNTHETIC",
                "redistribution_allowed": True,
                "manifest_sha256": "1" * 64,
            },
            "reference_audit": {
                "status": "PASS",
                "independent_contract_calculation": True,
                "reference_sql_used_as_repair": False,
                "committed_before_prediction": True,
                "commitment_sha256": "2" * 64,
            },
            "leakage_audit": {
                "status": "PASS",
                "runtime_gold_accesses": 0,
                "runtime_private_label_accesses": 0,
                "runtime_reference_sql_accesses": 0,
                "post_replay_features_present": False,
                "prediction_committed_before_scoring": True,
            },
            "label_admission": {
                "status": "PASS",
                "label": "VERIFIED_POSITIVE" if index % 2 == 0 else "VERIFIED_NEGATIVE",
                "candidate_local_proof_valid": True,
                "signed_receipt_graph_valid": True,
                "same_transaction_snapshot_valid": True,
                "unknown_treated_as_negative": False,
            },
        })
    return {"groups": groups}


def test_locked_rehearsal_cannot_open_benchmark_materialization() -> None:
    with pytest.raises(readiness.BenchmarkGateBlocked):
        readiness.require_actual_pipeline_b_t_pass(
            readiness.ROOT
            / "runs"
            / "20261205_independent_engine_trust_custody_01"
            / "gate_b_custody.json"
        )


def test_actual_pipeline_guard_rejects_status_flags_without_committed_evidence(tmp_path: Path) -> None:
    value = _actual_pipeline_artifact()
    value["technical_status"] = "PASS_SOFTWARE_BOUNDARY_REHEARSAL"
    # Deliberately retain the old commitment to prove a status edit cannot be
    # accepted. Recommitting the rehearsal would still fail the exact status.
    path = _write_json(tmp_path / "gate_b.json", value)
    with pytest.raises(readiness.BenchmarkGateBlocked, match="ARTIFACT_COMMITMENT_INVALID"):
        readiness.require_actual_pipeline_b_t_pass(path)

    value["artifact_commitment_sha256"] = _canonical_digest({
        key: item for key, item in value.items() if key != "artifact_commitment_sha256"
    })
    _write_json(path, value)
    with pytest.raises(readiness.BenchmarkGateBlocked, match="ACTUAL_PIPELINE_STATUS_REQUIRED"):
        readiness.require_actual_pipeline_b_t_pass(path)


def test_guarded_request_requires_actual_pipeline_and_respects_80_40_60_caps(tmp_path: Path) -> None:
    path = _write_json(tmp_path / "actual.json", _actual_pipeline_artifact())
    request = readiness.guarded_materialization_request(
        path, requested_train_groups=30, requested_validation_groups=15,
    )
    assert request["claim_status"] == "PROJECT_DESIGN"
    assert request["requested"] == {"TRAIN": 30, "VALIDATION": 15, "PILOT": 0}
    assert request["caps"] == {"TRAIN": 80, "VALIDATION": 40, "PILOT": 60}
    assert request["worlds_materialized"] == 0
    assert request["models_fitted"] == 0
    with pytest.raises(ValueError, match="TRAIN_GROUP_REQUEST_OUT_OF_BOUNDS"):
        readiness.guarded_materialization_request(
            path, requested_train_groups=81, requested_validation_groups=15,
        )
    with pytest.raises(ValueError, match="INSUFFICIENT_UNIQUE_TRAIN_BLUEPRINTS"):
        readiness.guarded_materialization_request(
            path, requested_train_groups=31, requested_validation_groups=15,
        )


def test_blueprints_are_structurally_unique_component_split_and_cover_f01_f05() -> None:
    audit = readiness.audit_blueprint_plan()
    assert audit["status"] == "PASS_DESIGN_ONLY"
    assert audit["blueprint_count"] == 45
    assert audit["unique_structural_fingerprints"] == 45
    assert audit["split_counts"] == {"TRAIN": 30, "VALIDATION": 15}
    assert all(value == {"TRAIN": 6, "VALIDATION": 3} for value in audit["family_split_counts"].values())
    assert set(audit["dependency_components"]["TRAIN"]).isdisjoint(
        audit["dependency_components"]["VALIDATION"]
    )
    assert audit["worlds_materialized"] == 0


def test_blueprint_audit_rejects_id_schema_seed_style_structural_clone() -> None:
    rows = list(readiness.structural_blueprints())
    rows[-1] = replace(
        rows[0],
        blueprint_id="IE1-BP-RENAMED-ID-ONLY",
        split="VALIDATION",
        dependency_component_id="VALIDATION-COMP-3",
    )
    audit = readiness.audit_blueprint_plan(rows)
    assert audit["status"] == "FAIL_DESIGN"
    assert "STRUCTURAL_TEMPLATE_CLONE_DETECTED" in audit["reasons"]


def test_b_d_audit_passes_strict_metadata_and_unknown_is_not_negative(tmp_path: Path) -> None:
    path = _write_json(tmp_path / "actual.json", _actual_pipeline_artifact())
    manifest = _strict_manifest()
    passed = readiness.audit_b_d_manifest(manifest, artifact_path=path)
    assert passed["status"] == "PASS"
    assert passed["strict_usable_groups"] == 45
    assert passed["strict_split_counts"] == {"TRAIN": 30, "VALIDATION": 15}
    assert passed["strict_family_counts"] == {family: 9 for family in readiness.FAMILIES}

    manifest["groups"][0]["label_admission"] = {
        "status": "NOT_ADMITTED",
        "label": "UNKNOWN",
        "candidate_local_proof_valid": False,
        "signed_receipt_graph_valid": False,
        "same_transaction_snapshot_valid": False,
        "unknown_treated_as_negative": False,
    }
    failed = readiness.audit_b_d_manifest(manifest, artifact_path=path)
    assert failed["status"] == "FAIL"
    assert failed["strict_usable_groups"] == 44
    assert failed["unknown_count"] == 1
    assert failed["unknown_treated_as_negative"] is False
    assert failed["model_fit_authorized"] is False


def test_b_d_audit_blocks_reference_sql_leakage_rights_and_component_overlap(tmp_path: Path) -> None:
    path = _write_json(tmp_path / "actual.json", _actual_pipeline_artifact())
    manifest = _strict_manifest()
    manifest["groups"][0]["reference_audit"]["reference_sql_used_as_repair"] = True
    manifest["groups"][1]["leakage_audit"]["runtime_private_label_accesses"] = 1
    manifest["groups"][2]["rights_audit"]["redistribution_allowed"] = False
    manifest["groups"][-1]["dependency_component_id"] = "TRAIN-COMP-1"
    result = readiness.audit_b_d_manifest(manifest, artifact_path=path)
    assert result["status"] == "FAIL"
    assert any("REFERENCE_VALIDITY_FAILED" in reason for reason in result["reasons"])
    assert any("LEAKAGE_AUDIT_FAILED" in reason for reason in result["reasons"])
    assert any("RIGHTS_AUDIT_FAILED" in reason for reason in result["reasons"])
    assert "DEPENDENCY_COMPONENT_SPLIT_LEAKAGE" in result["reasons"]
    assert result["model_fit_authorized"] is False
    assert result["pilot_authorized"] is False
