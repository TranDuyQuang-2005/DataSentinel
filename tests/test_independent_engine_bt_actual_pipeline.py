from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path

import pytest

from research.independent_engine_v1.benchmark_readiness import (
    DEFAULT_GATE_B_ACTUAL_ARTIFACT,
    require_actual_pipeline_b_t_pass,
)


ROOT = Path(__file__).resolve().parents[1]


def _canonical_digest(value: object) -> str:
    return sha256(json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str,
    ).encode("ascii")).hexdigest()


def test_amendment_lock_precedes_actual_pipeline_run() -> None:
    attestation = json.loads((
        ROOT / "research/protocol/independent_engine_gate_b_amendment_02_attestation.json"
    ).read_text(encoding="utf-8"))
    assert attestation["amendment_lock_commit"] == "c6e6e9cf75d5700782172a7e7e338ae8e8b7b27e"
    assert attestation["new_worlds_materialized_before_lock"] == 0
    assert attestation["model_fits_before_lock"] == 0
    assert attestation["new_pilot_groups_opened_before_lock"] == 0


def test_runtime_image_inventory_is_oracle_blind() -> None:
    dockerfile = (
        ROOT / "deploy/independent_engine_v1_bt/Dockerfile.runtime"
    ).read_text(encoding="utf-8")
    assert "minimal_package_init.py" in dockerfile
    assert "public.py" in dockerfile
    for forbidden in (
        "admission.py", "scoring.py", "engineering.py", "generator",
        "reference_sql", "private_label", "broker.py", "compiler.py",
    ):
        assert forbidden not in dockerfile.lower()
    role = (
        ROOT / "deploy/independent_engine_v1_bt/runtime_role.py"
    ).read_text(encoding="utf-8")
    assert "from research.independent_engine_v1.public import" in role
    assert "psycopg" not in role


def test_actual_pipeline_artifact_is_committed_and_opens_only_b_d() -> None:
    if not DEFAULT_GATE_B_ACTUAL_ARTIFACT.is_file():
        pytest.skip("ACTUAL_B_T_PIPELINE_NOT_EXECUTED")
    value = json.loads(DEFAULT_GATE_B_ACTUAL_ARTIFACT.read_text(encoding="utf-8"))
    body = dict(value)
    commitment = body.pop("artifact_commitment_sha256")
    assert commitment == _canonical_digest(body)
    assert value["technical_status"] == "PASS_ACTUAL_PIPELINE"
    assert value["benchmark_or_training_run"] is False
    assert value["new_worlds_materialized"] == 0
    assert value["model_fit_count"] == 0
    assert value["pilot_groups_opened"] == 0
    assert value["b_i_status"] == "BLOCKED_NO_REAL_INDEPENDENT_CUSTODIAN"
    assert value["human_reviewer_count"] == 0
    assert value["private_reference_persisted"] is False
    assert value["reference_sql_persisted"] is False
    assert value["secret_values_persisted"] is False
    assert all(value["technical_checks"].values())
    authorization = require_actual_pipeline_b_t_pass(DEFAULT_GATE_B_ACTUAL_ARTIFACT)
    assert authorization.run_id == value["run_id"]


def test_runtime_container_has_only_public_identity_and_output_mounts() -> None:
    if not DEFAULT_GATE_B_ACTUAL_ARTIFACT.is_file():
        pytest.skip("ACTUAL_B_T_PIPELINE_NOT_EXECUTED")
    value = json.loads(DEFAULT_GATE_B_ACTUAL_ARTIFACT.read_text(encoding="utf-8"))
    runtime = value["container_inventory"]["runtime"]
    destinations = {row["destination"] for row in runtime["mounts"]}
    assert destinations == {
        "/exchange/public/public_incident.json",
        "/exchange/runtime",
        "/run/secrets/runtime_identity",
    }
    assert runtime["network_mode"] == "none"
    assert runtime["user"] == "65532:65532"
    assert runtime["readonly_rootfs"] is True
    assert "/var/run/docker.sock" not in destinations
