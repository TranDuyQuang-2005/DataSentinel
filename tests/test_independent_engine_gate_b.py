from __future__ import annotations

import json
from pathlib import Path

from research.independent_engine_v1 import preflight


def _role(role: str) -> dict:
    checks = {
        "allowed_paths_readable": True,
        "forbidden_paths_denied": True,
        "root_filesystem_read_only": True,
        "tmpfs_write_available": True,
        "docker_socket_absent": True,
        "non_root_identity": True,
        "role_code_inventory_exact": True,
        "sensitive_environment_keys_absent": True,
    }
    forbidden = []
    if role == "runtime":
        forbidden = [
            {"path": path, "readable": False, "errno": 2}
            for path in (
                "/custody/vault/reference_commitment.json",
                "/custody/evaluator/private_labels.json",
                "/custody/evaluator/evaluator_credential",
                "/workspace/research/private",
                "/workspace/reference_sql",
            )
        ]
    networks = {
        "runtime": ["runtime-broker"],
        "broker": ["broker-vault", "runtime-broker"],
        "custodian": ["broker-vault", "vault-evaluator"],
        "evaluator": ["vault-evaluator"],
    }[role]
    return {
        "container_exit_code": 0,
        "networks": networks,
        "expected_networks": networks,
        "mounts": [
            {"destination": f"/custody/{role}", "type": "bind", "read_write": False},
            {"destination": "/mnt/public", "type": "bind", "read_write": False},
        ],
        "host_boundary": {
            "read_only_rootfs": True,
            "cap_drop": ["ALL"],
            "security_opt": ["no-new-privileges:true"],
        },
        "probe": {
            "role": role,
            "uid": 65532,
            "status": "PASS",
            "checks": checks,
            "forbidden_access": forbidden,
            "sensitive_environment_keys": [],
        },
    }


def _artifact() -> dict:
    technical = {
        "separate_container_mounts_verified": True,
        "runtime_gold_reference_private_evaluator_access_denied": True,
        "separate_credentials_verified_by_distinct_digest": True,
        "internal_network_topology_verified": True,
        "docker_socket_absent_all_roles": True,
        "non_root_read_only_no_new_privileges_all_roles": True,
    }
    value = {
        "schema_version": "datasentinel-independent-engine-gate-b-custody-1.0.0",
        "claim_status": "MEASURED",
        "technical_status": "PASS_SOFTWARE_BOUNDARY_REHEARSAL",
        "gate_b_status": "BLOCKED_INDEPENDENT_CUSTODIAN",
        "real_private_labels_used": False,
        "real_reference_sql_used": False,
        "real_gold_used": False,
        "benchmark_or_training_run": False,
        "independent_custodian_verified": False,
        "independent_human_reviewer_count": 0,
        "docker": {
            "daemon_reachable": True,
            "version_exit_code": 0,
            "daemon_info_exit_code": 0,
            "context_exit_code": 0,
            "context": "desktop-linux",
            "client_version": "29.5.3",
            "server_version": "29.5.3",
            "image_id": "sha256:" + "1" * 64,
        },
        "credential_bindings": {
            "all_role_digests_unique": True,
            "secret_values_persisted": False,
        },
        "technical_checks": technical,
        "roles": {role: _role(role) for role in ("runtime", "broker", "custodian", "evaluator")},
        "commands": [{"command_id": "actual", "exit_code": 0}],
        "cleanup": {"ephemeral_canary_directory_removed": True},
    }
    value["artifact_commitment_sha256"] = preflight._canonical_digest(value)
    return value


def _write(path: Path, value: dict) -> None:
    path.write_text(json.dumps(value, sort_keys=True), encoding="utf-8")


def test_missing_or_self_declared_artifact_fails_closed(tmp_path: Path) -> None:
    missing = preflight._verified_custody_evidence(tmp_path / "missing.json")
    assert missing["software_boundary_verified"] is False
    value = _artifact()
    value["technical_checks"]["separate_container_mounts_verified"] = False
    path = tmp_path / "forged.json"
    _write(path, value)
    forged = preflight._verified_custody_evidence(path)
    assert forged["commitment_valid"] is False
    assert forged["software_boundary_verified"] is False


def test_runtime_readable_private_path_invalidates_boundary(tmp_path: Path) -> None:
    value = _artifact()
    value["roles"]["runtime"]["probe"]["forbidden_access"][0]["readable"] = True
    value["artifact_commitment_sha256"] = preflight._canonical_digest({
        key: item for key, item in value.items() if key != "artifact_commitment_sha256"
    })
    path = tmp_path / "runtime-leak.json"
    _write(path, value)
    result = preflight._verified_custody_evidence(path)
    assert result["commitment_valid"] is True
    assert result["runtime_negative_access_verified"] is False
    assert result["software_boundary_verified"] is False


def test_measured_software_boundary_does_not_self_create_custodian(
    tmp_path: Path, monkeypatch,
) -> None:
    path = tmp_path / "valid.json"
    _write(path, _artifact())
    result = preflight._verified_custody_evidence(path)
    assert result["software_boundary_verified"] is True
    assert result["runtime_negative_access_verified"] is True
    assert result["independent_custodian_verified"] is False
    monkeypatch.setattr(preflight, "GATE_B_CUSTODY_ARTIFACT", path)
    full = preflight.build_preflight()
    assert full["gate_b"]["status"] == "BLOCKED_INDEPENDENT_CUSTODIAN"
    assert full["gate_b"]["process_isolation"]["separate_os_user_or_container_mounts"] is True
    assert full["gate_b"]["process_isolation"]["independent_world_author_or_custodian"] is False
    assert full["human_reviewer_count"] == 0


def test_handoff_compose_has_role_specific_internal_networks_and_no_docker_socket() -> None:
    path = Path("deploy/independent_engine_v1_custody/compose.custody.yaml")
    body = path.read_text(encoding="utf-8")
    assert "runtime-boundary:" in body
    assert "broker-boundary:" in body
    assert "custodian-boundary:" in body
    assert "evaluator-boundary:" in body
    assert "runtime_broker: {internal: true}" in body
    assert "broker_vault: {internal: true}" in body
    assert "vault_evaluator: {internal: true}" in body
    assert "/var/run/docker.sock" not in body
    assert "/evaluator:/custody/evaluator:ro" in body
    runtime_section = body.split("runtime-boundary:", 1)[1].split("broker-boundary:", 1)[0]
    assert "private_labels.json:/custody" not in runtime_section
    assert "reference_commitment.json:/custody" not in runtime_section
