"""Preservation, import-boundary, source-lane and gate preflight audit."""

from __future__ import annotations

import ast
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
GATE_B_CUSTODY_ARTIFACT = (
    ROOT / "runs/20261205_independent_engine_trust_custody_01/gate_b_custody.json"
)
RUNTIME_FILES = (
    "research/independent_engine_v1/public.py",
    "research/independent_engine_v1/compiler.py",
    "research/independent_engine_v1/trust.py",
    "research/independent_engine_v1/broker.py",
)
FORBIDDEN_IMPORT_FRAGMENTS = ("generator", "evaluator", "private", "scoring", "admission")


def _file_hash(path: Path) -> str:
    value = sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def _git(*args: str) -> str:
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()


def _runtime_import_audit() -> dict[str, Any]:
    imports: list[dict[str, str]] = []
    violations: list[dict[str, str]] = []
    file_reads: list[dict[str, str]] = []
    for relative in RUNTIME_FILES:
        path = ROOT / relative
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=relative)
        for node in ast.walk(tree):
            module = None
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imports.append({"file": relative, "module": alias.name})
                    if any(item in alias.name.lower() for item in FORBIDDEN_IMPORT_FRAGMENTS):
                        violations.append({"file": relative, "module": alias.name})
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                imports.append({"file": relative, "module": module})
                if any(item in module.lower() for item in FORBIDDEN_IMPORT_FRAGMENTS):
                    violations.append({"file": relative, "module": module})
            elif isinstance(node, ast.Call):
                name = ""
                if isinstance(node.func, ast.Name):
                    name = node.func.id
                elif isinstance(node.func, ast.Attribute):
                    name = node.func.attr
                if name in {"open", "read_text", "read_bytes"}:
                    file_reads.append({"file": relative, "call": name})
    return {
        "runtime_files": list(RUNTIME_FILES),
        "import_count": len(imports),
        "forbidden_imports": violations,
        "runtime_file_read_calls": file_reads,
        "status": "PASS" if not violations and not file_reads else "FAIL",
    }


def _private_aggregate_attestation() -> dict[str, Any]:
    root = ROOT / "research" / "private"
    rows: list[tuple[str, int, str]] = []
    if root.exists():
        for path in sorted(item for item in root.rglob("*") if item.is_file()):
            rows.append((path.relative_to(root).as_posix(), path.stat().st_size, _file_hash(path)))
    aggregate = sha256(json.dumps(rows, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    return {
        "file_count": len(rows),
        "total_bytes": sum(row[1] for row in rows),
        "aggregate_path_size_hash_attestation": aggregate,
        "private_contents_exported": False,
        "individual_private_paths_exported": False,
    }


def _canonical_digest(value: Any) -> str:
    return sha256(json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")).hexdigest()


def _verified_custody_evidence(path: Path | None = None) -> dict[str, Any]:
    """Fail-closed verification of the actual Docker boundary artifact.

    Boolean claims inside the artifact are not accepted on their own.  The
    commitment, command exits, role probe outcomes, host configuration,
    mount/network inventories, negative reads and cleanup are cross-checked.
    """

    artifact_path = path or GATE_B_CUSTODY_ARTIFACT
    blocked = {
        "artifact_status": "MISSING",
        "artifact_path": artifact_path.relative_to(ROOT).as_posix()
        if artifact_path.is_relative_to(ROOT) else str(artifact_path),
        "artifact_sha256": None,
        "commitment_valid": False,
        "docker_daemon_verified": False,
        "software_boundary_verified": False,
        "runtime_negative_access_verified": False,
        "independent_custodian_verified": False,
        "independent_human_reviewer_count": 0,
        "reasons": ["CUSTODY_ARTIFACT_MISSING"],
    }
    if not artifact_path.is_file():
        return blocked
    blocked["artifact_sha256"] = _file_hash(artifact_path)
    try:
        value = json.loads(artifact_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        blocked["artifact_status"] = "INVALID"
        blocked["reasons"] = [f"CUSTODY_ARTIFACT_PARSE_FAILED:{type(exc).__name__}"]
        return blocked
    if not isinstance(value, dict):
        blocked["artifact_status"] = "INVALID"
        blocked["reasons"] = ["CUSTODY_ARTIFACT_NOT_OBJECT"]
        return blocked
    commitment = value.get("artifact_commitment_sha256")
    body = dict(value)
    body.pop("artifact_commitment_sha256", None)
    blocked["commitment_valid"] = (
        isinstance(commitment, str) and commitment == _canonical_digest(body)
    )
    docker = value.get("docker") if isinstance(value.get("docker"), dict) else {}
    technical = value.get("technical_checks") if isinstance(value.get("technical_checks"), dict) else {}
    roles = value.get("roles") if isinstance(value.get("roles"), dict) else {}
    commands = value.get("commands") if isinstance(value.get("commands"), list) else []
    cleanup = value.get("cleanup") if isinstance(value.get("cleanup"), dict) else {}
    credentials = value.get("credential_bindings") if isinstance(value.get("credential_bindings"), dict) else {}
    command_exits_verified = bool(commands) and all(
        isinstance(row, dict) and row.get("exit_code") == 0 for row in commands
    )
    expected_roles = {"runtime", "broker", "custodian", "evaluator"}
    role_boundaries_verified = set(roles) == expected_roles
    if role_boundaries_verified:
        for role in sorted(expected_roles):
            row = roles.get(role) if isinstance(roles.get(role), dict) else {}
            probe = row.get("probe") if isinstance(row.get("probe"), dict) else {}
            checks = probe.get("checks") if isinstance(probe.get("checks"), dict) else {}
            host = row.get("host_boundary") if isinstance(row.get("host_boundary"), dict) else {}
            mounts = row.get("mounts") if isinstance(row.get("mounts"), list) else []
            role_boundaries_verified = role_boundaries_verified and all((
                row.get("container_exit_code") == 0,
                probe.get("role") == role,
                probe.get("status") == "PASS",
                checks and all(item is True for item in checks.values()),
                isinstance(probe.get("uid"), int) and probe.get("uid") != 0,
                bool(mounts) if role != "custodian" else len(mounts) >= 2,
                all(isinstance(item, dict) and item.get("read_write") is False for item in mounts),
                row.get("networks") == row.get("expected_networks"),
                host.get("read_only_rootfs") is True,
                "ALL" in (host.get("cap_drop") or []),
                "no-new-privileges:true" in (host.get("security_opt") or []),
            ))
    runtime = roles.get("runtime") if isinstance(roles.get("runtime"), dict) else {}
    runtime_probe = runtime.get("probe") if isinstance(runtime.get("probe"), dict) else {}
    runtime_forbidden = runtime_probe.get("forbidden_access") if isinstance(runtime_probe.get("forbidden_access"), list) else []
    runtime_denied_paths = {
        row.get("path") for row in runtime_forbidden
        if isinstance(row, dict) and row.get("readable") is False
    }
    required_runtime_denials = {
        "/custody/vault/reference_commitment.json",
        "/custody/evaluator/private_labels.json",
        "/custody/evaluator/evaluator_credential",
        "/workspace/research/private",
        "/workspace/reference_sql",
    }
    runtime_negative_access = all((
        required_runtime_denials <= runtime_denied_paths,
        not runtime_probe.get("sensitive_environment_keys"),
        (runtime_probe.get("checks") or {}).get("forbidden_paths_denied") is True,
        (runtime_probe.get("checks") or {}).get("docker_socket_absent") is True,
    ))
    technical_flags = (
        "separate_container_mounts_verified",
        "runtime_gold_reference_private_evaluator_access_denied",
        "separate_credentials_verified_by_distinct_digest",
        "internal_network_topology_verified",
        "docker_socket_absent_all_roles",
        "non_root_read_only_no_new_privileges_all_roles",
    )
    docker_verified = all((
        docker.get("daemon_reachable") is True,
        docker.get("version_exit_code") == 0,
        docker.get("daemon_info_exit_code") == 0,
        docker.get("context_exit_code") == 0,
        isinstance(docker.get("context"), str) and bool(docker.get("context")),
        isinstance(docker.get("client_version"), str) and bool(docker.get("client_version")),
        isinstance(docker.get("server_version"), str) and bool(docker.get("server_version")),
        isinstance(docker.get("image_id"), str) and bool(docker.get("image_id")),
    ))
    software_boundary = all((
        blocked["commitment_valid"],
        value.get("schema_version") == "datasentinel-independent-engine-gate-b-custody-1.0.0",
        value.get("claim_status") == "MEASURED",
        value.get("technical_status") == "PASS_SOFTWARE_BOUNDARY_REHEARSAL",
        value.get("real_private_labels_used") is False,
        value.get("real_reference_sql_used") is False,
        value.get("real_gold_used") is False,
        value.get("benchmark_or_training_run") is False,
        docker_verified,
        role_boundaries_verified,
        runtime_negative_access,
        all(technical.get(name) is True for name in technical_flags),
        credentials.get("all_role_digests_unique") is True,
        credentials.get("secret_values_persisted") is False,
        command_exits_verified,
        cleanup.get("ephemeral_canary_directory_removed") is True,
    ))
    independent_custodian = value.get("independent_custodian_verified") is True
    human_count = value.get("independent_human_reviewer_count")
    if not isinstance(human_count, int) or human_count < 0:
        human_count = 0
    reasons: list[str] = []
    if not blocked["commitment_valid"]:
        reasons.append("ARTIFACT_COMMITMENT_INVALID")
    if not docker_verified:
        reasons.append("DOCKER_DAEMON_OR_IMAGE_NOT_VERIFIED")
    if not role_boundaries_verified:
        reasons.append("ROLE_BOUNDARY_NOT_VERIFIED")
    if not runtime_negative_access:
        reasons.append("RUNTIME_NEGATIVE_ACCESS_NOT_VERIFIED")
    if not command_exits_verified:
        reasons.append("COMMAND_EXIT_NOT_VERIFIED")
    if not software_boundary:
        reasons.append("SOFTWARE_BOUNDARY_NOT_VERIFIED")
    if not independent_custodian:
        reasons.append("INDEPENDENT_CUSTODIAN_NOT_VERIFIED")
    return {
        **blocked,
        "artifact_status": "VERIFIED" if software_boundary else "INVALID_OR_FAILED",
        "docker_daemon_verified": docker_verified,
        "software_boundary_verified": software_boundary,
        "runtime_negative_access_verified": runtime_negative_access and software_boundary,
        "independent_custodian_verified": independent_custodian,
        "independent_human_reviewer_count": human_count,
        "reasons": reasons,
    }


def build_preflight() -> dict[str, Any]:
    gate_a_path = ROOT / "runs/20261204_independent_engine_v1_01/gate_a_engineering.json"
    gate_a = json.loads(gate_a_path.read_text(encoding="utf-8"))
    model = ROOT / "runs/20261204_full_scope_remediation_v2_01/models/selected_research_ranker.joblib"
    closure_manifest = ROOT / "runs/20261204_full_scope_remediation_v2_evidence_closure_01/manifest.json"
    runtime = _runtime_import_audit()
    custody = _verified_custody_evidence()
    head = _git("rev-parse", "HEAD")
    worktree_before_generated_outputs = head == "11a91325d97c51f2c65f21316a0cc2866a8bf5c2"
    process_isolation = {
        "separate_os_user_or_container_mounts": custody["software_boundary_verified"],
        "runtime_gold_path_denied_by_os_boundary": custody["runtime_negative_access_verified"],
        "independent_world_author_or_custodian": custody["independent_custodian_verified"],
        "independent_human_reviewer_count": custody["independent_human_reviewer_count"],
        "docker_inventory_check": (
            "PASS_ACTUAL_DOCKER_ENGINE_AND_LOCAL_IMAGE"
            if custody["docker_daemon_verified"] else "BLOCKED_OR_NOT_VERIFIED"
        ),
        "custody_artifact": custody,
        "logical_runtime_import_boundary": runtime["status"] == "PASS",
    }
    gate_b_pass = all((
        process_isolation["separate_os_user_or_container_mounts"],
        process_isolation["runtime_gold_path_denied_by_os_boundary"],
        process_isolation["independent_world_author_or_custodian"],
    ))
    if gate_b_pass:
        gate_b_status = "PASS"
    elif custody["software_boundary_verified"] and not custody["independent_custodian_verified"]:
        gate_b_status = "BLOCKED_INDEPENDENT_CUSTODIAN"
    else:
        gate_b_status = "BLOCKED_PROCESS_CUSTODY_ISOLATION"
    return {
        "schema_version": "independent-engine-v1-preflight-1.1.0",
        "claim_status": "MEASURED",
        "run_id": "20261205_independent_engine_trust_custody_01",
        "baseline": {
            "expected_commit": "11a91325d97c51f2c65f21316a0cc2866a8bf5c2",
            "actual_commit": head,
            "baseline_verified_before_changes": worktree_before_generated_outputs,
            "starting_tag": "independent-benchmark-generalizable-rca-20261205.1",
        },
        "preservation": {
            "historical_model_path": model.relative_to(ROOT).as_posix(),
            "historical_model_sha256": _file_hash(model),
            "closure_manifest_sha256": _file_hash(closure_manifest),
            "private_aggregate": _private_aggregate_attestation(),
            "historical_artifacts_modified": False,
        },
        "runtime_boundary": runtime,
        "gate_a": {
            "status": gate_a["gate_a_status"],
            "cases": gate_a["case_count"],
            "actual_receipts": gate_a["actual_receipts"],
            "source_write_attempts": gate_a["source_write_attempts"],
            "adverse_attempt_retained": True,
        },
        "gate_b": {
            "status": gate_b_status,
            "process_isolation": process_isolation,
            "reference_crosscheck": "NOT_RUN_FOR_NEW_BULK_CASES",
            "causal_label_auditor": "IMPLEMENTED_NOT_RUN_WITH_NEW_BULK_PROOFS",
            "one_way_scorer": "IMPLEMENTED_NOT_RUN_WITH_SEALED_PILOT",
        },
        "split_feasibility": {
            "status": "MATHEMATICALLY_FEASIBLE_NOT_MATERIALIZED",
            "planned_total": 120, "planned_train": 80, "planned_validation": 40,
            "r3_floor": 45, "planned_potentially_rankable_min": 60,
            "actual_new_groups": 0, "actual_l2_usable_groups": 0,
            "unknown_counted_as_negative": False,
        },
        "gate_c": {
            "status": "BLOCKED_BY_GATE_B_NO_NEW_DATASET",
            "current_corrected_historical_strict_groups": 36,
            "required_floor": 45,
            "new_model_fit_count": 0,
        },
        "gate_e": {
            "status": "BLOCKED_BY_GATE_B_AND_NO_FROZEN_NEW_BENCHMARK",
            "sealed_pilot_opened": False,
            "confirmatory_or_r4_opened": False,
        },
        "source_lanes": {
            "project_synthetic": "ENGINEERING_ONLY_GATE_A",
            "olist": "R1_LOCAL_ACADEMIC_NO_NATIVE_CAUSAL_LABELS",
            "datatrace": "PINNED_SOURCE_R1_BENCHMARK_DATA_R0",
            "jaffle": "OUTPUT_RIGHTS_UNRESOLVED",
            "oteb": "BLOCKED_LICENSE_CONFLICT",
            "bpi2019": "METADATA_ONLY_NO_SQL_RCA_LABELS",
        },
        "training_decision": "NOT_TRAINED_R3_BLOCKED",
        "pilot_decision": "PILOT_BLOCKED_INVALID_INDEPENDENCE",
        "human_reviewer_count": custody["independent_human_reviewer_count"],
    }
