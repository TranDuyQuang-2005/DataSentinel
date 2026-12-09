"""Build an explicit dependency-closure standalone local product ZIP."""

from __future__ import annotations

import ast
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path, PurePosixPath
import subprocess
import sys
from typing import Any, Iterable
import zipfile


ROOT = Path(__file__).resolve().parents[1]
RUN_ID = "20261209_algorithmic_completion_01"
RUN = ROOT / "runs" / RUN_ID
OUT = Path("E:/DataSentinel_Handovers/algorithmic_completion")
LIVE = OUT / "DataSentinel_Algorithmic_Completion_Standalone_Live_v4.zip"
WHEELHOUSE = ROOT / ".state/20261209_scientific_generalization_product_completion_01/wheelhouse"
MODEL_ROOT = ROOT / "runs/20261206_structural_diversity_r3_recovery_01"
FORBIDDEN = {
    "research/bounded_evaluation_v1.py",
    "research/algorithmic_completion_v1/fresh_designs.py",
    "research/independent_engine_v1/pilot_benchmark.py",
}


def file_hash(path: Path) -> str:
    value = sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def safe(name: str) -> bool:
    value = PurePosixPath(name)
    return not value.is_absolute() and ".." not in value.parts and not (value.parts and ":" in value.parts[0])


def tracked() -> set[str]:
    raw = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, check=True, capture_output=True).stdout
    return {value for value in raw.decode("utf-8").split("\0") if value}


def module_paths(name: str) -> list[Path]:
    base = ROOT.joinpath(*name.split("."))
    values = []
    if base.with_suffix(".py").is_file():
        values.append(base.with_suffix(".py"))
    if (base / "__init__.py").is_file():
        values.append(base / "__init__.py")
    return values


def package_parents(path: Path) -> Iterable[Path]:
    current = path.parent
    while current != ROOT and ROOT in current.parents:
        init = current / "__init__.py"
        if init.is_file():
            yield init
        current = current.parent


def import_closure(seeds: Iterable[Path]) -> set[Path]:
    selected = set(seeds)
    pending = list(seeds)
    while pending:
        path = pending.pop()
        if path.suffix != ".py":
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        modules: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                modules.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                if node.level:
                    relative = path.relative_to(ROOT).with_suffix("").parts[:-1]
                    prefix = relative[: max(0, len(relative) - node.level + 1)]
                    base = ".".join((*prefix, *(node.module or "").split(".")))
                else:
                    base = node.module or ""
                if base:
                    modules.add(base)
                    modules.update(base + "." + alias.name for alias in node.names if alias.name != "*")
        discovered: set[Path] = set()
        for module in modules:
            discovered.update(module_paths(module))
        for item in list(discovered):
            discovered.update(package_parents(item))
        for item in discovered:
            if item not in selected:
                selected.add(item)
                pending.append(item)
    return selected


def main() -> int:
    if LIVE.exists():
        raise RuntimeError("STANDALONE_LIVE_RELEASE_ALREADY_EXISTS")
    tracked_files = tracked()
    seeds = [
        ROOT / "scripts/datasentinel_demo.py",
        ROOT / "scripts/run_unified_live_product_acceptance.py",
        ROOT / "mvp/prerelease_v2_server.py",
        # joblib needs the defining module at deserialization time; this is a
        # binary dependency even though no product source imports it directly.
        ROOT / "research/full_scope_v1/ml.py",
    ]
    source = import_closure(seeds)
    assets = {
        ROOT / "mvp/prerelease_v2.html",
        *(ROOT / "mvp/registrations/unified_live_v1").glob("*.json"),
        ROOT / "requirements-final-reproducibility.lock",
        ROOT / "requirements-batch07.lock",
        ROOT / "docs/product/algorithmic_completion_standalone.md",
        ROOT / "research/protocol/structural_diversity_r3_recovery_01.json",
        ROOT / "research/protocol/frozen_model_integration_acceptance_01.json",
        MODEL_ROOT / "ACTUAL_DEPENDENCY_GRAPH.json",
        MODEL_ROOT / "CAUSAL_LABEL_AUDIT.json",
        MODEL_ROOT / "FINAL_GATE_DECISION.json",
        MODEL_ROOT / "R3_DECISION_AND_MODEL_AUTHORIZATION.json",
        MODEL_ROOT / "development_execution_summary.json",
        MODEL_ROOT / "model_evaluation.json",
        MODEL_ROOT / "models/model_card.json",
        MODEL_ROOT / "models/p1_logistic.joblib",
        MODEL_ROOT / "models/p2_lightgbm_ranker.joblib",
        ROOT / "runs/20261206_frozen_model_integration_acceptance_01/MODEL_ACTION_AUTHORIZATION.json",
    }
    source.update(path for path in assets if path.is_file())
    wheels = sorted(WHEELHOUSE.glob("*.whl"))
    if len(wheels) != 11:
        raise RuntimeError("PINNED_OFFLINE_WHEELHOUSE_INCOMPLETE")
    entries: list[tuple[str, Path, str]] = []
    for path in sorted(source):
        relative = path.relative_to(ROOT).as_posix()
        if relative not in tracked_files:
            raise RuntimeError("UNTRACKED_RELEASE_SOURCE:" + relative)
        entries.append((relative, path, "STATIC_IMPORT_CLOSURE_OR_REQUIRED_PRODUCT_ASSET"))
    entries.extend(("wheelhouse/" + path.name, path, "PINNED_OFFLINE_WHEEL") for path in wheels)
    names = [row[0] for row in entries]
    if len(names) != len(set(names)) or not all(safe(name) for name in names):
        raise RuntimeError("RELEASE_PATH_INVENTORY_INVALID")
    forbidden = sorted(set(names) & FORBIDDEN)
    if forbidden:
        raise RuntimeError("FORBIDDEN_PRIVATE_DESIGN_MODULE_IN_RELEASE:" + ",".join(forbidden))
    payload = [{
        "path": name, "bytes": path.stat().st_size, "sha256": file_hash(path), "inclusion_reason": reason,
    } for name, path, reason in entries]
    commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, check=True, capture_output=True, text=True).stdout.strip()
    manifest = {
        "schema_version": "datasentinel-full-product-release-manifest-1.0.0",
        "claim_status": "MEASURED", "run_id": RUN_ID,
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "source_commit": commit, "payload_count": len(payload), "payload": payload,
        "dependency_selection": "STATIC_LOCAL_IMPORT_CLOSURE_PLUS_EXPLICIT_RUNTIME_ASSETS",
        "offline_wheel_count": len(wheels), "frontend_included": True,
        "demo_lifecycle_commands_included": ["setup", "start", "status", "smoke", "stop"],
        "dockerfile_included": False, "dockerfile_required_for_product": False,
        "P1_sha256": "8c92deba157d423f6fbab2c7c3483a5b0ece535602b14fa7af6755a3017e626f",
        "P2_sha256": "de98bcd614ad387a47057d28d60db0c7a173c7d3a82b5f2ee79ad6fb9eef864b",
        "P0_verification_authority": True, "P1_P2_ranking_only": True,
        "N4_product_activation": False, "N4_capability_display_only": True,
        "N6_enabled": False, "private_reference_included": False,
        "credential_or_private_key_included": False,
    }
    OUT.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(LIVE, "x", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name, path, _reason in entries:
            archive.write(path, name)
        archive.writestr("FULL_PRODUCT_RELEASE_MANIFEST.json", json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    local_secret = ROOT / ".secrets/batch11_evaluator_password.txt"
    patterns = [b"BEGIN PRIVATE KEY", b"BEGIN OPENSSH PRIVATE KEY", b"aws_secret_access_key"]
    if local_secret.is_file():
        patterns.append(local_secret.read_bytes().strip())
    with zipfile.ZipFile(LIVE) as archive:
        infos = archive.infolist()
        mismatches = []
        secret_matches = []
        for row in payload:
            content = archive.read(row["path"])
            if len(content) != row["bytes"] or sha256(content).hexdigest() != row["sha256"]:
                mismatches.append(row["path"])
            if any(pattern and pattern.lower() in content.lower() for pattern in patterns):
                secret_matches.append(row["path"])
        validation = {
            "crc_valid": archive.testzip() is None,
            "entry_count": len(infos), "duplicate_count": len(infos) - len({row.filename for row in infos}),
            "unsafe_path_count": sum(not safe(row.filename) for row in infos),
            "symlink_count": sum(((row.external_attr >> 16) & 0o170000) == 0o120000 for row in infos),
            "raw_byte_mismatches": mismatches, "secret_pattern_matches": secret_matches,
            "forbidden_module_matches": forbidden,
        }
    validation["status"] = "PASS" if all((
        validation["crc_valid"], validation["duplicate_count"] == 0,
        validation["unsafe_path_count"] == 0, validation["symlink_count"] == 0,
        not mismatches, not secret_matches, not forbidden,
    )) else "FAIL"
    manifest["zip"] = {"path": str(LIVE), "bytes": LIVE.stat().st_size, "sha256": file_hash(LIVE)}
    manifest["validation"] = validation
    (RUN / "FULL_PRODUCT_RELEASE_MANIFEST_V4.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (RUN / "SOURCE_BINARY_CONCORDANCE_V4.json").write_text(json.dumps({
        "schema_version": "datasentinel-source-binary-concordance-1.0.0",
        "claim_status": "MEASURED", "source_commit": commit,
        "payload_count": len(payload), "raw_byte_mismatches": mismatches,
        "status": "PASS" if not mismatches else "FAIL",
    }, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"status": validation["status"], "zip": str(LIVE), "sha256": file_hash(LIVE), "entries": len(infos)}, sort_keys=True))
    return 0 if validation["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
