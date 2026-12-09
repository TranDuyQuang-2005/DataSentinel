"""One-shot, non-secret filesystem boundary probe for Gate B.

The controller supplies only canary files.  This program reports hashes and
access outcomes; it never reports credential or private-reference contents.
"""

from __future__ import annotations

from hashlib import sha256
import json
import os
from pathlib import Path
from typing import Any


def _json_list(name: str) -> list[str]:
    value = json.loads(os.environ.get(name, "[]"))
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise ValueError(f"{name}_INVALID")
    return value


def _read_outcome(raw_path: str) -> dict[str, Any]:
    path = Path(raw_path)
    try:
        body = path.read_bytes()
    except OSError as exc:
        return {
            "path": raw_path,
            "readable": False,
            "error_class": type(exc).__name__,
            "errno": exc.errno,
        }
    return {
        "path": raw_path,
        "readable": True,
        "size": len(body),
        "sha256": sha256(body).hexdigest(),
    }


def main() -> int:
    role = os.environ.get("DS_BOUNDARY_ROLE", "")
    allowed_paths = _json_list("DS_ALLOWED_PATHS")
    forbidden_paths = _json_list("DS_FORBIDDEN_PATHS")
    expected_code_files = sorted(_json_list("DS_EXPECTED_CODE_FILES"))
    allowed = [_read_outcome(path) for path in allowed_paths]
    forbidden = [_read_outcome(path) for path in forbidden_paths]

    root_write_denied = False
    root_write_error = None
    try:
        Path("/boundary-write-must-fail").write_text("forbidden", encoding="utf-8")
    except OSError as exc:
        root_write_denied = True
        root_write_error = {"error_class": type(exc).__name__, "errno": exc.errno}

    tmp_write_ok = False
    try:
        tmp_path = Path("/tmp") / f"{role}-boundary-write"
        tmp_path.write_text("ephemeral", encoding="utf-8")
        tmp_write_ok = tmp_path.read_text(encoding="utf-8") == "ephemeral"
        tmp_path.unlink()
    except OSError:
        tmp_write_ok = False

    code_root = Path("/opt/role-code")
    actual_code_files = sorted(
        path.name for path in code_root.iterdir() if path.is_file()
    ) if code_root.is_dir() else []
    sensitive_environment_keys = sorted(
        key for key in os.environ
        if any(token in key.upper() for token in (
            "PASSWORD", "DSN", "GOLD", "REFERENCE_SQL", "PRIVATE_LABEL",
            "SIGNING_KEY", "EVALUATOR_SECRET",
        ))
    )
    uid = os.getuid() if hasattr(os, "getuid") else None
    gid = os.getgid() if hasattr(os, "getgid") else None
    checks = {
        "allowed_paths_readable": bool(allowed) and all(item["readable"] for item in allowed),
        "forbidden_paths_denied": all(not item["readable"] for item in forbidden),
        "root_filesystem_read_only": root_write_denied,
        "tmpfs_write_available": tmp_write_ok,
        "docker_socket_absent": not Path("/var/run/docker.sock").exists(),
        "non_root_identity": uid not in (None, 0),
        "role_code_inventory_exact": actual_code_files == expected_code_files,
        "sensitive_environment_keys_absent": not sensitive_environment_keys,
    }
    output = {
        "schema_version": "datasentinel-gate-b-boundary-probe-1.0.0",
        "claim_status": "MEASURED",
        "role": role,
        "uid": uid,
        "gid": gid,
        "allowed_access": allowed,
        "forbidden_access": forbidden,
        "root_write_error": root_write_error,
        "actual_code_files": actual_code_files,
        "expected_code_files": expected_code_files,
        "sensitive_environment_keys": sensitive_environment_keys,
        "checks": checks,
        "status": "PASS" if all(checks.values()) else "FAIL",
    }
    print(json.dumps(output, sort_keys=True))
    return 0 if output["status"] == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())
