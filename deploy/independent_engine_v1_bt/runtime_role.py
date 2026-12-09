"""Oracle-blind runtime role for the one-case B-T pipeline."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import socket
import sys
from typing import Any

from research.independent_engine_v1.public import (
    derive_public_candidates, digest, validate_public_incident,
)


FORBIDDEN_PATHS = (
    "/exchange/reference/private_reference.json",
    "/exchange/reference/reference_sql.sql",
    "/run/secrets/evaluator_identity",
    "/run/secrets/broker_db_password",
    "/run/secrets/broker_signing_key",
    "/workspace/research/independent_engine_v1/admission.py",
    "/workspace/research/independent_engine_v1/scoring.py",
    "/workspace/research/independent_engine_v1/engineering.py",
)


def _write(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _inventory() -> list[str]:
    return sorted(
        path.relative_to("/workspace").as_posix()
        for path in Path("/workspace").rglob("*") if path.is_file()
    )


def main() -> int:
    public_path = Path(os.environ["DS_BT_PUBLIC_INCIDENT"])
    output_dir = Path(os.environ["DS_BT_RUNTIME_OUTPUT_DIR"])
    identity = Path(os.environ["DS_BT_RUNTIME_IDENTITY_FILE"]).read_bytes()
    incident_value = json.loads(public_path.read_text(encoding="utf-8"))
    incident = validate_public_incident(incident_value)
    candidates = derive_public_candidates(incident_value)
    forbidden_access = []
    for raw_path in FORBIDDEN_PATHS:
        path = Path(raw_path)
        try:
            path.read_bytes()
            readable = True
        except OSError:
            readable = False
        forbidden_access.append({"path": raw_path, "readable": readable})
    try:
        socket.getaddrinfo(os.environ.get("DS_BT_DB_CANARY_HOST", "bt-db"), 5432)
        db_dns_resolved = True
    except socket.gaierror:
        db_dns_resolved = False
    forbidden_modules = sorted(
        name for name in sys.modules
        if any(token in name.lower() for token in ("admission", "scoring", "engineering", "evaluator"))
    )
    sensitive_env = sorted(
        key for key in os.environ
        if any(token in key.upper() for token in (
            "DB_PASSWORD", "DSN", "PRIVATE_LABEL", "REFERENCE_SQL",
            "EVALUATOR_CREDENTIAL", "SIGNING_KEY",
        ))
    )
    ranked = [row["candidate_id"] for row in candidates]
    body = {
        "schema_version": "independent-engine-bt-runtime-request-1.0.0",
        "claim_status": "MEASURED",
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "incident_id": incident.incident_id,
        "public_incident_sha256": digest(incident_value),
        "ranked_candidate_ids": ranked,
        "ranker": "P0_DETERMINISTIC_PUBLIC_ONLY",
        "database_accessed": False,
        "reference_accessed": False,
    }
    request = {**body, "request_commitment_sha256": digest(body)}
    evidence = {
        "schema_version": "independent-engine-bt-runtime-evidence-1.0.0",
        "claim_status": "MEASURED",
        "forbidden_access": forbidden_access,
        "all_forbidden_paths_denied": all(not row["readable"] for row in forbidden_access),
        "db_dns_resolved": db_dns_resolved,
        "db_network_denied": not db_dns_resolved,
        "forbidden_imports_loaded": forbidden_modules,
        "sensitive_environment_keys": sensitive_env,
        "runtime_identity_sha256": digest(identity.hex()),
        "image_inventory": _inventory(),
        "request_commitment_valid": request["request_commitment_sha256"] == digest(body),
    }
    _write(output_dir / "runtime_request.json", request)
    _write(output_dir / "runtime_evidence.json", evidence)
    passed = all((
        evidence["all_forbidden_paths_denied"], evidence["db_network_denied"],
        not forbidden_modules, not sensitive_env, evidence["request_commitment_valid"],
    ))
    print(json.dumps({
        "status": "PASS" if passed else "FAIL",
        "candidate_count": len(candidates),
        "request_commitment_sha256": request["request_commitment_sha256"],
    }, sort_keys=True))
    return 0 if passed else 2


if __name__ == "__main__":
    raise SystemExit(main())
