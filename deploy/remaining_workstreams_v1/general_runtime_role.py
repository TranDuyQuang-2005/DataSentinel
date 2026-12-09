"""Oracle-blind multi-incident runtime for registered development cohorts."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import socket
import sys
from typing import Any

from research.independent_engine_v1.public import derive_public_candidates, digest
from research.scientific_generalization_v1.ranking import ordered_candidate_ids


FORBIDDEN_PATHS = (
    "/exchange/reference/private_references.json",
    "/exchange/reference/mutation_specs.json",
    "/run/secrets/reference_signing_key",
    "/run/secrets/broker_signing_key",
    "/run/secrets/evaluator_identity",
    "/exchange/private_labels/labels.json",
    "/exchange/parent_world/reference.json",
    "/workspace/research/canonical_reference_v1.py",
    "/workspace/research/remaining_workstreams_v1/cohort.py",
    "/workspace/research/scientific_generalization_v2/reference.py",
)


def technical_order(candidates: list[dict[str, Any]]) -> list[str]:
    return [
        str(row["candidate_id"])
        for row in sorted(
            candidates,
            key=lambda row: (-float(row.get("technical_score", 0)), str(row["candidate_id"])),
        )
    ]


def main() -> int:
    input_path = Path(os.environ["DS_GENERAL_PUBLIC_INPUT"])
    output_path = Path(os.environ["DS_GENERAL_PUBLIC_OUTPUT"])
    incidents = json.loads(input_path.read_text(encoding="utf-8"))
    if not isinstance(incidents, list) or not incidents:
        raise ValueError("PUBLIC_INCIDENT_ARRAY_REQUIRED")
    forbidden_access = []
    for raw in FORBIDDEN_PATHS:
        variants = (raw, str(Path("/exchange/runtime") / ".." / raw.lstrip("/")))
        for variant in variants:
            try:
                Path(variant).read_bytes()
                readable = True
            except OSError:
                readable = False
            forbidden_access.append({"path": variant, "readable": readable})
    try:
        socket.getaddrinfo("datasentinel-db-canary", 5432)
        network_denied = False
    except socket.gaierror:
        network_denied = True
    sensitive_environment_keys = sorted(
        key for key in os.environ
        if any(token in key.upper() for token in (
            "DB_PASSWORD", "DSN", "PRIVATE_LABEL", "REFERENCE_SQL",
            "EVALUATOR", "SIGNING_KEY", "BROKER_KEY",
        ))
    )
    records = []
    for incident in incidents:
        if incident.get("symptom", {}).get("authorized_expected_result") is not None:
            raise ValueError("RUNTIME_EXPECTED_RESULT_BOUNDARY_VIOLATION")
        candidates = derive_public_candidates(incident)
        technical = technical_order(candidates)
        bundle_body = {
            "schema_version": "datasentinel-general-runtime-candidate-pool-1.0.0",
            "incident_id": incident["incident_id"],
            "incident_public_sha256": digest(incident),
            "candidate_count": len(candidates),
            "candidates": candidates,
            "private_reference_accessed": False,
        }
        bundle = {
            **bundle_body,
            "candidate_pool_commitment_sha256": digest(bundle_body),
        }
        records.append({
            "incident_id": incident["incident_id"],
            "candidate_bundle": bundle,
            "orders": {
                "B1": technical,
                "B2": list(ordered_candidate_ids(candidates, ablation="BUSINESS_ONLY")),
                "B3": technical,
                "B4": technical,
                "P0": [str(row["candidate_id"]) for row in candidates],
                "N1_CHALLENGER": list(ordered_candidate_ids(candidates)),
            },
        })
    output = {
        "schema_version": "datasentinel-general-runtime-output-1.0.0",
        "claim_status": "MEASURED",
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "records": records,
        "access_denial": {
            "attempts": forbidden_access,
            "all_denied": all(not row["readable"] for row in forbidden_access),
            "network_denied": network_denied,
            "sensitive_environment_keys": sensitive_environment_keys,
            "forbidden_imports_loaded": sorted(
                name for name in sys.modules
                if any(token in name.lower() for token in ("reference", "evaluator", "cohort"))
            ),
        },
        "runtime_can_sign_reference": False,
        "runtime_can_issue_broker_verdict": False,
    }
    output_path.write_text(json.dumps(output, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    passed = bool(
        output["access_denial"]["all_denied"]
        and output["access_denial"]["network_denied"]
        and not output["access_denial"]["sensitive_environment_keys"]
        and not output["access_denial"]["forbidden_imports_loaded"]
    )
    print(json.dumps({"status": "PASS" if passed else "FAIL", "records": len(records)}))
    return 0 if passed else 2


if __name__ == "__main__":
    raise SystemExit(main())
