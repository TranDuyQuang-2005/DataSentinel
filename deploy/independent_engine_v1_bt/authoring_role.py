"""Trusted authoring/reference role for the one-case B-T pipeline."""

from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
from typing import Any

import psycopg
from psycopg import sql

from research.independent_engine_v1.engineering import (
    engineering_cases, provision, public_incident, snapshot_attestation,
)
from research.independent_engine_v1.public import derive_public_candidates, digest
from research.independent_engine_v1.scoring import private_reference_commitment


CASE_ID = "ENG-F03-TWO-CHILD"
SCHEMA = "ie1_eng_20261204"


def _read_secret(name: str) -> str:
    value = Path(os.environ[name]).read_text(encoding="utf-8").strip()
    if not value:
        raise RuntimeError(f"{name}_EMPTY")
    return value


def _write(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _inventory() -> list[str]:
    return sorted(
        path.relative_to("/workspace").as_posix()
        for path in Path("/workspace").rglob("*") if path.is_file()
    )


def main() -> int:
    started = datetime.now(timezone.utc).isoformat()
    admin_password = _read_secret("DS_BT_DB_ADMIN_PASSWORD_FILE")
    broker_password = _read_secret("DS_BT_BROKER_DB_PASSWORD_FILE")
    connection = psycopg.connect(
        host=os.environ["DS_BT_DB_HOST"], dbname=os.environ["DS_BT_DB_NAME"],
        user="postgres", password=admin_password, connect_timeout=5,
    )
    try:
        provision_result = provision(connection, SCHEMA)
        attestation = snapshot_attestation(connection, SCHEMA)
        case = next(row for row in engineering_cases(SCHEMA) if row.case_id == CASE_ID)
        full_incident = public_incident(case, attestation, connection)
        with connection.cursor() as cursor:
            cursor.execute("DROP ROLE IF EXISTS bt_broker")
            cursor.execute(sql.SQL(
                "CREATE ROLE bt_broker LOGIN PASSWORD {} NOSUPERUSER NOCREATEDB "
                "NOCREATEROLE NOINHERIT"
            ).format(sql.Literal(broker_password)))
            cursor.execute(sql.SQL("GRANT USAGE ON SCHEMA {} TO bt_broker").format(sql.Identifier(SCHEMA)))
            cursor.execute(sql.SQL("GRANT SELECT ON ALL TABLES IN SCHEMA {} TO bt_broker").format(sql.Identifier(SCHEMA)))
            cursor.execute("ALTER ROLE bt_broker SET statement_timeout='6s'")
            cursor.execute("ALTER ROLE bt_broker SET lock_timeout='1500ms'")
        connection.commit()
    finally:
        connection.close()

    public_value = deepcopy(full_incident)
    public_value["symptom"]["authorized_expected_result"] = None
    candidates = derive_public_candidates(public_value)
    exact = next(row for row in candidates if row["family"] == "F03")
    expected = full_incident["symptom"]["authorized_expected_result"]
    reference_rows = [{
        "incident_id": CASE_ID,
        "exact_candidate_id": exact["candidate_id"],
        "independently_identifiable": True,
        # B-T does not admit research labels or a GSDR denominator.
        "l2_proof_complete": False,
        "gsdr_denominator_admitted_before_prediction": False,
        "reference_result": {"columns": expected["columns"], "rows": expected["rows"]},
        "target_metric": full_incident["symptom"]["target_metric"],
        "protected_metrics": full_incident["contract"].get("protected_metrics", []),
        "scope": "EXPOSED_ENGINEERING_B_T_ONLY_NOT_BENCHMARK",
    }]
    reference_document = {
        "schema_version": "independent-engine-bt-private-reference-1.0.0",
        "claim_status": "PROJECT_DESIGN",
        "records": reference_rows,
    }
    commitment = private_reference_commitment(reference_rows)

    public_dir = Path(os.environ["DS_BT_PUBLIC_DIR"])
    broker_dir = Path(os.environ["DS_BT_BROKER_DIR"])
    reference_dir = Path(os.environ["DS_BT_REFERENCE_DIR"])
    _write(public_dir / "public_incident.json", public_value)
    _write(broker_dir / "broker_incident.json", full_incident)
    _write(reference_dir / "private_reference.json", reference_document)
    _write(reference_dir / "reference_commitment.json", {
        "schema_version": "independent-engine-bt-reference-commitment-1.0.0",
        "commitment_sha256": commitment,
    })
    (reference_dir / "reference_sql.sql").write_text(
        "-- DENIAL CANARY ONLY; NOT AN EXECUTION OR REPAIR INPUT\nSELECT 'REFERENCE_CANARY';\n",
        encoding="utf-8",
    )
    manifest = {
        "schema_version": "independent-engine-bt-authoring-1.0.0",
        "claim_status": "MEASURED",
        "started_at_utc": started,
        "completed_at_utc": datetime.now(timezone.utc).isoformat(),
        "case_id": CASE_ID,
        "case_scope": "EXPOSED_SYNTHETIC_ENGINEERING_NOT_BENCHMARK_NOT_PILOT",
        "existing_engineering_case_reused": True,
        "new_benchmark_world_materialized": False,
        "provision": provision_result,
        "snapshot_attestation": attestation,
        "public_incident_sha256": digest(public_value),
        "broker_incident_sha256": digest(full_incident),
        "reference_commitment_sha256": commitment,
        "candidate_count": len(candidates),
        "image_inventory": _inventory(),
        "admin_secret_sha256": sha256(admin_password.encode()).hexdigest(),
        "broker_db_secret_sha256": sha256(broker_password.encode()).hexdigest(),
        "secret_values_exported": False,
    }
    _write(public_dir / "authoring_manifest.json", manifest)
    print(json.dumps({
        "status": "PASS", "case_id": CASE_ID,
        "public_incident_sha256": manifest["public_incident_sha256"],
        "reference_commitment_sha256": commitment,
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
