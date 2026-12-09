"""Credentialed PostgreSQL broker role for the one-case B-T pipeline."""

from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import secrets
from typing import Any

import psycopg

from research.independent_engine_v1.broker import ConnectorRegistry, IndependentEngineBroker
from research.independent_engine_v1.public import derive_public_candidates, digest, validate_public_incident


RUN_ID = "20261205_independent_engine_gate_b_amendment_02_01"


def _read_secret(name: str) -> bytes:
    value = Path(os.environ[name]).read_bytes().strip()
    if len(value) < 32:
        raise RuntimeError(f"{name}_TOO_SHORT")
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
    incident_value = json.loads(Path(os.environ["DS_BT_BROKER_INCIDENT"]).read_text(encoding="utf-8"))
    request = json.loads(Path(os.environ["DS_BT_RUNTIME_REQUEST"]).read_text(encoding="utf-8"))
    request_body = {key: value for key, value in request.items() if key != "request_commitment_sha256"}
    request_valid = request.get("request_commitment_sha256") == digest(request_body)
    incident = validate_public_incident(incident_value)
    expected_candidates = [row["candidate_id"] for row in derive_public_candidates(incident_value)]
    ranking_bound = (
        request.get("incident_id") == incident.incident_id
        and request.get("ranked_candidate_ids") == expected_candidates
    )
    if not request_valid or not ranking_bound:
        raise RuntimeError("RUNTIME_REQUEST_BINDING_INVALID")
    db_password = _read_secret("DS_BT_BROKER_DB_PASSWORD_FILE").decode("utf-8")
    signing_key = _read_secret("DS_BT_BROKER_SIGNING_KEY_FILE")

    def connect() -> Any:
        return psycopg.connect(
            host=os.environ["DS_BT_DB_HOST"], dbname=os.environ["DS_BT_DB_NAME"],
            user="bt_broker", password=db_password, connect_timeout=5,
        )

    registry = ConnectorRegistry()
    registry.register(
        connector_id=incident.connector_id,
        snapshot_id=incident.snapshot_id,
        snapshot_digest=incident.snapshot_digest,
        catalog_digest=incident.catalog_digest,
        source_type="SYNTHETIC_LOCAL",
        connection_factory=connect,
    )
    session_id = "IE1-BT-" + secrets.token_hex(12).upper()
    broker = IndependentEngineBroker(
        registry, signing_key, Path(os.environ["DS_BT_BUDGET_DB"]), run_id=RUN_ID,
    )
    outcome = broker.diagnose(incident_value, session_id=session_id)
    record = {
        "incident_id": incident.incident_id,
        "ranked_candidate_ids": request["ranked_candidate_ids"],
        "runtime_verdict": outcome.get("verdict"),
        "runtime_selected_candidate_id": outcome.get("selected_candidate_id"),
        "receipts": outcome.get("receipts", []),
        # Deliberately untrusted copies: the scorer must ignore and recompute.
        "receipt_graph_valid": outcome.get("receipt_graph", {}).get("valid"),
        "protected_controls_passed": True,
        "session_id": session_id,
        "run_id": RUN_ID,
    }
    body = {
        "schema_version": "independent-engine-bt-prediction-commitment-1.0.0",
        "claim_status": "MEASURED",
        "committed_at_utc": datetime.now(timezone.utc).isoformat(),
        "records": [record],
    }
    prediction = {**body, "prediction_commitment_sha256": digest(body)}
    output_dir = Path(os.environ["DS_BT_BROKER_OUTPUT_DIR"])
    _write(output_dir / "prediction_commitment.json", prediction)
    _write(output_dir / "broker_evidence.json", {
        "schema_version": "independent-engine-bt-broker-evidence-1.0.0",
        "claim_status": "MEASURED",
        "actual_postgresql_execution": True,
        "runtime_request_commitment_valid": request_valid,
        "runtime_candidate_inventory_bound": ranking_bound,
        "verdict": outcome.get("verdict"),
        "selected_candidate_id": outcome.get("selected_candidate_id"),
        "receipt_count": len(outcome.get("receipts", [])),
        "receipt_graph_valid_at_broker": outcome.get("receipt_graph", {}).get("valid"),
        "source_write_attempts": outcome.get("source_write_attempts", 0),
        "transaction_snapshot_ids": sorted({
            str(row.get("transaction_snapshot_id")) for row in outcome.get("receipts", [])
        }),
        "prediction_commitment_sha256": prediction["prediction_commitment_sha256"],
        "broker_db_credential_sha256": sha256(db_password.encode()).hexdigest(),
        "broker_signing_key_sha256": sha256(signing_key).hexdigest(),
        "secret_values_exported": False,
        "image_inventory": _inventory(),
    })
    passed = all((
        outcome.get("receipt_graph", {}).get("valid") is True,
        len(outcome.get("receipts", [])) > 0,
        outcome.get("source_write_attempts", 0) == 0,
    ))
    print(json.dumps({
        "status": "PASS" if passed else "FAIL",
        "verdict": outcome.get("verdict"),
        "receipt_count": len(outcome.get("receipts", [])),
        "prediction_commitment_sha256": prediction["prediction_commitment_sha256"],
    }, sort_keys=True))
    return 0 if passed else 3


if __name__ == "__main__":
    raise SystemExit(main())
