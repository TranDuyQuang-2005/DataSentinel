"""Measure completed-request reconciliation across a forced MVP process loss."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from typing import Any
from urllib.error import URLError
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parents[1]
RUN_DIR = ROOT / "runs/20261206_frozen_model_integration_acceptance_01"
BASE = "http://127.0.0.1:18087"


def _request(path: str, *, payload: dict[str, Any] | None = None,
             headers: dict[str, str] | None = None) -> dict[str, Any]:
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    request = Request(
        BASE + path, data=data,
        headers={"content-type": "application/json", **(headers or {})},
        method="GET" if payload is None else "POST",
    )
    with urlopen(request, timeout=30) as response:
        return json.loads(response.read().decode("utf-8"))


def _start() -> subprocess.Popen[bytes]:
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    return subprocess.Popen(
        [sys.executable, "mvp/independent_engine_v1_server.py", "--host", "127.0.0.1",
         "--port", "18087", "--enable-frozen-rankers"],
        cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        env=os.environ.copy(), creationflags=flags,
    )


def _wait_ready(process: subprocess.Popen[bytes]) -> None:
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError("PRODUCT_PROCESS_EXITED_BEFORE_READY")
        try:
            _request("/api/health")
            return
        except (URLError, TimeoutError, ConnectionError):
            time.sleep(0.2)
    raise RuntimeError("PRODUCT_PROCESS_READY_TIMEOUT")


def main() -> int:
    process = _start()
    replacement: subprocess.Popen[bytes] | None = None
    try:
        _wait_ready(process)
        session = _request("/api/session", payload={})
        headers = {
            "X-DataSentinel-Session": session["session_id"],
            "X-DataSentinel-Token": session["session_token"],
        }
        incident = _request("/api/incidents/ENG-F04-MISSING")
        payload = {
            "incident_id": "ENG-F04-MISSING",
            "request_id": "FMIA-CRASH-RECONCILIATION-01",
            "source_snapshot_id": incident["source"]["snapshot_id"],
            "contract_version": incident["contract"]["contract_id"],
            "plan_version": incident["registration"]["plan_id"],
            "method": "P1",
        }
        first = _request("/api/diagnose", payload=payload, headers=headers)
        if first.get("idempotent_replay") is not False:
            raise RuntimeError("CRASH_CONTROL_REQUEST_ALREADY_EXISTS_NO_RETRY")

        # A forced process kill occurs only after the completed response and its
        # durable completion record exist.  Pending-at-crash remains fail-closed
        # by Store.run_once and is covered separately by unit regression.
        process.kill()
        process.wait(timeout=10)
        replacement = _start()
        _wait_ready(replacement)
        replay = _request("/api/diagnose", payload=payload, headers=headers)
        evidence = _request(
            "/api/evidence/ENG-F04-MISSING", headers=headers,
        )
        first_body = {key: value for key, value in first.items() if key != "idempotent_replay"}
        replay_body = {key: value for key, value in replay.items() if key != "idempotent_replay"}
        checks = {
            "first_execution_not_replay": first["idempotent_replay"] is False,
            "forced_process_loss_observed": process.returncode is not None,
            "replacement_process_started": replacement.poll() is None,
            "session_survived_process_replacement": replay.get("incident_id") == payload["incident_id"],
            "completed_request_reconciled_without_reexecution": replay["idempotent_replay"] is True,
            "response_exactly_recovered": first_body == replay_body,
            "receipt_commitment_exported": bool(evidence.get("receipt_commitment_sha256")),
            "durable_integrity_verified": evidence.get("durable_state") == "HISTORICAL_INTEGRITY_VERIFIED",
            "p0_broker_authority_preserved": replay.get("ranker_can_set_verdict") is False,
            "source_write_zero": replay.get("source_write_attempts") == 0,
        }
        output = {
            "schema_version": "datasentinel-product-crash-reconciliation-1.0.0",
            "claim_status": "MEASURED",
            "run_id": "20261206_frozen_model_integration_acceptance_01",
            "measured_at_utc": datetime.now(timezone.utc).isoformat(),
            "scope": "LOCAL_SINGLE_HOST_COMPLETED_REQUEST_PROCESS_REPLACEMENT",
            "checks": checks,
            "method": replay["method"],
            "effective_method": replay["effective_method"],
            "verdict": replay["verdict"],
            "receipt_count": replay["receipt_count"],
            "receipt_commitment_sha256": evidence["receipt_commitment_sha256"],
            "session_token_persisted_in_artifact": False,
            "distributed_exactly_once_claim": False,
            "pending_at_crash_policy": "FAIL_CLOSED_INDETERMINATE_PREVIOUS_ATTEMPT",
            "status": "PASS" if all(checks.values()) else "FAIL",
        }
        (RUN_DIR / "PRODUCT_CRASH_RECONCILIATION.json").write_text(
            json.dumps(output, ensure_ascii=True, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        print(json.dumps({
            "status": output["status"], "passed": sum(checks.values()),
            "total": len(checks),
        }, sort_keys=True))
        return 0 if output["status"] == "PASS" else 1
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=10)
        if replacement is not None and replacement.poll() is None:
            replacement.kill()
            replacement.wait(timeout=10)


if __name__ == "__main__":
    raise SystemExit(main())
