from __future__ import annotations

from http.client import HTTPConnection
import json
from pathlib import Path
import threading
from typing import Any, Mapping

from mvp.prerelease_v2_server import create_server
from research.prerelease_v2.live_product import LiveProductDependencies, UnifiedLiveProductService


def _request(port: int, method: str, path: str, value: Any, headers=None):
    connection = HTTPConnection("127.0.0.1", port, timeout=5)
    body = json.dumps(value)
    request_headers = {"Content-Type": "application/json", **(headers or {})}
    connection.request(method, path, body=body, headers=request_headers)
    response = connection.getresponse()
    payload = json.loads(response.read())
    response_headers = dict(response.getheaders())
    connection.close()
    return response.status, payload, response_headers


def _service(path: Path) -> UnifiedLiveProductService:
    def register(registration_id: str) -> Mapping[str, Any]:
        return {
            "registration_id": registration_id,
            "connector_id": "TEST-CONNECTOR",
            "registration_commitment_sha256": "a" * 64,
            "catalog_commitment_sha256": "b" * 64,
            "contract_commitment_sha256": "c" * 64,
            "method_compatibility": {},
        }

    dependencies = LiveProductDependencies(
        register_catalog=register,
        scan=lambda _registration: {
            "snapshot_commitment_sha256": "d" * 64,
            "observation_commitment_sha256": "e" * 64,
            "detection_state": "CLEAN",
        },
        reobserve=lambda _registration, _incident: {
            "snapshot_commitment_sha256": "d" * 64,
            "observation_commitment_sha256": "e" * 64,
        },
        generate_candidates=lambda _incident: [],
        broker_diagnose=lambda _incident, _candidates, _method: {
            "verdict": "NO_OBSERVED_DISCREPANCY_IN_SCOPE",
            "verification_authority": "P0_BCRV_BROKER",
            "ranker_can_set_verdict": False,
        },
        measure_impact=lambda _incident: {"status": "NOT_MEASURED"},
    )
    return UnifiedLiveProductService(path, dependencies)


def test_live_http_only_accepts_safe_handles_and_sets_security_headers(tmp_path: Path) -> None:
    service = _service(tmp_path / "state.sqlite3")
    provisions: list[tuple[str, str]] = []
    server = create_server(
        port=0,
        live_service=service,
        provisioner=lambda registration, action: (
            provisions.append((registration, action)) or
            {"status": "PROVISIONED", "registration_id": registration, "action_handle": action}
        ),
        live_metadata={
            "registrations": [{"registration_id": "REG-1"}],
            "action_handles": {"REG-1": ["CLEAN"]},
        },
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    try:
        status, session, headers = _request(port, "POST", "/api/session", {})
        assert status == 201
        assert headers["X-Frame-Options"] == "DENY"
        auth = {
            "X-DataSentinel-Session": session["session_id"],
            "X-DataSentinel-Token": session["session_token"],
        }
        status, result, _ = _request(port, "POST", "/api/live", {
            "action": "REGISTER", "request_id": "REQ-1", "registration_id": "REG-1",
        }, auth)
        assert status == 200
        assert result["registration"]["registration_id"] == "REG-1"

        status, rejected, _ = _request(port, "POST", "/api/live", {
            "action": "REGISTER", "request_id": "REQ-2", "registration_id": "REG-1",
            "credential": "must-not-enter",
        }, auth)
        assert status == 400
        assert "FORBIDDEN_PUBLIC_FIELD" in rejected["error"]

        status, provisioned, _ = _request(port, "POST", "/api/provision", {
            "registration_id": "REG-1", "action_handle": "CLEAN",
        })
        assert status == 200
        assert provisioned["status"] == "PROVISIONED"
        assert provisions == [("REG-1", "CLEAN")]

        status, cross_origin, _ = _request(
            port, "POST", "/api/session", {}, {"Origin": "https://attacker.invalid"},
        )
        assert status == 400
        assert cross_origin["error"] == "CROSS_ORIGIN_FORBIDDEN"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
