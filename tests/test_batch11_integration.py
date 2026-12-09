"""Real broker/PostgreSQL integration checks for the Batch 11 supported lane."""
from __future__ import annotations

import json
import os
import socket
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from research.bcrv_v4.client import BrokerClient
from research.bcrv_v4.diagnose import diagnose


BROKER = os.environ.get("DS_BROKER_URL")
pytestmark = pytest.mark.skipif(not BROKER, reason="run inside the Batch 11 runtime network")


def bundle() -> list[dict]:
    path = Path(os.environ["DS_PUBLIC_BUNDLE"])
    return json.loads(path.read_text(encoding="utf-8"))["incidents"]


def post(path: str, value: dict) -> tuple[int, dict]:
    request = Request(
        BROKER + path, data=json.dumps(value).encode(),
        headers={"Content-Type": "application/json"}, method="POST",
    )
    try:
        with urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read())
    except HTTPError as exc:
        return exc.code, json.loads(exc.read())


@pytest.fixture(scope="session")
def actual_results() -> list[dict]:
    cases = bundle()
    return [diagnose(case, BrokerClient(BROKER, timeout=30)) for case in cases[:3]]


def test_actual_postgresql_receipts_and_strict_detection(actual_results):
    for result in actual_results:
        receipts = result["observation"]["receipts"] + result["receipts"]
        assert receipts
        assert result["detection"]["status"] != "UNKNOWN"
        assert all(row["execution_status"] == "EXECUTED_SUCCESS" for row in receipts)
        assert all(row["execution_backend"].startswith("POSTGRESQL_16.14") for row in receipts)
        assert all(row["transaction_read_only"] is True for row in receipts)
        assert all(row["transaction_isolation"] == "repeatable read" for row in receipts)


def test_durable_broker_requires_session_token():
    case = bundle()[0]
    status, payload = post("/observe", {"incident_handle": case["incident_handle"]})
    assert (status, payload) == (401, {"error": "SESSION_TOKEN_REQUIRED"})
    assert post("/arbitrary-sql", {"sql": "SELECT 1"}) == (404, {"error": "UNREGISTERED_OPERATION"})


def test_runtime_has_no_database_route_or_credentials():
    assert not any("PASSWORD" in key or "DSN" in key for key in os.environ)
    assert not Path("/run/secrets/batch09_role_password").exists()
    with socket.socket() as sock:
        sock.settimeout(1)
        with pytest.raises(OSError):
            sock.connect(("sandbox-db", 5432))


def test_oracle_field_rejected_before_broker():
    case = dict(bundle()[0])
    case["correct_candidate"] = "forbidden"
    with pytest.raises(ValueError, match="ORACLE"):
        diagnose(case, BrokerClient(BROKER))
