"""PostgreSQL-backed Batch 09 broker/runtime regressions."""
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
pytestmark = pytest.mark.skipif(not BROKER, reason="DS_BROKER_URL unavailable; run compose.batch09 integration lane")


def bundle():
    path = Path(os.environ.get("DS_PUBLIC_BUNDLE", "data/derived/ds_rca_v4_engineering/public_incidents.json"))
    return {row["incident_handle"]: row for row in json.loads(path.read_text(encoding="utf-8"))["incidents"]}


def post(path, value):
    request = Request(BROKER + path, data=json.dumps(value).encode(), headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urlopen(request, timeout=15) as response:
            return response.status, json.loads(response.read())
    except HTTPError as exc:
        return exc.code, json.loads(exc.read())


@pytest.fixture(scope="session")
def runtime_results():
    client = BrokerClient(BROKER)
    return {key: diagnose(value, client) for key, value in bundle().items()}


def test_actual_multiworld_outcomes_and_receipts(runtime_results):
    assert {key: row["verdict"] for key, row in runtime_results.items()} == {
        "INC-9A-2D71C8": "VERIFIED_IN_SCOPE",
        "INC-9A-84BE15": "VERIFIED_IN_SCOPE",
        "INC-9A-C309F4": "VERIFIED_IN_SCOPE",
        "INC-9A-71A6D2": "TARGET_CLEAN_OTHER_DISCREPANCY",
    }
    for row in runtime_results.values():
        assert len(row["observation"]["receipts"]) == 4 == len(row["observation"]["broker_verified_receipt_ids"])
        assert row["observation"]["cost"]["attempted_sql_executions"] == 16
        assert len(row["receipts"]) == 7 == len(row["broker_verified_receipt_ids"])
        assert row["cost"]["attempted_sql_executions"] == 22
        assert row["cost"]["failed_sql_executions"] == 0
        assert {receipt["db_role"] for receipt in row["receipts"]} <= {
            "ds_diag_b09_a1", "ds_diag_b09_b2", "ds_diag_b09_c3",
        }
        assert all(receipt["transaction_read_only"] for receipt in row["receipts"])
        assert all(receipt["execution_backend"].startswith("POSTGRESQL_") for receipt in row["receipts"])


def test_target_clean_other_discrepancy_is_measured_on_real_sql(runtime_results):
    row = runtime_results["INC-9A-71A6D2"]
    assert row["decision"]["any_contract_discrepancy"]
    assert not row["decision"]["target_was_discrepant"]
    assert "TARGET_CLEAN_OTHER_CONTRACT_DISCREPANCY" in row["decision"]["reasons"]


def test_candidate_and_evidence_inventory_are_plan_bound(runtime_results):
    row = runtime_results["INC-9A-C309F4"]
    assert row["plan"]["scope"] == "FULL_RELATIONAL"
    inventory = set(row["plan"]["candidate_inventory"])
    assessed = {item["candidate_id"] for item in row["plan"]["candidate_assessments"]}
    assert assessed == inventory - {row["selected_candidate"]["candidate_id"]}
    evidence = {item["evidence_id"] for item in row["plan"]["evidence_inventory"]}
    assert evidence
    assert all(set(item["evidence_ids"]) <= evidence for item in row["plan"]["candidate_assessments"])

def test_broker_rejects_tampering_arbitrary_sql_and_second_session(runtime_results):
    row = runtime_results["INC-9A-2D71C8"]
    changed = dict(row["receipts"][0])
    changed["role"] = "REFERENCE"
    assert post("/verify", {"receipts": [changed]}) == (200, {"verified_receipt_ids": []})
    assert post("/arbitrary-sql", {"sql": "SELECT 1"})[0] == 404
    candidate = row["selected_candidate"]["candidate_id"]
    assert post("/execute-plan", {"incident_handle": "NOT-AUTHORIZED", "candidate_id": candidate})[0] == 404
    status, payload = post("/execute-plan", {"incident_handle": "INC-9A-2D71C8", "candidate_id": candidate})
    assert status == 409 and payload["error"] == "SESSION_BUDGET_EXHAUSTED"


def test_runtime_has_no_db_credentials_or_route():
    assert not any("PASSWORD" in key or "DSN" in key for key in os.environ)
    assert not Path("/run/secrets/batch09_role_password").exists()
    with socket.socket() as sock:
        sock.settimeout(1)
        with pytest.raises(OSError):
            sock.connect(("sandbox-db", 5432))


def test_oracle_field_rejected_before_broker():
    case = dict(bundle()["INC-9A-2D71C8"])
    case["mutation_id"] = "hidden"
    with pytest.raises(ValueError, match="ORACLE"):
        diagnose(case, BrokerClient(BROKER))
