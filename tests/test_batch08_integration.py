"""PostgreSQL-backed broker/runtime regressions; run only in the runtime image."""
from __future__ import annotations
import json
import os
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen
import pytest
from research.bcrv_v3.client import BrokerClient
from research.bcrv_v3.diagnose import diagnose

BROKER=os.environ.get("DS_BROKER_URL")
pytestmark=pytest.mark.skipif(not BROKER,reason="DS_BROKER_URL unavailable; run compose.batch08 integration lane")

def bundle():
    path=Path(os.environ.get("DS_PUBLIC_BUNDLE","data/derived/ds_rca_v3_development/public_incidents.json"))
    return {x["incident_handle"]:x for x in json.loads(path.read_text(encoding="utf-8"))["incidents"]}

def post(path,value):
    req=Request(BROKER+path,data=json.dumps(value).encode(),headers={"Content-Type":"application/json"},method="POST")
    try:
        with urlopen(req,timeout=10) as response:
            return response.status,json.loads(response.read())
    except HTTPError as exc:
        return exc.code,json.loads(exc.read())

def test_autonomous_outcomes_and_actual_receipts():
    cases=bundle(); client=BrokerClient(BROKER)
    expected={
      "INC-8A-7F31A9":"VERIFIED_IN_SCOPE","INC-8A-91C2D4":"CLEAN_NO_DISCREPANCY",
      "INC-8A-24E6B0":"INSUFFICIENT_BASELINE","INC-8A-5AB817":"AMBIGUOUS",
      "INC-8A-C83D52":"VERIFIED_IN_SCOPE","INC-8A-0D4F69":"BUDGET_EXHAUSTED_BEFORE_ACTION"}
    results={key:diagnose(value,client) for key,value in cases.items()}
    assert {key:value["verdict"] for key,value in results.items()}==expected
    for key in ("INC-8A-7F31A9","INC-8A-91C2D4","INC-8A-5AB817","INC-8A-C83D52"):
        row=results[key]
        assert len(row["receipts"])==7 and len(row["broker_verified_receipt_ids"])==7
        assert row["cost"]["total_physical_round_trips"]==22
        assert {x["db_role"] for x in row["receipts"]}=={"ds_diagnose_b08"}
        assert all(x["transaction_read_only"] for x in row["receipts"])
        assert {x["transaction_isolation"] for x in row["receipts"]}=={"repeatable read"}
        assert all(x["execution_backend"].startswith("POSTGRESQL_") for x in row["receipts"])
        assert all(x["physical_round_trips"]==2 for x in row["receipts"])
        allowed={"cohort","m01","m02","m03","m04","m05"}
        assert all(set(x["result_columns"])<=allowed for x in row["receipts"])
    rank=results["INC-8A-C83D52"]
    assert rank["technical_ranking"][0]["mechanism"]=="FILTER_MISMATCH"
    assert rank["selected_candidate"]["mechanism"]=="JOIN_INTERACTION_FANOUT"

def test_broker_denies_unregistered_inputs_and_tampering():
    case=bundle()["INC-8A-7F31A9"]; client=BrokerClient(BROKER)
    result=diagnose(case,client)
    receipt=result["receipts"][0]
    changed=dict(receipt); changed["role"]="REFERENCE"
    status,payload=post("/verify",{"receipts":[changed]})
    assert status==200 and payload["verified_receipt_ids"]==[]
    candidate=result["selected_candidate"]["candidate_id"]
    assert post("/execute-plan",{"incident_handle":"NOT-AUTHORIZED","candidate_id":candidate})[0]==404
    assert post("/execute-plan",{"incident_handle":case["incident_handle"],"candidate_id":"wrong"})[0]==403
    assert post("/execute-plan",{"incident_handle":case["incident_handle"],"candidate_id":candidate,"sql":"SELECT 1"})[0]==400
    assert post("/arbitrary-sql",{"sql":"SELECT 1"})[0]==404

def test_actual_timeout_has_sqlstate_57014_and_no_fallback():
    status,payload=post("/control-test",{"control_id":"ACTUAL_TIMEOUT_57014"})
    assert status==200
    assert payload=={"control_id":"ACTUAL_TIMEOUT_57014","execution_status":"EXECUTED_FAILED","sqlstate":"57014","error_class":"QueryCanceled","fallback_used":False}
    assert post("/control-test",{"control_id":"NOT_REGISTERED"})[0]==404

def test_runtime_has_no_db_or_oracle_credentials():
    assert not any("DSN" in key or "PASSWORD" in key for key in os.environ)
    assert not Path("/run/secrets/batch08_diagnose_password").exists()
    assert not Path("/var/run/docker.sock").exists()

def test_oracle_field_is_rejected_before_broker():
    case=dict(bundle()["INC-8A-7F31A9"]); case["correct_candidate"]="forbidden"
    with pytest.raises(ValueError,match="ORACLE"):
        diagnose(case,BrokerClient(BROKER))
