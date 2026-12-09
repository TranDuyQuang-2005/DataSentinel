from __future__ import annotations

from http.client import HTTPConnection
import json
from pathlib import Path
import threading
from typing import Any

import pytest

from mvp.remediation_v2_app import (
    ApiError,
    AppConfig,
    ProductStore,
    create_server,
    detect_db_credentials,
    sanitize_broker_result,
    validate_contract_import,
    validate_diagnose,
)


class FakeGateway:
    def __init__(self) -> None:
        self.diagnose_calls = 0
        self.import_calls = 0

    def health(self) -> dict[str, Any]:
        return {"ready": True, "canonical_decision_authority": True}

    def scenarios(self) -> dict[str, Any]:
        return {"registered_artifacts": [{
            "scenario_handle": "RV2-P2P-001", "title": "P2P local synthetic", "pipeline": "PROCURE_TO_PAY"
        }]}

    def diagnose(self, value: dict[str, Any], _key: str) -> dict[str, Any]:
        self.diagnose_calls += 1
        return {
            "run_id": "RUN-LOCAL-001", "scenario_handle": value["scenario_handle"],
            "verdict": "SUPPORTED_NOT_UNIQUE", "status": "MEASURED",
            "detection": {"status": "DISCREPANCY_OBSERVED"},
            "metric": {"metric_id": "invoice_receipt_variance_amount", "unit": "currency_unit", "observed_value": "15.00"},
            "lineage": {"nodes": [{"id": "invoice_lines"}, {"id": "metric", "highlighted": True}]},
            "candidates": [{"candidate_id": "C-1", "mechanism": "F03", "selected": True}],
            "supporting_evidence": ["receipt:R-1"], "contradicting_evidence": [],
            "alternatives": ["F02 remains unknown"], "uncertainty": {"status": "UNRESOLVED"},
            "replay": {"target_recovered": True}, "controls": {"protected": "PASS"},
            "budget": {"sql_cap": 60}, "cost": {"physical_sql": 7, "elapsed_ms": 12},
            "receipt_ids": ["R-1"], "limitations": ["Synthetic development only"],
            "p2": {"mode": value["ranking_mode"], "can_verify": False}, "n6": {"enabled": False},
        }

    def import_contract(self, value: dict[str, Any], _key: str) -> dict[str, Any]:
        self.import_calls += 1
        return {"status": "VALIDATED_METADATA_ONLY", "profile": value["schema_profile"],
                "mappings": value["mappings"], "registered_artifacts": []}


def request(port: int, method: str, path: str, value: Any | None = None,
            headers: dict[str, str] | None = None) -> tuple[int, dict[str, Any], dict[str, str]]:
    connection = HTTPConnection("127.0.0.1", port, timeout=3)
    body = None if value is None else json.dumps(value)
    actual = dict(headers or {})
    if body is not None:
        actual.setdefault("Content-Type", "application/json")
    connection.request(method, path, body=body, headers=actual)
    response = connection.getresponse()
    parsed = json.loads(response.read())
    response_headers = {key.lower(): val for key, val in response.getheaders()}
    connection.close()
    return response.status, parsed, response_headers


@pytest.fixture()
def app(tmp_path: Path):
    gateway = FakeGateway()
    config = AppConfig("http://127.0.0.1:18189", tmp_path / "store.sqlite3", port=0)
    server = create_server(config, gateway)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server.server_address[1], gateway, config.store_path
    server.shutdown()
    server.server_close()
    thread.join(timeout=3)


def new_session(port: int) -> tuple[str, str]:
    status, value, _ = request(port, "POST", "/api/session", {})
    assert status == 201
    return value["session_id"], value["token"]


def auth(session: str, token: str, idempotency: str | None = None) -> dict[str, str]:
    value = {"X-Session-ID": session, "Authorization": "Bearer " + token}
    if idempotency:
        value["Idempotency-Key"] = idempotency
    return value


def test_configuration_is_loopback_only_and_detects_db_credentials() -> None:
    with pytest.raises(ValueError, match="PRODUCT_MUST_BIND_LOOPBACK"):
        AppConfig("http://127.0.0.1:1", Path("ignored"), host="0.0.0.0")
    with pytest.raises(ValueError, match="BROKER_MUST_BE_LOOPBACK_HTTP"):
        AppConfig("https://example.test", Path("ignored"))
    assert detect_db_credentials({"PGPASSWORD": "not-printed", "OTHER": "x"}) == ["PGPASSWORD"]


def test_health_and_session_persist_without_raw_token(app) -> None:
    port, _, store_path = app
    status, health, _ = request(port, "GET", "/api/health")
    assert status == 200 and health["status"] == "READY"
    session_id, token = new_session(port)
    with ProductStore(store_path).connect() as db:
        row = db.execute("SELECT token_sha256 FROM sessions WHERE session_id=?", (session_id,)).fetchone()
    assert row[0] != token and len(row[0]) == 64


def test_diagnose_is_idempotent_and_payload_conflict_is_rejected(app) -> None:
    port, gateway, _ = app
    session_id, token = new_session(port)
    headers = auth(session_id, token, "diagnose-key-0000000001")
    payload = {"scenario_handle": "RV2-P2P-001", "ranking_mode": "P0_DETERMINISTIC"}
    first = request(port, "POST", "/api/diagnose", payload, headers)
    second = request(port, "POST", "/api/diagnose", payload, headers)
    assert first[0] == second[0] == 200
    assert first[1]["record_id"] == second[1]["record_id"]
    assert second[2]["x-idempotent-replay"] == "true"
    assert gateway.diagnose_calls == 1
    conflict = request(port, "POST", "/api/diagnose", {
        "scenario_handle": "RV2-P2P-OTHER", "ranking_mode": "P0_DETERMINISTIC"
    }, headers)
    assert conflict[0] == 409
    assert conflict[1]["error"] == "IDEMPOTENCY_KEY_PAYLOAD_CONFLICT"


def test_export_and_history_are_isolated_by_session(app) -> None:
    port, _, _ = app
    s1, t1 = new_session(port)
    s2, t2 = new_session(port)
    status, result, _ = request(port, "POST", "/api/diagnose", {
        "scenario_handle": "RV2-P2P-001", "ranking_mode": "P0_DETERMINISTIC"
    }, auth(s1, t1, "diagnose-key-0000000002"))
    assert status == 200
    record_id = result["record_id"]
    assert request(port, "GET", "/api/export/" + record_id, headers=auth(s1, t1))[0] == 200
    assert request(port, "GET", "/api/export/" + record_id, headers=auth(s2, t2))[0] == 404
    assert request(port, "GET", "/api/history", headers=auth(s2, t2))[1]["results"] == []


def test_sql_and_extra_fields_never_reach_gateway(app) -> None:
    port, gateway, _ = app
    session_id, token = new_session(port)
    status, value, _ = request(port, "POST", "/api/diagnose", {
        "scenario_handle": "RV2-P2P-001", "ranking_mode": "P0_DETERMINISTIC", "sql": "SELECT 1"
    }, auth(session_id, token, "diagnose-key-0000000003"))
    assert status == 400 and value["error"] == "DIAGNOSE_FIELDS_INVALID"
    assert gateway.diagnose_calls == 0


def test_note_is_explicitly_not_human_adjudication(app) -> None:
    port, _, _ = app
    session_id, token = new_session(port)
    result = request(port, "POST", "/api/diagnose", {
        "scenario_handle": "RV2-P2P-001", "ranking_mode": "P0_DETERMINISTIC"
    }, auth(session_id, token, "diagnose-key-0000000004"))[1]
    status, note, _ = request(port, "POST", f"/api/results/{result['record_id']}/notes", {
        "note": "Cần reviewer độc lập kiểm tra receipt."
    }, auth(session_id, token))
    assert status == 201 and note["status"] == "UNVERIFIED_PERSONAL_NOTE"


def test_validators_are_fail_closed_and_broker_gold_is_rejected() -> None:
    with pytest.raises(ApiError):
        validate_diagnose({"scenario_handle": "X", "ranking_mode": "P0", "query": "SELECT 1"})
    with pytest.raises(ApiError, match="BROKER_RESPONSE_CONTAINS_FORBIDDEN_FIELD"):
        sanitize_broker_result({"status": "OK", "hidden_label": "F03"})
    template = json.loads((Path(__file__).parents[1] / "mvp/remediation_v2/public_onboarding_v1.json").read_text(encoding="utf-8"))
    clean = validate_contract_import({key: template[key] for key in (
        "dataset_id", "version", "source_kind", "schema_profile", "contract", "mappings"
    )})
    assert clean["contract"]["pipeline"] == "PROCURE_TO_PAY"
    dirty = json.loads(json.dumps(clean))
    dirty["schema_profile"]["relations"][0]["name"] = "orders; DROP TABLE orders"
    with pytest.raises(ApiError, match="DECLARATIVE_IDENTIFIER_INVALID"):
        validate_contract_import(dirty)


def test_session_and_result_survive_real_server_restart(tmp_path: Path) -> None:
    gateway = FakeGateway()
    store_path = tmp_path / "restart.sqlite3"
    config = AppConfig("http://127.0.0.1:18189", store_path, port=0)
    first = create_server(config, gateway)
    first_thread = threading.Thread(target=first.serve_forever, daemon=True)
    first_thread.start()
    first_port = first.server_address[1]
    session_id, token = new_session(first_port)
    result = request(first_port, "POST", "/api/diagnose", {
        "scenario_handle": "RV2-P2P-001", "ranking_mode": "P0_DETERMINISTIC"
    }, auth(session_id, token, "diagnose-key-restart-001"))[1]
    first.shutdown(); first.server_close(); first_thread.join(timeout=3)

    second = create_server(config, gateway)
    second_thread = threading.Thread(target=second.serve_forever, daemon=True)
    second_thread.start()
    try:
        second_port = second.server_address[1]
        status, restored, _ = request(
            second_port, "GET", "/api/results/" + result["record_id"], headers=auth(session_id, token)
        )
        assert status == 200
        assert restored["result_sha256"] == result["result_sha256"]
    finally:
        second.shutdown(); second.server_close(); second_thread.join(timeout=3)


def test_real_browser_clickthrough_and_capture(app) -> None:
    playwright = pytest.importorskip("playwright.sync_api")
    edge = Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")
    if not edge.exists():
        pytest.skip("System Edge is unavailable")
    port, _, _ = app
    screenshot = Path(__file__).parents[1] / ".state/remediation_v2/browser_e2e.png"
    screenshot.parent.mkdir(parents=True, exist_ok=True)
    with playwright.sync_playwright() as runtime:
        browser = runtime.chromium.launch(executable_path=str(edge), headless=True)
        page = browser.new_page(viewport={"width": 1440, "height": 1050})
        page.goto(f"http://127.0.0.1:{port}/", wait_until="networkidle")
        page.get_by_role("button", name="Tạo phiên điều tra").click()
        playwright.expect(page.locator("#run")).to_be_enabled()
        page.get_by_role("button", name="Chạy chẩn đoán").click()
        playwright.expect(page.locator("#result")).to_be_visible()
        assert page.locator("#verdict").inner_text().startswith("SUPPORTED_NOT_UNIQUE")
        page.locator("#note").fill("Kiểm tra trực quan cục bộ; không phải human adjudication.")
        page.get_by_role("button", name="Lưu vào phiên").click()
        playwright.expect(page.locator("#noteState")).to_contain_text("UNVERIFIED_PERSONAL_NOTE")
        page.screenshot(path=str(screenshot), full_page=True)
        browser.close()
    assert screenshot.stat().st_size > 10_000
