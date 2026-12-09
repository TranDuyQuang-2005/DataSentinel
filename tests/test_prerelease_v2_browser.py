from __future__ import annotations

from http.client import HTTPConnection
import json
from pathlib import Path
import threading

import pytest

from mvp.prerelease_v2_server import create_server, public_evidence


def _request(port: int, method: str, path: str, value=None):
    connection = HTTPConnection("127.0.0.1", port, timeout=5)
    body = None if value is None else json.dumps(value)
    headers = {} if body is None else {"Content-Type": "application/json"}
    connection.request(method, path, body=body, headers=headers)
    response = connection.getresponse()
    payload = response.read()
    connection.close()
    return response.status, payload


@pytest.fixture()
def server():
    instance = create_server(port=0)
    thread = threading.Thread(target=instance.serve_forever, daemon=True)
    thread.start()
    try:
        yield instance.server_address[1]
    finally:
        instance.shutdown(); instance.server_close(); thread.join(timeout=3)


def test_api_matches_raw_acceptance_and_rejects_sql(server: int) -> None:
    status, raw = _request(server, "GET", "/api/evidence")
    assert status == 200
    evidence = json.loads(raw)
    assert evidence == public_evidence()
    assert evidence["public_sql_endpoint"] is False
    status, raw = _request(server, "POST", "/api/select", {
        "registration_id": "PRC2-REG-SERVICE", "sql": "DROP TABLE x"
    })
    assert status == 400
    assert json.loads(raw)["error"] == "ONLY_REGISTRATION_ID_ACCEPTED"


def test_browser_clickthrough_agrees_with_broker_artifact(server: int) -> None:
    playwright = pytest.importorskip("playwright.sync_api")
    edge = Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")
    if not edge.exists():
        pytest.skip("System Edge is unavailable")
    screenshot = Path(__file__).parents[1] / ".state/prerelease_v2_regression/BROWSER_E2E.png"
    screenshot.parent.mkdir(parents=True, exist_ok=True)
    with playwright.sync_playwright() as runtime:
        browser = runtime.chromium.launch(executable_path=str(edge), headless=True)
        page = browser.new_page(viewport={"width": 1440, "height": 1000})
        page.goto(f"http://127.0.0.1:{server}/", wait_until="networkidle")
        page.get_by_role("button", name="Service composite").click()
        playwright.expect(page.locator("#result")).to_contain_text("VERIFIED_IN_SCOPE")
        playwright.expect(page.locator("#result")).to_contain_text("PRC2-REG-SERVICE-BROKER")
        page.screenshot(path=str(screenshot), full_page=True)
        browser.close()
    assert screenshot.stat().st_size > 10_000
