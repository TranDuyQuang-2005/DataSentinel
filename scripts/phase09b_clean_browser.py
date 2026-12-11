"""Actual browser smoke for the clean Phase 09B extraction."""

from __future__ import annotations

import json
from pathlib import Path
import sys

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts import datasentinel_monitor as phase09b


def main() -> int:
    runtime = phase09b.runtime_status(phase09b.APP_RUNTIME, "application")
    if runtime["status"] != "RUNNING":
        raise RuntimeError("CLEAN_APPLICATION_NOT_RUNNING")
    screenshots = ROOT / "clean_browser_screenshots"
    screenshots.mkdir(exist_ok=True)
    checks: dict[str, bool] = {}
    errors: list[str] = []
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        context = browser.new_context(viewport={"width": 1280, "height": 800}, locale="vi-VN", accept_downloads=True)
        page = context.new_page()
        page.on("pageerror", lambda error: errors.append("PAGE:" + str(error)))
        page.on("console", lambda message: errors.append("CONSOLE:" + message.text) if message.type == "error" else None)
        page.on("requestfailed", lambda request: errors.append("REQUEST:" + request.url))
        page.goto(runtime["url"], wait_until="networkidle")
        checks["actual_dashboard"] = page.locator("#kpis .kpi").count() == 4
        checks["clean_source_enrolled"] = "4" in page.locator("#kpis").inner_text()
        page.locator('.nav button[data-page="incidents"]').click()
        page.locator("#incidentList button").first.click()
        checks["incident_and_verdict"] = "Đã xác minh trong phạm vi kiểm tra" in page.locator("#incidentDetail").inner_text()
        page.get_by_role("button", name="Xem bằng chứng").click()
        evidence = page.locator("#evidenceView").inner_text()
        checks["actual_grouped_evidence"] = page.locator("#evidenceView table").first.locator("tbody tr").count() >= 2
        checks["actual_impact"] = "CLEAN-EVENT-OPERATIONS-SUMMARY:v1" in evidence
        checks["actual_graph"] = page.locator("#evidenceView svg line.edge").count() >= 1
        page.screenshot(path=str(screenshots / "clean_evidence_1280x800.png"), full_page=True)
        page.locator('.nav button[data-page="incidents"]').click()
        page.locator("#incidentList button").first.click()
        with page.expect_download() as download_info:
            page.get_by_role("button", name="Xuất báo cáo").click()
        download = download_info.value
        exported = ROOT / "clean_sanitized_export.json"
        download.save_as(exported)
        export_doc = json.loads(exported.read_text(encoding="utf-8"))
        checks["sanitized_export"] = all(value is False for value in export_doc["content_controls"].values())
        page.locator('.nav button[data-page="notifications"]').click()
        checks["persisted_notifications"] = page.locator("#notificationList article").count() > 0
        page.reload(wait_until="networkidle")
        checks["restart_persistence_visible"] = page.locator("#kpis .kpi").count() == 4
        context.close()
        mobile = browser.new_context(viewport={"width": 390, "height": 844}, locale="vi-VN")
        mobile_page = mobile.new_page(); mobile_page.goto(runtime["url"], wait_until="networkidle")
        checks["mobile_no_horizontal_overflow"] = mobile_page.locator("body").evaluate("el => el.scrollWidth <= el.clientWidth + 2")
        mobile_page.screenshot(path=str(screenshots / "clean_mobile_390x844.png"), full_page=True)
        mobile.close(); browser.close()
    checks["no_browser_errors"] = not errors
    result = {
        "schema_version": "datasentinel-phase09b-clean-browser-v1", "claim_status": "MEASURED",
        "actual_backend": runtime["url"], "api_mocked": False, "checks": checks,
        "passed": sum(checks.values()), "total": len(checks), "errors": errors,
        "human_usability": "NOT_VERIFIED",
    }
    (ROOT / "clean_browser_result.json").write_text(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    return 0 if result["passed"] == result["total"] else 1


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
