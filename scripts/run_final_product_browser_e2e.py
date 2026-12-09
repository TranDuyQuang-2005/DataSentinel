"""Browser/API E2E for the canonical MVP and two new reviewed structures."""

from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from typing import Any
from urllib.error import URLError
from urllib.request import urlopen

from playwright.sync_api import sync_playwright


ROOT = Path(__file__).resolve().parents[1]
RUN_ID = "20261207_final_reproducibility_scientific_validity_01"
RUN_DIR = ROOT / "runs" / RUN_ID
SHOT_DIR = ROOT / "docs/research/final_reproducibility_scientific_validity/screenshots"
BASE = "http://127.0.0.1:18088"


def _start() -> subprocess.Popen[bytes]:
    return subprocess.Popen(
        [sys.executable, "mvp/independent_engine_v1_server.py", "--host", "127.0.0.1",
         "--port", "18088", "--enable-frozen-rankers"],
        cwd=ROOT,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=os.environ.copy(),
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )


def _wait_ready(process: subprocess.Popen[bytes]) -> None:
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError("PRODUCT_PROCESS_EXITED_BEFORE_READY")
        try:
            with urlopen(BASE + "/api/health", timeout=2) as response:
                if response.status == 200:
                    return
        except (URLError, TimeoutError, ConnectionError):
            time.sleep(0.2)
    raise RuntimeError("PRODUCT_PROCESS_READY_TIMEOUT")


def main() -> int:
    SHOT_DIR.mkdir(parents=True, exist_ok=True)
    process = _start()
    try:
        _wait_ready(process)
        checks: dict[str, bool] = {}
        measured: dict[str, Any] = {}
        console_errors: list[str] = []
        page_errors: list[str] = []
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            context = browser.new_context(viewport={"width": 1440, "height": 1000}, locale="vi-VN")
            page = context.new_page()
            page.on("console", lambda message: console_errors.append(message.text) if message.type == "error" else None)
            page.on("pageerror", lambda error: page_errors.append(str(error)))
            page.goto(BASE, wait_until="networkidle")
            page.locator("#health").wait_for(state="visible")
            health = page.evaluate("async () => (await fetch('/api/health')).json()")
            checks["canonical_mvp_controlled_mode"] = health["status"] == "LOCAL_R3_PASS_RANKING_ONLY"
            checks["p0_broker_authority"] = health["p0_decision_authority"] is True
            checks["n6_product_off"] = health["n6_enabled"] is False
            checks["human_review_zero"] = health["human_reviewer_count"] == 0
            checks["frozen_models_loaded"] = all(
                health["p1_p2_status"][method]["available"] is True
                for method in ("P1", "P2")
            )

            profiles = page.evaluate("async () => (await fetch('/api/onboarding/profiles')).json()")
            checks["two_distinct_new_structures"] = {
                row["structure"] for row in profiles["profiles"]
            } == {"VENDOR_INVOICE_EVENT_MULTISET", "SERVICE_COMPOSITE_TWO_CHILD"}
            onboarding_results = page.evaluate(
                """async profiles => {
                  const results=[];
                  for (const profile of profiles) {
                    const onboardResponse=await fetch('/api/onboard',{method:'POST',headers:{
                      'content-type':'application/json','X-DataSentinel-Session':sessionId,
                      'X-DataSentinel-Token':sessionToken},body:JSON.stringify({profile_id:profile.profile_id})});
                    const onboard=await onboardResponse.json();
                    const b=onboard.diagnosis_request_binding;
                    const diagnoseResponse=await fetch('/api/diagnose',{method:'POST',headers:{
                      'content-type':'application/json','X-DataSentinel-Session':sessionId,
                      'X-DataSentinel-Token':sessionToken},body:JSON.stringify({...b,
                      request_id:crypto.randomUUID(),method:'P2'})});
                    results.push({profile,onboard_status:onboardResponse.status,onboard,
                      diagnose_status:diagnoseResponse.status,diagnosis:await diagnoseResponse.json()});
                  }
                  return results;
                }""",
                profiles["profiles"],
            )
            measured["new_structures"] = onboarding_results
            checks["catalog_validation_2_of_2"] = all(
                row["onboard_status"] == 200
                and row["onboard"]["status"] == "ONBOARDED_VALIDATED"
                and row["onboard"]["required_tables"] == row["onboard"]["observed_tables"]
                for row in onboarding_results
            )
            checks["live_p2_diagnosis_2_of_2"] = all(
                row["diagnose_status"] == 200
                and row["diagnosis"]["effective_method"] == "P2"
                and row["diagnosis"]["receipt_graph_valid"] is True
                and row["diagnosis"]["same_snapshot_verified"] is True
                and row["diagnosis"]["ranker_can_set_verdict"] is False
                and row["diagnosis"]["source_write_attempts"] == 0
                for row in onboarding_results
            )
            checks["actual_impact_query_2_of_2"] = all(
                row["diagnosis"]["impact"]["measurement_complete"] is True
                and row["diagnosis"]["impact"]["measurement_scope"]
                == "ACTUAL_REGISTERED_REPORT_QUERY_FROM_BROKER_BASELINE"
                and bool(row["diagnosis"]["impact"]["observed_reports"])
                for row in onboarding_results
            )
            checks["no_prepared_repair_sql_in_onboarding_response"] = all(
                all(token not in json.dumps(row["onboard"], sort_keys=True).lower()
                    for token in ("repair_sql", "patch_sql", "candidate_sql", "reference_sql"))
                for row in onboarding_results
            )
            page.screenshot(path=str(SHOT_DIR / "01_new_structure_diagnosis.png"), full_page=True)

            page.locator("#incident").select_option("ENG-F03-COMPOSITE")
            page.locator("#method").select_option("P2")
            page.locator("#run").click()
            page.locator("#decision .statusline").wait_for(timeout=60_000)
            main_result = json.loads(page.locator("#result").text_content())
            checks["main_ui_p2_broker_diagnosis"] = all((
                main_result["effective_method"] == "P2",
                main_result["verdict"] == "VERIFIED_IN_SCOPE",
                main_result["receipt_graph_valid"] is True,
                main_result["ranker_can_set_verdict"] is False,
            ))
            page.locator("#replay").click()
            page.get_by_text("Idempotent replay", exact=True).wait_for(timeout=30_000)
            replay = json.loads(page.locator("#result").text_content())
            checks["idempotent_replay"] = replay["idempotent_replay"] is True
            page.screenshot(path=str(SHOT_DIR / "02_main_ui_receipts.png"), full_page=True)

            rejection = page.evaluate(
                """async () => {const r=await fetch('/api/diagnose',{method:'POST',headers:{
                  'content-type':'application/json','X-DataSentinel-Session':sessionId,
                  'X-DataSentinel-Token':sessionToken},body:JSON.stringify({sql:'SELECT 1'})});
                  return {status:r.status,body:await r.json()};}"""
            )
            checks["arbitrary_sql_rejected"] = rejection == {
                "status": 400, "body": {"error": "FORBIDDEN_FIELD", "paths": ["sql"]},
            }
            public_text = json.dumps({"health": health, "profiles": profiles, "rows": onboarding_results}).lower()
            checks["no_credential_disclosure"] = (
                all(token not in public_text for token in ("password", "dsn", "signing_key", "session_token"))
                and all(row["onboard"]["credentials_accepted_or_exposed"] is False for row in onboarding_results)
            )
            page.set_viewport_size({"width": 390, "height": 844})
            page.reload(wait_until="networkidle")
            dimensions = page.evaluate("({scroll:document.documentElement.scrollWidth,viewport:window.innerWidth})")
            checks["responsive_no_horizontal_overflow"] = dimensions["scroll"] <= dimensions["viewport"]
            checks["mobile_controls_visible"] = all((
                page.locator("#run").is_visible(), page.locator("#incident").is_visible(),
                page.locator("#method").is_visible(),
            ))
            page.screenshot(path=str(SHOT_DIR / "03_mobile.png"), full_page=True)
            browser.close()

        unexpected = [row for row in console_errors if "status of 400" not in row]
        checks["no_unexpected_browser_errors"] = not unexpected and not page_errors
        screenshots = [{
            "path": path.relative_to(ROOT).as_posix(),
            "sha256": sha256(path.read_bytes()).hexdigest(),
            "size_bytes": path.stat().st_size,
        } for path in sorted(SHOT_DIR.glob("*.png"))]
        output = {
            "schema_version": "datasentinel-final-product-browser-e2e-1.0.0",
            "claim_status": "MEASURED",
            "run_id": RUN_ID,
            "measured_at_utc": datetime.now(timezone.utc).isoformat(),
            "browser": "PLAYWRIGHT_BUNDLED_CHROMIUM_LOCAL_HEADLESS",
            "scope": "LOCAL_EXPOSED_SYNTHETIC_CANONICAL_MVP",
            "external_service_used": False,
            "checks": checks,
            "measured": measured,
            "unexpected_console_errors": unexpected,
            "page_errors": page_errors,
            "screenshots": screenshots,
            "status": "PASS" if all(checks.values()) else "FAIL",
        }
        (RUN_DIR / "PRODUCT_BROWSER_E2E_ACTUAL.json").write_text(
            json.dumps(output, ensure_ascii=True, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        print(json.dumps({
            "status": output["status"], "passed": sum(checks.values()),
            "total": len(checks), "screenshots": len(screenshots),
        }, sort_keys=True))
        return 0 if output["status"] == "PASS" else 1
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=10)


if __name__ == "__main__":
    raise SystemExit(main())
