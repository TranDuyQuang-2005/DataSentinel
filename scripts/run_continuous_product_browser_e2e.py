"""Browser E2E for the synchronized continuous-development product source."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from typing import Any
from urllib.request import urlopen

from playwright.sync_api import sync_playwright


def _wait(base: str, process: subprocess.Popen[Any]) -> None:
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError("PRODUCT_PROCESS_EXITED_BEFORE_READY")
        try:
            with urlopen(base + "/api/health", timeout=2) as response:  # noqa: S310 - fixed loopback
                if response.status == 200:
                    return
        except OSError:
            time.sleep(0.25)
    raise RuntimeError("PRODUCT_PROCESS_READY_TIMEOUT")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--screenshots", type=Path, required=True)
    parser.add_argument("--port", type=int, default=18091)
    parser.add_argument("--server-python", type=Path)
    args = parser.parse_args()
    root = args.root.resolve()
    output = args.output.resolve()
    shots = args.screenshots.resolve()
    shots.mkdir(parents=True, exist_ok=True)
    base = f"http://127.0.0.1:{args.port}"
    server_python = (args.server_python or Path(sys.executable)).resolve()
    process = subprocess.Popen(
        [str(server_python), str(root / "mvp/independent_engine_v1_server.py"),
         "--host", "127.0.0.1", "--port", str(args.port), "--enable-frozen-rankers"],
        cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        env=os.environ.copy(), creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    try:
        _wait(base, process)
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
            page.goto(base, wait_until="networkidle")
            health = page.evaluate("async () => (await fetch('/api/health')).json()")
            checks.update({
                "canonical_local_mode": health["status"] == "LOCAL_R3_PASS_RANKING_ONLY",
                "p0_verification_authority": health["p0_decision_authority"] is True,
                "n6_off": health["n6_enabled"] is False,
                "human_review_zero": health["human_reviewer_count"] == 0,
                "frozen_models_loaded": all(health["p1_p2_status"][name]["available"] for name in ("P1", "P2")),
            })
            profiles = page.evaluate("async () => (await fetch('/api/onboarding/profiles')).json()")
            onboarding = page.evaluate(
                """async profiles => {const results=[]; for (const profile of profiles) {
                const a=await fetch('/api/onboard',{method:'POST',headers:{'content-type':'application/json',
                'X-DataSentinel-Session':sessionId,'X-DataSentinel-Token':sessionToken},
                body:JSON.stringify({profile_id:profile.profile_id})}); const onboard=await a.json();
                const b=onboard.diagnosis_request_binding; const d=await fetch('/api/diagnose',{method:'POST',
                headers:{'content-type':'application/json','X-DataSentinel-Session':sessionId,
                'X-DataSentinel-Token':sessionToken},body:JSON.stringify({...b,request_id:crypto.randomUUID(),method:'P2'})});
                results.push({profile,onboard_status:a.status,onboard,diagnose_status:d.status,diagnosis:await d.json()});}
                return results;}""", profiles["profiles"],
            )
            measured["onboarding"] = onboarding
            checks["onboarding_catalog_validation"] = bool(onboarding) and all(
                row["onboard_status"] == 200 and row["onboard"]["status"] == "ONBOARDED_VALIDATED"
                for row in onboarding
            )
            checks["onboarding_live_broker_diagnosis"] = bool(onboarding) and all(
                row["diagnose_status"] == 200
                and row["diagnosis"]["effective_method"] == "P2"
                and row["diagnosis"]["receipt_graph_valid"] is True
                and row["diagnosis"]["source_write_attempts"] == 0
                for row in onboarding
            )
            checks["measured_impact_queries"] = bool(onboarding) and all(
                row["diagnosis"]["impact"]["measurement_complete"] is True
                and row["diagnosis"]["impact"]["observed_reports"]
                for row in onboarding
            )
            page.screenshot(path=str(shots / "01_onboarding.png"), full_page=True)

            page.locator("#incident").select_option("ENG-F03-COMPOSITE")
            page.locator("#method").select_option("P2")
            page.locator("#run").click()
            page.locator("#decision .statusline").wait_for(timeout=60_000)
            diagnosis = json.loads(page.locator("#result").text_content())
            measured["main_diagnosis"] = diagnosis
            checks["main_p2_ranking_bcrv_verification"] = all((
                diagnosis["effective_method"] == "P2",
                diagnosis["verdict"] == "VERIFIED_IN_SCOPE",
                diagnosis["receipt_graph_valid"] is True,
                diagnosis["ranker_can_set_verdict"] is False,
            ))
            page.locator("#replay").click()
            page.get_by_text("Idempotent replay", exact=True).wait_for(timeout=30_000)
            replay = json.loads(page.locator("#result").text_content())
            checks["idempotent_replay"] = replay["idempotent_replay"] is True
            page.screenshot(path=str(shots / "02_receipts.png"), full_page=True)
            rejection = page.evaluate(
                """async () => {const r=await fetch('/api/diagnose',{method:'POST',headers:{
                'content-type':'application/json','X-DataSentinel-Session':sessionId,
                'X-DataSentinel-Token':sessionToken},body:JSON.stringify({sql:'SELECT 1'})});
                return {status:r.status,body:await r.json()};}"""
            )
            checks["arbitrary_sql_rejected"] = rejection == {
                "status": 400, "body": {"error": "FORBIDDEN_FIELD", "paths": ["sql"]},
            }
            public_text = json.dumps({"health": health, "profiles": profiles, "onboarding": onboarding}).lower()
            checks["no_secret_or_credential_disclosure"] = all(
                token not in public_text for token in ("password", "dsn", "signing_key", "session_token")
            )
            page.set_viewport_size({"width": 390, "height": 844})
            page.reload(wait_until="networkidle")
            dimensions = page.evaluate("({scroll:document.documentElement.scrollWidth,viewport:window.innerWidth})")
            checks["responsive_layout"] = dimensions["scroll"] <= dimensions["viewport"]
            page.screenshot(path=str(shots / "03_mobile.png"), full_page=True)
            browser.close()
        unexpected = [row for row in console_errors if "status of 400" not in row]
        checks["no_unexpected_browser_errors"] = not unexpected and not page_errors
        screenshots = [{
            "path": path.name, "bytes": path.stat().st_size,
            "sha256": sha256(path.read_bytes()).hexdigest(),
        } for path in sorted(shots.glob("*.png"))]
        result = {
            "schema_version": "datasentinel-continuous-product-browser-e2e-1.0.0",
            "claim_status": "MEASURED", "measured_at_utc": datetime.now(timezone.utc).isoformat(),
            "source_root": str(root), "server_python": str(server_python),
            "browser": "PLAYWRIGHT_BUNDLED_CHROMIUM_LOCAL_HEADLESS",
            "external_service_used": False, "checks": checks, "measured": measured,
            "unexpected_console_errors": unexpected, "page_errors": page_errors,
            "screenshots": screenshots, "status": "PASS" if all(checks.values()) else "FAIL",
        }
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(result, indent=2, sort_keys=True, default=str) + "\n", encoding="utf-8")
        print(json.dumps({"status": result["status"], "passed": sum(checks.values()), "total": len(checks)}))
        return 0 if result["status"] == "PASS" else 1
    finally:
        if process.poll() is None:
            process.terminate()
        try:
            stdout, stderr = process.communicate(timeout=15)
        except subprocess.TimeoutExpired:
            process.kill()
            stdout, stderr = process.communicate(timeout=5)
        (output.parent / "PRODUCT_SERVER_LOG.json").write_text(json.dumps({
            "exit_code": process.returncode,
            "stdout_sha256": sha256(stdout.encode()).hexdigest(),
            "stderr_sha256": sha256(stderr.encode()).hexdigest(),
            "stderr_tail": stderr[-2000:],
        }, indent=2, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    raise SystemExit(main())
