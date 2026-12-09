"""Install, run, browser-test and security-test the standalone ZIP."""

from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
from typing import Any
from urllib.error import HTTPError
from urllib.request import Request, urlopen
import zipfile

import psycopg
from playwright.sync_api import sync_playwright


ROOT = Path(__file__).resolve().parents[1]
RUN = ROOT / "runs/20261209_algorithmic_completion_01"
ZIP = Path("E:/DataSentinel_Handovers/algorithmic_completion/DataSentinel_Algorithmic_Completion_Standalone_Live_v4.zip")
CLEAN = ROOT / ".state/20261209_algorithmic_completion_01/product_clean_extract_07"
VENV = CLEAN / ".venv"
PYTHON = VENV / "Scripts/python.exe"
PORT = 18113
BASE = f"http://127.0.0.1:{PORT}"
SCREENSHOT = RUN / "BROWSER_E2E.png"


def file_hash(path: Path) -> str:
    return sha256(path.read_bytes()).hexdigest()


def write_new(path: Path, value: Any) -> None:
    if path.exists():
        raise RuntimeError("APPEND_ONLY_ARTIFACT_EXISTS:" + path.name)
    path.write_text(json.dumps(value, indent=2, sort_keys=True, default=str) + "\n", encoding="utf-8")


def run(command: list[str], *, cwd: Path, env: dict[str, str], timeout: int = 180) -> dict[str, Any]:
    started = time.perf_counter()
    value = subprocess.run(command, cwd=cwd, env=env, text=True, capture_output=True, timeout=timeout)
    return {
        "command": command, "exit_code": value.returncode,
        "stdout_tail": value.stdout[-3000:], "stderr_tail": value.stderr[-3000:],
        "wall_ms": round((time.perf_counter() - started) * 1000, 3),
    }


def wait_ready() -> None:
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        try:
            with urlopen(BASE + "/api/evidence", timeout=2) as response:
                if response.status == 200:
                    return
        except OSError:
            time.sleep(0.25)
    raise RuntimeError("CLEAN_SERVER_READY_TIMEOUT")


def http_json(path: str, *, method: str = "GET", body: dict[str, Any] | None = None, headers: dict[str, str] | None = None) -> tuple[int, Any]:
    payload = None if body is None else json.dumps(body).encode("utf-8")
    request = Request(BASE + path, data=payload, method=method, headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def main() -> int:
    targets = [
        RUN / "FULL_DEPENDENCY_CLOSURE_V4.json", RUN / "OFFLINE_INSTALLATION_RECEIPT_V4.json",
        RUN / "BROWSER_E2E_ACCEPTANCE_V4.json", RUN / "IMPACT_PRODUCT_INTEGRATION_RESULTS_V4.json",
        RUN / "PRODUCT_SECURITY_ACCEPTANCE_V4.json",
    ]
    if any(path.exists() for path in targets) or CLEAN.exists():
        raise RuntimeError("PRODUCT_ACCEPTANCE_ALREADY_STARTED")
    CLEAN.mkdir(parents=True)
    with zipfile.ZipFile(ZIP) as archive:
        archive.extractall(CLEAN)
        zip_crc_pass = archive.testzip() is None
        zip_entry_count = len(archive.infolist())
    env = dict(os.environ)
    env.update({
        "PYTHONNOUSERSITE": "1",
        "DS_FULL_SCOPE_DB_PASSWORD_FILE": str((ROOT / ".secrets/batch11_evaluator_password.txt").resolve()),
        "DS_FULL_SCOPE_SIGNING_KEY_FILE": str((ROOT / ".secrets/batch11_broker_signing_key.txt").resolve()),
        "DATASENTINEL_DEMO_LEDGER_PATH": str((RUN / "RESOURCE_LEDGER.sqlite").resolve()),
        "DATASENTINEL_DEMO_LEDGER_RUN_ID": "20261209_algorithmic_completion_01",
        "DATASENTINEL_DEMO_LEDGER_CAP": "16000",
    })
    create = run([sys.executable, "-m", "venv", str(VENV)], cwd=CLEAN, env=env)
    if create["exit_code"] != 0:
        raise RuntimeError("CLEAN_VENV_CREATE_FAILED:" + create["stderr_tail"])
    install = run([
        str(PYTHON), "-m", "pip", "install", "--no-index", "--find-links", "wheelhouse",
        "-r", "requirements-final-reproducibility.lock",
    ], cwd=CLEAN, env=env, timeout=300)
    if install["exit_code"] != 0:
        raise RuntimeError("OFFLINE_INSTALL_FAILED:" + install["stderr_tail"])
    imports = run([
        str(PYTHON), "-c",
        "import joblib,lightgbm,numpy,psycopg,sklearn,scipy,sqlglot; from mvp.prerelease_v2_server import create_server; from research.prerelease_v2.postgres_live_backend import PostgresLiveBackend; print('DEPENDENCY_CLOSURE_PASS')",
    ], cwd=CLEAN, env=env)
    if imports["exit_code"] != 0:
        raise RuntimeError("DEPENDENCY_IMPORT_CLOSURE_FAILED:" + imports["stderr_tail"])
    setup = run([str(PYTHON), "scripts/datasentinel_demo.py", "setup"], cwd=CLEAN, env=env)
    if setup["exit_code"] != 0:
        raise RuntimeError("CLEAN_SETUP_FAILED:" + setup["stderr_tail"])
    start = run([
        str(PYTHON), "scripts/datasentinel_demo.py", "start",
        "--host", "127.0.0.1", "--port", str(PORT),
    ], cwd=CLEAN, env=env)
    if start["exit_code"] != 0:
        raise RuntimeError("CLEAN_START_FAILED:" + start["stderr_tail"])
    browser_checks: dict[str, bool] = {}
    browser_measured: dict[str, Any] = {}
    security: dict[str, Any] = {}
    impact: dict[str, Any] = {}
    try:
        wait_ready()
        status = run([str(PYTHON), "scripts/datasentinel_demo.py", "status"], cwd=CLEAN, env=env)
        browser_checks["status_command_running"] = status["exit_code"] == 0 and '"status": "RUNNING"' in status["stdout_tail"]
        edge = Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")
        if not edge.is_file():
            raise RuntimeError("SYSTEM_EDGE_UNAVAILABLE")
        with sync_playwright() as runtime:
            browser = runtime.chromium.launch(executable_path=str(edge), headless=True)
            page = browser.new_page(viewport={"width": 1440, "height": 1100}, locale="vi-VN")
            errors: list[str] = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            navigation_error: Exception | None = None
            for _attempt in range(5):
                try:
                    page.goto(BASE, wait_until="networkidle")
                    navigation_error = None
                    break
                except Exception as exc:  # preserve transient local socket startup races
                    navigation_error = exc
                    time.sleep(0.5)
            if navigation_error is not None:
                raise navigation_error
            evidence = page.evaluate("async () => (await fetch('/api/evidence')).json()")
            browser_measured["evidence"] = evidence
            browser_checks.update({
                "p0_authority_displayed": "P0 xác minh" in page.locator("body").inner_text(),
                "n6_off_displayed": "N6 OFF" in page.locator("body").inner_text(),
                "n4_partial_capability_displayed": evidence["n4_capabilities"]["status"] == "PARTIAL_DEVELOPMENT_CAPABILITY",
                "n4_live_activation_off": evidence["n4_capabilities"]["live_product_cause_set_activation"] is False,
                "impact_status_inventory_complete": set(evidence["impact_status_inventory"]) == {
                    "AFFECTED", "PARTIALLY_AFFECTED", "UNAFFECTED", "POTENTIAL_IMPACT",
                    "UNRESOLVED_DEPENDENCY", "NOT_MEASURED", "NOT_VERIFIED",
                },
            })
            page.get_by_role("button", name="Service composite").click()
            page.locator("#scenario").select_option("TARGET_DISCREPANCY")
            page.get_by_role("button", name="Chạy luồng live").click()
            page.get_by_text("Luồng live hoàn tất; kết quả gắn snapshot/receipt.").wait_for(timeout=60_000)
            service_result = json.loads(page.locator("#result").text_content())
            browser_measured["service_workflow"] = service_result
            diagnosis = service_result["diagnosis"]["diagnosis"]
            impact_result = service_result["impact"]["impact"]
            browser_checks.update({
                "full_service_workflow": all(service_result[name]["status"].endswith(("REGISTERED", "COMPLETED", "GENERATED", "VERIFIED", "EXPORTED")) for name in ()),
                "canonical_verdict": diagnosis.get("verdict") == "VERIFIED_IN_SCOPE",
                "receipt_graph_valid": diagnosis.get("receipt_graph", {}).get("valid") is True,
                "ranking_only": diagnosis.get("ranker_can_set_verdict") is False,
                "impact_measured": impact_result.get("measurement_complete") is True,
                "n6_off_in_export": service_result["exported"].get("n6_enabled") is False,
            })
            # Empty tuple above is not evidence; bind the actual stage sequence explicitly.
            browser_checks["full_service_workflow"] = (
                service_result["registration"]["status"] == "REGISTERED"
                and service_result["scanned"]["status"] == "SCANNED"
                and service_result["candidates"]["status"] == "CANDIDATES_GENERATED"
                and service_result["diagnosis"]["status"] == "DIAGNOSED"
                and service_result["impact"]["status"] == "IMPACT_COMPLETED"
                and service_result["exported"]["status"] == "EVIDENCE_EXPORTED"
            )
            compatibility = service_result["registration"]["registration"]["method_compatibility"]
            browser_checks["p1_p2_authorized_ranking_only"] = (
                compatibility["P1"]["compatible"] is True
                and compatibility["P2"]["compatible"] is True
                and diagnosis.get("ranker_can_set_verdict") is False
            )
            impact = {
                "measurement_complete": impact_result.get("measurement_complete"),
                "status": impact_result.get("status"),
                "observed_reports": impact_result.get("measured_reports", []),
                "measurement_scope": impact_result.get("measurement_scope"),
                "verdict_used_as_impact_evidence": impact_result.get("verdict_used_as_impact_evidence"),
                "impact_evidence_source": impact_result.get("impact_evidence_source"),
            }
            page.screenshot(path=str(SCREENSHOT), full_page=True)
            invalid = page.evaluate("""async () => {
              const s=await (await fetch('/api/session',{method:'POST',headers:{'content-type':'application/json'},body:'{}'})).json();
              const r=await fetch('/api/live',{method:'POST',headers:{'content-type':'application/json','X-DataSentinel-Session':s.session_id,'X-DataSentinel-Token':s.session_token},body:JSON.stringify({action:'REGISTER',request_id:'SEC-1',registration_id:'ULCP-REG-SERVICE',sql:'SELECT 1'})});
              return {status:r.status,body:await r.json()}; }""")
            security["unauthorized_sql"] = invalid
            unauthorized = page.evaluate("""async () => {const r=await fetch('/api/live',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({action:'REGISTER',request_id:'SEC-2',registration_id:'ULCP-REG-SERVICE'})});return {status:r.status,body:await r.json()};}""")
            security["unauthorized_session"] = unauthorized
            private_path = page.evaluate("""async () => {const r=await fetch('/api/private-reference');return {status:r.status,body:await r.json()};}""")
            security["private_reference_path"] = private_path
            page.set_viewport_size({"width": 390, "height": 844})
            page.reload(wait_until="networkidle")
            dims = page.evaluate("({scroll:document.documentElement.scrollWidth,viewport:window.innerWidth})")
            browser_checks["responsive_layout"] = dims["scroll"] <= dims["viewport"]
            browser_checks["no_page_errors"] = not errors
            browser.close()

        config = json.loads((CLEAN / ".state/datasentinel_demo_v1/config.json").read_text(encoding="utf-8"))
        db_options = {
            "host": os.environ.get("DS_FULL_SCOPE_DB_HOST", "127.0.0.1"),
            "port": int(os.environ.get("DS_FULL_SCOPE_DB_PORT", "55432")),
            "dbname": os.environ.get("DS_FULL_SCOPE_DB_NAME", "datasentinel_n4"),
        }
        denials = {}
        for name, user, password, statement in (
            ("source_write_denial", "ulcp_event_reader_1207", config["event_password"], "INSERT INTO ulcp_event.invoice_events VALUES(999999,'X','X',1)"),
            ("cross_connector_denial", "ulcp_event_reader_1207", config["event_password"], "SELECT * FROM ulcp_service.service_cards LIMIT 1"),
        ):
            try:
                with psycopg.connect(**db_options, user=user, password=password, autocommit=True) as connection:
                    connection.execute(statement)
                denials[name] = {"denied": False}
            except Exception as exc:
                denials[name] = {"denied": True, "error_type": type(exc).__name__}
        security.update(denials)

        invalid_receipt = run([
            str(PYTHON), "-c",
            "from research.remediation_v2_trust.receipts import ReceiptExpectation,verify_receipt_graph; e=ReceiptExpectation(*(['x']*15),('value',)); r=verify_receipt_graph([{'action_id':'x'}],[e],b'key'); assert r['valid'] is False and r['status']=='INVALID'; print('INVALID_RECEIPT_REJECTED')",
        ], cwd=CLEAN, env=env)
        security["invalid_receipt_rejection"] = invalid_receipt

        model = CLEAN / "runs/20261206_structural_diversity_r3_recovery_01/models/p1_logistic.joblib"
        original = model.read_bytes()
        model.write_bytes(original + b"TAMPER")
        tamper = run([
            str(PYTHON), "-c",
            "from research.frozen_ranker_v1 import FrozenRankingService; s=FrozenRankingService(); r=s.status(); e=str(r['P1']['error'])+str(r['P2']['error']); assert not r['P1']['available'] and not r['P2']['available'] and ('MODEL_HASH_MISMATCH' in e or 'TRUSTED_ACTION_STORE_EVIDENCE_MISMATCH' in e); print('TAMPERED_MODEL_REJECTED_TO_P0')",
        ], cwd=CLEAN, env=env)
        model.write_bytes(original)
        security["tampered_model_authorization"] = tamper
    finally:
        stop = run([str(PYTHON), "scripts/datasentinel_demo.py", "stop"], cwd=CLEAN, env=env)

    security_checks = {
        "source_write_denied": security["source_write_denial"]["denied"] is True,
        "cross_connector_denied": security["cross_connector_denial"]["denied"] is True,
        "unauthorized_sql_rejected": security["unauthorized_sql"]["status"] == 400,
        "unauthorized_session_rejected": security["unauthorized_session"]["status"] in {400, 401, 403},
        "private_reference_access_denied": security["private_reference_path"]["status"] == 404,
        "invalid_receipt_rejected": security["invalid_receipt_rejection"]["exit_code"] == 0,
        "tampered_model_rejected": security["tampered_model_authorization"]["exit_code"] == 0,
    }
    install_receipt = {
        "schema_version": "datasentinel-offline-installation-receipt-1.0.0",
        "claim_status": "MEASURED", "zip_sha256": file_hash(ZIP),
        "clean_extract_root": str(CLEAN), "original_repository_fallback": False,
        "zip_crc_pass": zip_crc_pass, "zip_entry_count": zip_entry_count,
        "venv_create": create, "offline_install": install, "import_closure": imports,
        "setup": setup, "start": start, "status": status, "stop": stop,
        "official_lifecycle_exercised": ["setup", "start", "status", "stop"],
        "status_result": "PASS" if all(row["exit_code"] == 0 for row in (create, install, imports, setup, start, status, stop)) else "FAIL",
    }
    dependency = {
        "schema_version": "datasentinel-full-dependency-closure-1.0.0",
        "claim_status": "MEASURED", "runtime_import_test": imports,
        "offline_wheel_count": len(list((CLEAN / "wheelhouse").glob("*.whl"))),
        "frontend_present": (CLEAN / "mvp/prerelease_v2.html").is_file(),
        "registration_count": len(list((CLEAN / "mvp/registrations/unified_live_v1").glob("*.json"))),
        "frozen_models_present": all((CLEAN / f"runs/20261206_structural_diversity_r3_recovery_01/models/{name}").is_file() for name in ("p1_logistic.joblib", "p2_lightgbm_ranker.joblib")),
        "status": "PASS" if imports["exit_code"] == 0 else "FAIL",
    }
    browser_result = {
        "schema_version": "datasentinel-browser-e2e-acceptance-1.0.0",
        "claim_status": "MEASURED", "measured_at_utc": datetime.now(timezone.utc).isoformat(),
        "clean_extract_root": str(CLEAN), "server_python": str(PYTHON),
        "browser": "SYSTEM_EDGE_PLAYWRIGHT_LOCAL_HEADLESS", "external_service_used": False,
        "checks": browser_checks, "measured": browser_measured,
        "screenshot": {"path": SCREENSHOT.name, "bytes": SCREENSHOT.stat().st_size, "sha256": file_hash(SCREENSHOT)},
        "status": "PASS" if all(browser_checks.values()) else "FAIL",
    }
    impact_result = {
        "schema_version": "datasentinel-impact-product-integration-1.0.0",
        "claim_status": "MEASURED", **impact,
        "status_result": "PASS" if (
            impact.get("measurement_complete") is True
            and impact.get("verdict_used_as_impact_evidence") is False
            and bool(impact.get("observed_reports"))
        ) else "FAIL",
    }
    security_result = {
        "schema_version": "datasentinel-product-security-acceptance-1.0.0",
        "claim_status": "MEASURED", "checks": security_checks, "evidence": security,
        "stale_snapshot_handling": "COVERED_BY_EXISTING_REGRESSION_NOT_REEXECUTED_IN_BROWSER_FLOW",
        "status": "PASS" if all(security_checks.values()) else "FAIL",
    }
    for path, value in zip(targets, (dependency, install_receipt, browser_result, impact_result, security_result)):
        write_new(path, value)
    overall = all(value.get("status", value.get("status_result")) == "PASS" for value in (dependency, install_receipt, browser_result, impact_result, security_result))
    print(json.dumps({
        "status": "PASS" if overall else "FAIL", "browser": browser_result["status"],
        "security": security_result["status"], "impact": impact_result["status_result"],
        "clean_extract": str(CLEAN),
    }, sort_keys=True))
    return 0 if overall else 1


if __name__ == "__main__":
    raise SystemExit(main())
