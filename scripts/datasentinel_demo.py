"""Official local DataSentinel demo launcher.

Commands: setup, start, stop, status, smoke.  This is a disposable exposed
synthetic environment. It never writes frozen research outputs and never
accepts caller SQL or credentials through the product API.
"""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import secrets
import signal
import subprocess
import sys
import time
from typing import Any, Mapping
from urllib.request import urlopen


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import psycopg

from mvp.prerelease_v2_server import create_server
from research.full_scope_v1.pg_boundary import connect
from research.prerelease_v2.live_product import UnifiedLiveProductService
from research.prerelease_v2.postgres_live_backend import (
    PostgresLiveBackend,
    TrustedExceptionAuthority,
    TrustedReferenceAuthority,
)
from research.resource_ledger_v1 import DurableSqlLedger, LedgerConnection
from scripts.run_unified_live_product_acceptance import (
    BROKER_KEY as ACCEPTANCE_BROKER_KEY,
    EXCEPTION_KEY as ACCEPTANCE_EXCEPTION_KEY,
    REFERENCE_KEY as ACCEPTANCE_REFERENCE_KEY,
    EVENT_ROLE,
    SERVICE_ROLE,
    Harness,
    SqlCounter,
    CountingConnection,
    _cleanup,
    _db_options,
    _setup,
)


STATE_DIR = ROOT / ".state" / "datasentinel_demo_v1"
CONFIG = STATE_DIR / "config.json"
RUNTIME = STATE_DIR / "runtime.json"
LOG = STATE_DIR / "server.log"
REGISTRATIONS = ROOT / "mvp/registrations/unified_live_v1"
DEFAULT_ACCEPTANCE = ROOT / "runs/20261207_r3_causal_evaluation_competition_release_01/PRODUCT_DEMO_BROWSER_ACCEPTANCE.json"
LIVE_DB = STATE_DIR / "live.sqlite3"
BROKER_DB = STATE_DIR / "broker_budget.sqlite3"


def _write(path: Path, value: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _load(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise RuntimeError("DEMO_STATE_OBJECT_REQUIRED")
    return value


def _optional_ledger() -> DurableSqlLedger | None:
    path = os.environ.get("DATASENTINEL_DEMO_LEDGER_PATH")
    run_id = os.environ.get("DATASENTINEL_DEMO_LEDGER_RUN_ID")
    cap = os.environ.get("DATASENTINEL_DEMO_LEDGER_CAP")
    if not any((path, run_id, cap)):
        return None
    if not all((path, run_id, cap)):
        raise RuntimeError("DEMO_LEDGER_ENV_INCOMPLETE")
    return DurableSqlLedger(Path(str(path)), run_id=str(run_id), cap=int(str(cap)))


def _wrap(connection: Any, ledger: DurableSqlLedger | None, phase: str) -> Any:
    if ledger is None:
        return connection
    return LedgerConnection(connection, ledger, lane="PRODUCT_DEMO", phase=phase)


def _reader_factory(user: str, password: str, counter: SqlCounter, ledger: DurableSqlLedger | None):
    def factory() -> CountingConnection:
        raw = psycopg.connect(**_db_options(user, password))
        return CountingConnection(_wrap(raw, ledger, "LIVE_READONLY_SOURCE"), counter)
    return factory


def _cleanup_sqlite() -> None:
    for path in (LIVE_DB, BROKER_DB):
        for suffix in ("", "-wal", "-shm"):
            target = Path(str(path) + suffix)
            if target.exists() and target.resolve().is_relative_to(STATE_DIR.resolve()):
                target.unlink()


def setup() -> dict[str, Any]:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    ledger = _optional_ledger()
    counter = SqlCounter()
    event_password = secrets.token_urlsafe(32)
    service_password = secrets.token_urlsafe(32)
    raw = connect(ROOT)
    admin = _wrap(raw, ledger, "DEMO_SETUP")
    try:
        try:
            _cleanup(admin, counter)
        except Exception:
            raw.rollback()
        _setup(admin, counter, event_password, service_password)
    finally:
        raw.close()
    _cleanup_sqlite()
    value = {
        "schema_version": "datasentinel-local-demo-state-1.0.0",
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "provisioned": True,
        "event_password": event_password,
        "service_password": service_password,
        "reference_key_b64": base64.b64encode(ACCEPTANCE_REFERENCE_KEY).decode("ascii"),
        "exception_key_b64": base64.b64encode(ACCEPTANCE_EXCEPTION_KEY).decode("ascii"),
        "broker_key_b64": base64.b64encode(ACCEPTANCE_BROKER_KEY).decode("ascii"),
        "public_sql_endpoint": False,
        "public_credential_endpoint": False,
        "n6_enabled": False,
        "sql_count": counter.actual,
        "failed_sql_count": counter.failed,
    }
    _write(CONFIG, value)
    try:
        os.chmod(CONFIG, 0o600)
    except OSError:
        pass
    return {key: value[key] for key in (
        "schema_version", "created_at_utc", "provisioned", "public_sql_endpoint",
        "public_credential_endpoint", "n6_enabled", "sql_count", "failed_sql_count",
    )}


def _alive(pid: int) -> bool:
    if os.name == "nt":
        # ``os.kill(pid, 0)`` is not a portable no-op probe on Windows.  Use a
        # query-only process handle so ``status`` cannot terminate the server it
        # is inspecting.
        import ctypes
        from ctypes import wintypes

        process_query_limited_information = 0x1000
        still_active = 259
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        open_process = kernel32.OpenProcess
        open_process.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
        open_process.restype = wintypes.HANDLE
        get_exit_code = kernel32.GetExitCodeProcess
        get_exit_code.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
        get_exit_code.restype = wintypes.BOOL
        close_handle = kernel32.CloseHandle
        close_handle.argtypes = (wintypes.HANDLE,)
        close_handle.restype = wintypes.BOOL
        handle = open_process(process_query_limited_information, False, int(pid))
        if not handle:
            return False
        try:
            exit_code = wintypes.DWORD()
            return bool(get_exit_code(handle, ctypes.byref(exit_code))) and exit_code.value == still_active
        finally:
            close_handle(handle)
    try:
        os.kill(pid, 0)
        return True
    except (OSError, SystemError):
        return False


def _runtime_status() -> dict[str, Any]:
    if not RUNTIME.exists():
        return {"status": "STOPPED"}
    value = _load(RUNTIME)
    pid = int(value.get("pid", 0))
    value["status"] = "RUNNING" if pid > 0 and _alive(pid) else "STALE"
    return value


def _metadata() -> dict[str, Any]:
    return {
        "registrations": [
            {"registration_id": "ULCP-REG-SERVICE"},
            {"registration_id": "ULCP-REG-EVENT"},
        ],
        "action_handles": {
            "ULCP-REG-SERVICE": ["TARGET_DISCREPANCY", "CLEAN", "PROTECTED_ONLY_DISCREPANCY"],
            "ULCP-REG-EVENT": ["TARGET_DISCREPANCY", "VALID_EXCEPTION", "STALE_REFERENCE"],
        },
        "default_method": "P0",
        "p1_p2_role": "RANKING_ONLY",
        "n6_enabled": False,
        "n4_capabilities": {
            "status": "PARTIAL_DEVELOPMENT_CAPABILITY",
            "supported": ["F01_DUPLICATE_PLUS_F02_MISSING_SAME_OBJECT_COMPLETE_KEY_INVENTORY"],
            "unsupported": ["SAME_FAMILY_CROSS_OBJECT", "ARBITRARY_SQL_REWRITE_COMPOSITION"],
            "live_product_cause_set_activation": False,
        },
        "impact_status_inventory": [
            "AFFECTED", "PARTIALLY_AFFECTED", "UNAFFECTED", "POTENTIAL_IMPACT",
            "UNRESOLVED_DEPENDENCY", "NOT_MEASURED", "NOT_VERIFIED",
        ],
    }


def serve(host: str, port: int) -> int:
    if host not in {"127.0.0.1", "localhost"}:
        raise RuntimeError("LOOPBACK_ONLY")
    config = _load(CONFIG)
    if config.get("provisioned") is not True:
        raise RuntimeError("DEMO_SETUP_REQUIRED")
    ledger = _optional_ledger()
    counter = SqlCounter()
    raw_admin = connect(ROOT)
    admin = _wrap(raw_admin, ledger, "DEMO_LIVE_TRUSTED_BOUNDARY")
    event_factory = _reader_factory(EVENT_ROLE, str(config["event_password"]), counter, ledger)
    service_factory = _reader_factory(SERVICE_ROLE, str(config["service_password"]), counter, ledger)
    harness = Harness(admin, counter)
    reference_key = base64.b64decode(str(config["reference_key_b64"]))
    exception_key = base64.b64decode(str(config["exception_key_b64"]))
    broker_key = base64.b64decode(str(config["broker_key_b64"]))
    backend = PostgresLiveBackend(
        REGISTRATIONS,
        {
            "ULCP-SOURCE-READONLY-EVENT": event_factory,
            "ULCP-SOURCE-READONLY-SERVICE": service_factory,
        },
        TrustedReferenceAuthority(reference_key, harness.reference),
        broker_key,
        BROKER_DB,
        exception_authority=TrustedExceptionAuthority(exception_key, harness.exception),
        run_id="DATASENTINEL_LOCAL_DEMO_V1",
    )
    service = UnifiedLiveProductService(LIVE_DB, backend.dependencies())
    server = create_server(host, port, live_service=service, provisioner=harness.provision, live_metadata=_metadata())
    actual_port = int(server.server_address[1])
    _write(RUNTIME, {
        "schema_version": "datasentinel-local-demo-runtime-1.0.0",
        "pid": os.getpid(), "host": host, "port": actual_port,
        "url": f"http://{host}:{actual_port}", "started_at_utc": datetime.now(timezone.utc).isoformat(),
        "n6_enabled": False, "p0_verification_authority": True,
    })
    print(json.dumps({"status": "ready", "url": f"http://{host}:{actual_port}"}), flush=True)
    try:
        server.serve_forever()
    finally:
        server.server_close()
        raw_admin.close()
    return 0


def start(host: str, port: int) -> dict[str, Any]:
    if _runtime_status().get("status") == "RUNNING":
        return _runtime_status()
    config = _load(CONFIG)
    if config.get("provisioned") is not True:
        raise RuntimeError("DEMO_SETUP_REQUIRED")
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    log = LOG.open("ab")
    flags = 0
    if os.name == "nt":
        flags = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.DETACHED_PROCESS
    process = subprocess.Popen(
        [sys.executable, str(Path(__file__).resolve()), "serve", "--host", host, "--port", str(port)],
        cwd=str(ROOT), stdout=log, stderr=subprocess.STDOUT,
        stdin=subprocess.DEVNULL, creationflags=flags, close_fds=True,
        env=os.environ.copy(),
    )
    log.close()
    deadline = time.monotonic() + 30
    last_error = "RUNTIME_STATE_NOT_WRITTEN"
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError("DEMO_SERVER_EXITED_EARLY;SEE:" + str(LOG))
        if RUNTIME.exists():
            runtime = _load(RUNTIME)
            try:
                with urlopen(str(runtime["url"]) + "/api/evidence", timeout=2) as response:
                    if response.status == 200:
                        runtime["status"] = "RUNNING"
                        return runtime
            except Exception as exc:
                last_error = type(exc).__name__
        time.sleep(0.2)
    raise RuntimeError("DEMO_START_TIMEOUT:" + last_error)


def stop() -> dict[str, Any]:
    runtime = _runtime_status()
    if runtime.get("status") == "RUNNING":
        pid = int(runtime["pid"])
        os.kill(pid, signal.SIGTERM)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and _alive(pid):
            time.sleep(0.1)
    ledger = _optional_ledger()
    counter = SqlCounter()
    raw = connect(ROOT)
    admin = _wrap(raw, ledger, "DEMO_STOP_CLEANUP")
    try:
        _cleanup(admin, counter)
    finally:
        raw.close()
    if CONFIG.exists():
        value = _load(CONFIG)
        value["provisioned"] = False
        value["stopped_at_utc"] = datetime.now(timezone.utc).isoformat()
        _write(CONFIG, value)
    if RUNTIME.exists():
        RUNTIME.unlink()
    return {"status": "STOPPED", "cleanup_sql_count": counter.actual, "failed_sql_count": counter.failed}


def _browser_smoke(url: str, screenshot: Path) -> dict[str, Any]:
    from playwright.sync_api import sync_playwright

    edge = Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")
    if not edge.is_file():
        return {"status": "BLOCKED", "reason": "SYSTEM_EDGE_UNAVAILABLE"}
    screenshot.parent.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as runtime:
        browser = runtime.chromium.launch(executable_path=str(edge), headless=True)
        page = browser.new_page(viewport={"width": 1440, "height": 1100})
        page.goto(url, wait_until="networkidle")
        page.get_by_role("button", name="Service composite").click()
        page.get_by_role("button", name="Chạy luồng live").click()
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            status_text = page.locator("#status").text_content() or ""
            if "hoàn tất" in status_text.lower():
                break
            page.wait_for_timeout(200)
        else:
            raise RuntimeError("DEMO_BROWSER_WORKFLOW_TIMEOUT:" + status_text)
        result = json.loads(page.locator("#result").text_content())
        page.screenshot(path=str(screenshot), full_page=True)
        title = page.title()
        browser.close()
    return {
        "status": "PASS", "title": title,
        "screenshot": str(screenshot.resolve().relative_to(ROOT.resolve())).replace("\\", "/"),
        "screenshot_bytes": screenshot.stat().st_size,
        "scan_status": result["scanned"]["status"],
        "candidate_count": result["candidates"]["candidate_count"],
        "diagnosis_status": result["diagnosis"]["status"],
        "verdict": result["diagnosis"]["diagnosis"].get("verdict"),
        "ranking": result["diagnosis"]["diagnosis"].get("ranking"),
        "impact_status": result["impact"]["impact"].get("status"),
        "export_stage": result["exported"]["live"].get("stage"),
        "n6_enabled": result["exported"].get("n6_enabled"),
    }


def smoke(host: str, port: int, output: Path, ephemeral: bool) -> int:
    ledger = _optional_ledger()
    ledger_before = ledger.summary() if ledger is not None else None
    started_here = False
    try:
        if ephemeral:
            setup()
        runtime = _runtime_status()
        if runtime.get("status") != "RUNNING":
            runtime = start(host, port)
            started_here = True
        browser = _browser_smoke(str(runtime["url"]), output.with_suffix(".png"))
        artifact = {
            "schema_version": "datasentinel-r3ce-product-demo-acceptance-1.0.0",
            "claim_status": "MEASURED" if browser.get("status") == "PASS" else "BLOCKED",
            "scope": "LOCAL_EXPOSED_SYNTHETIC_PRODUCT_DEMO_NOT_DEPLOYMENT_NOT_BENCHMARK_NOT_PILOT",
            "official_entrypoint": "python scripts/datasentinel_demo.py",
            "commands": ["setup", "start", "status", "smoke", "stop"],
            "browser": browser,
            "p0_default": True,
            "p1_p2_ranking_only": True,
            "p0_broker_verification_authority": True,
            "n6_enabled": False,
            "public_sql_endpoint": False,
            "public_credential_endpoint": False,
            "frozen_research_output_written": False,
            "ledger_before": ledger_before,
        }
        if ledger is not None:
            artifact["ledger_after_workflow_before_cleanup"] = ledger.summary()
        output.parent.mkdir(parents=True, exist_ok=True)
        _write(output, artifact)
    finally:
        if ephemeral or started_here:
            stopped = stop()
            if output.exists():
                value = _load(output)
                value["stop_result"] = stopped
                if ledger is not None:
                    value["ledger_after_cleanup"] = ledger.summary()
                _write(output, value)
    return 0 if _load(output).get("browser", {}).get("status") == "PASS" else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="DataSentinel local demo launcher")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("setup")
    for name in ("start", "serve"):
        item = sub.add_parser(name)
        item.add_argument("--host", default="127.0.0.1")
        item.add_argument("--port", type=int, default=18092)
    sub.add_parser("stop")
    sub.add_parser("status")
    item = sub.add_parser("smoke")
    item.add_argument("--host", default="127.0.0.1")
    item.add_argument("--port", type=int, default=18092)
    item.add_argument("--output", type=Path, default=DEFAULT_ACCEPTANCE)
    item.add_argument("--ephemeral", action="store_true")
    args = parser.parse_args()
    if args.command == "setup":
        result, code = setup(), 0
    elif args.command == "start":
        result, code = start(args.host, args.port), 0
    elif args.command == "serve":
        return serve(args.host, args.port)
    elif args.command == "stop":
        result, code = stop(), 0
    elif args.command == "status":
        result, code = _runtime_status(), 0
    else:
        return smoke(args.host, args.port, args.output, args.ephemeral)
    print(json.dumps(result, indent=2, sort_keys=True))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
