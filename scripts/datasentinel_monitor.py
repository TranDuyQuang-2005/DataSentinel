"""Setup/start/status/smoke/stop entrypoint for the local DataSentinel RC."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
from typing import Any
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from mvp.phase09b_server import create_server
from research.enterprise_v1 import EnterpriseProduct
from research.monitoring_v1 import MonitoringService
from scripts import datasentinel_enterprise as phase09a


STATE = Path(os.environ.get("DATASENTINEL_STATE_ROOT", str(ROOT / ".state/datasentinel_phase09c"))).resolve()
PRODUCT_DB = STATE / "product.sqlite"
MONITORING_DB = STATE / "monitoring.sqlite"
APP_RUNTIME = STATE / "app_runtime.json"
WORKER_RUNTIME = STATE / "worker_runtime.json"
APP_LOG = STATE / "app.log"
WORKER_LOG = STATE / "worker.log"
DEFAULT_PORT = 18109


def write(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True, default=str) + "\n", encoding="utf-8")


def load(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise RuntimeError("STATE_OBJECT_REQUIRED")
    return value


def alive(pid: int) -> bool:
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        handle = kernel.OpenProcess(0x1000, False, pid)
        if not handle:
            return False
        code = wintypes.DWORD()
        ok = kernel.GetExitCodeProcess(handle, ctypes.byref(code))
        kernel.CloseHandle(handle)
        return bool(ok) and code.value == 259
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def build() -> tuple[EnterpriseProduct, MonitoringService]:
    if not phase09a.CONFIG.is_file():
        raise RuntimeError("SETUP_REQUIRED")
    base = phase09a.build_product(phase09a.load(phase09a.CONFIG))
    product = EnterpriseProduct(
        PRODUCT_DB, base.adapters, base.signing_key,
        credential_refs=base.credential_refs,
    )
    phase09a.seed(product, phase09a.normalized_specs())
    monitoring = MonitoringService(
        product, MONITORING_DB,
        approved_file_roots=[phase09a.SOURCES],
        postgres_enrollment_authorities={
            "envfile:DS_PHASE09A_POSTGRESQL_SECRET": {
                "connection_factory": base.adapters["POSTGRESQL"].connection_factory,
                "approved_host": "127.0.0.1", "port": int(phase09a.load(phase09a.CONFIG)["postgres_port"]),
                "database": str(phase09a.load(phase09a.CONFIG)["postgres_db"]),
                "ssl_policy": "LOCAL_DEVELOPMENT", "authorized_owner": "LOCAL_PROJECT_OWNER",
            },
        },
        maximum_global_jobs=1,
        minimum_interval_seconds=2,
    )
    return product, monitoring


def setup() -> dict[str, Any]:
    STATE.mkdir(parents=True, exist_ok=True)
    source = phase09a.setup()
    product, monitoring = build()
    safety = {source["source_id"]: monitoring.evaluate_source_safety(source["source_id"])["status"] for source in product.sources()}
    return {
        "status": "READY_PRE_MONITORING_GATE_REQUIRED",
        "source_setup": source,
        "registered_sources": len(product.sources()),
        "registered_contracts": len(product.contracts()),
        "monitoring_accounting": monitoring.accounting(),
        "source_safety": safety,
        "state_storage": str(STATE),
    }


def runtime_status(path: Path, label: str) -> dict[str, Any]:
    if not path.is_file():
        return {"component": label, "status": "STOPPED"}
    value = load(path)
    value["status"] = "RUNNING" if alive(int(value.get("pid", 0))) else "STALE"
    return value


def status() -> dict[str, Any]:
    return {
        "application": runtime_status(APP_RUNTIME, "application"),
        "worker": runtime_status(WORKER_RUNTIME, "worker"),
        "postgres_container_exists": phase09a.exists(),
    }


def serve(host: str, port: int) -> int:
    if host not in {"127.0.0.1", "localhost"}:
        raise RuntimeError("LOOPBACK_ONLY")
    product, monitoring = build()
    server = create_server(product, monitoring, host, port)
    actual = int(server.server_address[1])
    write(APP_RUNTIME, {
        "component": "application", "pid": os.getpid(), "host": host,
        "port": actual, "url": f"http://{host}:{actual}", "status": "RUNNING",
    })
    print(json.dumps({"status": "ready", "url": f"http://{host}:{actual}"}), flush=True)
    try:
        server.serve_forever()
    finally:
        server.server_close()
    return 0


def worker(interval: float, maximum_cycles: int | None) -> int:
    _product, monitoring = build()
    worker_id = "DATASENTINEL-WORKER-" + str(os.getpid())
    running = True

    def stop_handler(_signum: int, _frame: Any) -> None:
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, stop_handler)
    if hasattr(signal, "SIGINT"):
        signal.signal(signal.SIGINT, stop_handler)
    monitoring.register_worker(worker_id, pid=os.getpid())
    write(WORKER_RUNTIME, {
        "component": "worker", "pid": os.getpid(), "worker_id": worker_id,
        "status": "RUNNING", "poll_interval_seconds": interval,
    })
    cycles = 0
    try:
        monitoring.recover_expired_jobs()
        while running and (maximum_cycles is None or cycles < maximum_cycles):
            result = monitoring.worker_cycle(worker_id)
            monitoring.heartbeat_worker(worker_id)
            if result.get("job_id"):
                print(json.dumps({"worker_id": worker_id, **result}, default=str), flush=True)
            cycles += 1
            time.sleep(max(0.1, interval))
    finally:
        monitoring.stop_worker(worker_id)
        WORKER_RUNTIME.unlink(missing_ok=True)
    return 0


def start_process(component: str, args: list[str], runtime: Path, log_path: Path) -> dict[str, Any]:
    current = runtime_status(runtime, component)
    if current["status"] == "RUNNING":
        return current
    log_path.parent.mkdir(parents=True, exist_ok=True)
    stream = log_path.open("ab")
    flags = (subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.DETACHED_PROCESS) if os.name == "nt" else 0
    process = subprocess.Popen(
        [sys.executable, str(Path(__file__).resolve()), *args], cwd=ROOT,
        stdin=subprocess.DEVNULL, stdout=stream, stderr=subprocess.STDOUT,
        creationflags=flags, close_fds=True,
    )
    stream.close()
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(component.upper() + "_EXITED_EARLY")
        if runtime.is_file():
            value = load(runtime)
            if alive(int(value["pid"])):
                value["status"] = "RUNNING"
                return value
        time.sleep(0.2)
    raise RuntimeError(component.upper() + "_START_TIMEOUT")


def stop_process(runtime: Path) -> dict[str, Any]:
    current = runtime_status(runtime, runtime.stem)
    if current.get("status") == "RUNNING":
        os.kill(int(current["pid"]), signal.SIGTERM)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and alive(int(current["pid"])):
            time.sleep(0.2)
    runtime.unlink(missing_ok=True)
    return {"status": "STOPPED"}


def smoke() -> dict[str, Any]:
    current = runtime_status(APP_RUNTIME, "application")
    if current["status"] != "RUNNING":
        raise RuntimeError("APPLICATION_NOT_RUNNING")
    session = json.loads(urlopen(str(current["url"]) + "/api/session", timeout=5).read())
    request = Request(
        str(current["url"]) + "/api/dashboard",
        headers={"X-DataSentinel-Session": session["session_token"]},
    )
    dashboard = json.loads(urlopen(request, timeout=10).read())
    return {
        "status": "PASS_IN_SCOPE", "url": current["url"],
        "source_count": sum(dashboard.get("sources", {}).values()),
        "active_contracts": dashboard.get("active_contracts"),
        "worker": runtime_status(WORKER_RUNTIME, "worker")["status"],
        "utf8_probe": "Kiểm tra dữ liệu tiếng Việt có dấu",
    }


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("setup", "status", "smoke", "stop", "stop-app", "stop-worker"):
        commands.add_parser(name)
    start_app = commands.add_parser("start")
    start_app.add_argument("--host", default="127.0.0.1")
    start_app.add_argument("--port", type=int, default=DEFAULT_PORT)
    serve_app = commands.add_parser("serve")
    serve_app.add_argument("--host", default="127.0.0.1")
    serve_app.add_argument("--port", type=int, default=DEFAULT_PORT)
    start_worker = commands.add_parser("start-worker")
    start_worker.add_argument("--interval", type=float, default=1.0)
    serve_worker = commands.add_parser("worker")
    serve_worker.add_argument("--interval", type=float, default=1.0)
    serve_worker.add_argument("--maximum-cycles", type=int)
    args = parser.parse_args()
    if args.command == "setup":
        print(json.dumps(setup(), ensure_ascii=False, sort_keys=True)); return 0
    if args.command == "status":
        print(json.dumps(status(), ensure_ascii=False, sort_keys=True)); return 0
    if args.command == "smoke":
        print(json.dumps(smoke(), ensure_ascii=False, sort_keys=True)); return 0
    if args.command == "serve":
        return serve(args.host, args.port)
    if args.command == "worker":
        return worker(args.interval, args.maximum_cycles)
    if args.command == "start":
        print(json.dumps(start_process("application", ["serve", "--host", args.host, "--port", str(args.port)], APP_RUNTIME, APP_LOG), ensure_ascii=False, sort_keys=True)); return 0
    if args.command == "start-worker":
        print(json.dumps(start_process("worker", ["worker", "--interval", str(args.interval)], WORKER_RUNTIME, WORKER_LOG), ensure_ascii=False, sort_keys=True)); return 0
    if args.command == "stop-app":
        print(json.dumps(stop_process(APP_RUNTIME))); return 0
    if args.command == "stop-worker":
        print(json.dumps(stop_process(WORKER_RUNTIME))); return 0
    if args.command == "stop":
        value = {"worker": stop_process(WORKER_RUNTIME), "application": stop_process(APP_RUNTIME)}
        print(json.dumps(value)); return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
