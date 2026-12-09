"""One bounded PostgreSQL/browser acceptance for the unified live product.

This is exposed synthetic local product acceptance, not a benchmark, pilot,
deployment, or independent evaluation.  Public/browser calls carry only
allowlisted handles.  Reference tables and credentials remain trusted-side.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from hashlib import sha256
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import secrets
import sys
import threading
import time
from typing import Any, Mapping

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import psycopg
from psycopg import sql

from mvp.prerelease_v2_server import create_server
from research.full_scope_v1.pg_boundary import connect
from research.prerelease_v2.live_product import LiveProductError, UnifiedLiveProductService
from research.prerelease_v2.postgres_live_backend import (
    PostgresLiveBackend,
    TrustedExceptionAuthority,
    TrustedReferenceAuthority,
)
from research.prerelease_v2.registration import (
    EXCEPTION_ISSUER,
    REFERENCE_ISSUER,
    approve_exception,
    approve_reference,
)


RUN_ID = "20261207_unified_live_product_common_pool_closure_01"
RUN = ROOT / "runs" / RUN_ID
OUT = RUN / "UNIFIED_LIVE_PRODUCT_POSTGRES_BROWSER_ACCEPTANCE.json"
SCREENSHOT = RUN / "UNIFIED_LIVE_BROWSER_E2E.png"
REGISTRATION_ROOT = ROOT / "mvp/registrations/unified_live_v1"
EVENT_ROLE = "ulcp_event_reader_1207"
SERVICE_ROLE = "ulcp_service_reader_1207"
REFERENCE_KEY = sha256(b"ULCP_LOCAL_REFERENCE_AUTHORITY_V1").digest()
EXCEPTION_KEY = sha256(b"ULCP_LOCAL_EXCEPTION_AUTHORITY_V1").digest()
BROKER_KEY = sha256(b"ULCP_LOCAL_BROKER_SIGNING_V1").digest()


class SqlCounter:
    def __init__(self) -> None:
        self.actual = 0
        self.failed = 0

    def add(self, count: int = 1) -> None:
        self.actual += int(count)


class CountingCursor:
    def __init__(self, cursor: Any, counter: SqlCounter) -> None:
        self._cursor = cursor
        self._counter = counter

    def execute(self, *args: Any, **kwargs: Any) -> Any:
        self._counter.add()
        try:
            return self._cursor.execute(*args, **kwargs)
        except Exception:
            self._counter.failed += 1
            raise

    def executemany(self, statement: Any, params: Any, *args: Any, **kwargs: Any) -> Any:
        rows = list(params)
        self._counter.add(len(rows))
        try:
            return self._cursor.executemany(statement, rows, *args, **kwargs)
        except Exception:
            self._counter.failed += 1
            raise

    def __enter__(self) -> "CountingCursor":
        self._cursor.__enter__()
        return self

    def __exit__(self, *args: Any) -> Any:
        return self._cursor.__exit__(*args)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._cursor, name)


class CountingConnection:
    def __init__(self, connection: Any, counter: SqlCounter) -> None:
        self._connection = connection
        self._counter = counter

    def cursor(self, *args: Any, **kwargs: Any) -> CountingCursor:
        return CountingCursor(self._connection.cursor(*args, **kwargs), self._counter)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._connection, name)


def _db_options(user: str, password: str) -> dict[str, Any]:
    return {
        "host": os.environ.get("DS_FULL_SCOPE_DB_HOST", "127.0.0.1"),
        "port": int(os.environ.get("DS_FULL_SCOPE_DB_PORT", "55432")),
        "dbname": os.environ.get("DS_FULL_SCOPE_DB_NAME", "datasentinel_n4"),
        "user": user,
        "password": password,
        "connect_timeout": 5,
    }


def _reader_factory(user: str, password: str, counter: SqlCounter):
    return lambda: CountingConnection(psycopg.connect(**_db_options(user, password)), counter)


def _admin_execute(admin: Any, counter: SqlCounter, statement: Any, params: Any = None) -> None:
    with admin.cursor() as cursor:
        counter.add()
        try:
            cursor.execute(statement, params)
        except Exception:
            counter.failed += 1
            raise


def _admin_many(admin: Any, counter: SqlCounter, statement: Any, rows: list[tuple[Any, ...]]) -> None:
    with admin.cursor() as cursor:
        counter.add(len(rows))
        try:
            cursor.executemany(statement, rows)
        except Exception:
            counter.failed += 1
            raise


def _setup(admin: Any, counter: SqlCounter, event_password: str, service_password: str) -> None:
    for role in (EVENT_ROLE, SERVICE_ROLE):
        _admin_execute(admin, counter, sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(role)))
    for schema in ("ulcp_event", "ulcp_service"):
        _admin_execute(admin, counter, sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))
    _admin_execute(admin, counter, sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(sql.Identifier(EVENT_ROLE), sql.Literal(event_password)))
    _admin_execute(admin, counter, sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(sql.Identifier(SERVICE_ROLE), sql.Literal(service_password)))
    _admin_execute(admin, counter, "CREATE SCHEMA ulcp_event")
    _admin_execute(admin, counter, "CREATE SCHEMA ulcp_service")

    statements = [
        "CREATE TABLE ulcp_event.invoice_events(row_id integer PRIMARY KEY,event_key text NOT NULL,vendor text NOT NULL,amount bigint NOT NULL)",
        "CREATE TABLE ulcp_event.invoice_reference(row_id integer PRIMARY KEY,event_key text NOT NULL,vendor text NOT NULL,amount bigint NOT NULL)",
        "CREATE TABLE ulcp_event.event_report_current(vendor text PRIMARY KEY,metric_value bigint)",
        "CREATE TABLE ulcp_event.event_report_counterfactual(vendor text PRIMARY KEY,metric_value bigint)",
        "CREATE TABLE ulcp_service.service_cards(account_id text NOT NULL,ticket_id text NOT NULL,active boolean NOT NULL,PRIMARY KEY(account_id,ticket_id))",
        "CREATE TABLE ulcp_service.service_labor(labor_id text PRIMARY KEY,account_id text NOT NULL,ticket_id text NOT NULL,hours bigint NOT NULL)",
        "CREATE TABLE ulcp_service.service_parts(part_id text PRIMARY KEY,account_id text NOT NULL,ticket_id text NOT NULL,cost bigint NOT NULL)",
        "CREATE TABLE ulcp_service.service_reference(account_id text NOT NULL,ticket_id text NOT NULL,labor_hours bigint NOT NULL,parts_cost bigint NOT NULL,PRIMARY KEY(account_id,ticket_id))",
        "CREATE TABLE ulcp_service.finance_current(account_id text NOT NULL,ticket_id text NOT NULL,metric_value bigint,PRIMARY KEY(account_id,ticket_id))",
        "CREATE TABLE ulcp_service.finance_counterfactual(account_id text NOT NULL,ticket_id text NOT NULL,metric_value bigint,PRIMARY KEY(account_id,ticket_id))",
        "CREATE TABLE ulcp_service.sla_current(account_id text NOT NULL,ticket_id text NOT NULL,metric_value bigint,PRIMARY KEY(account_id,ticket_id))",
        "CREATE TABLE ulcp_service.sla_counterfactual(account_id text NOT NULL,ticket_id text NOT NULL,metric_value bigint,PRIMARY KEY(account_id,ticket_id))",
    ]
    for statement in statements:
        _admin_execute(admin, counter, statement)
    event_reference = [(1, "INV-1", "V-A", 40), (2, "INV-2", "V-A", 60), (3, "INV-3", "V-B", 30)]
    _admin_many(admin, counter, "INSERT INTO ulcp_event.invoice_reference VALUES(%s,%s,%s,%s)", event_reference)
    _admin_execute(admin, counter, "INSERT INTO ulcp_service.service_reference VALUES('A-1','T-1',5,100)")
    _admin_execute(admin, counter, sql.SQL("GRANT USAGE ON SCHEMA ulcp_event TO {}").format(sql.Identifier(EVENT_ROLE)))
    _admin_execute(admin, counter, sql.SQL("GRANT SELECT ON ulcp_event.invoice_events,ulcp_event.event_report_current,ulcp_event.event_report_counterfactual TO {}").format(sql.Identifier(EVENT_ROLE)))
    _admin_execute(admin, counter, sql.SQL("GRANT USAGE ON SCHEMA ulcp_service TO {}").format(sql.Identifier(SERVICE_ROLE)))
    _admin_execute(admin, counter, sql.SQL("GRANT SELECT ON ulcp_service.service_cards,ulcp_service.service_labor,ulcp_service.service_parts,ulcp_service.finance_current,ulcp_service.finance_counterfactual,ulcp_service.sla_current,ulcp_service.sla_counterfactual TO {}").format(sql.Identifier(SERVICE_ROLE)))
    admin.commit()


class Harness:
    ACTIONS = {
        "ULCP-REG-SERVICE": {"TARGET_DISCREPANCY", "CLEAN", "PROTECTED_ONLY_DISCREPANCY"},
        "ULCP-REG-EVENT": {"TARGET_DISCREPANCY", "VALID_EXCEPTION", "STALE_REFERENCE"},
    }

    def __init__(self, admin: Any, counter: SqlCounter) -> None:
        self.admin = admin
        self.counter = counter
        self.state: dict[str, str] = {}

    def provision(self, registration_id: str, action_handle: str) -> Mapping[str, Any]:
        if action_handle not in self.ACTIONS.get(registration_id, set()):
            raise ValueError("ACTION_HANDLE_NOT_ALLOWLISTED")
        if registration_id == "ULCP-REG-EVENT":
            for table in ("invoice_events", "event_report_current", "event_report_counterfactual"):
                _admin_execute(self.admin, self.counter, sql.SQL("TRUNCATE ulcp_event.{}").format(sql.Identifier(table)))
            base = [(1, "INV-1", "V-A", 40), (2, "INV-2", "V-A", 60), (3, "INV-3", "V-B", 30)]
            if action_handle == "TARGET_DISCREPANCY":
                rows, current = base + [(4, "INV-1", "V-A", 40)], [("V-A", 140), ("V-B", 30)]
            elif action_handle == "VALID_EXCEPTION":
                rows, current = base + [(4, "INV-4", "V-A", 0)], [("V-A", 100), ("V-B", 30)]
            else:
                rows, current = base, [("V-A", 100), ("V-B", 30)]
            _admin_many(self.admin, self.counter, "INSERT INTO ulcp_event.invoice_events VALUES(%s,%s,%s,%s)", rows)
            _admin_many(self.admin, self.counter, "INSERT INTO ulcp_event.event_report_current VALUES(%s,%s)", current)
            _admin_many(self.admin, self.counter, "INSERT INTO ulcp_event.event_report_counterfactual VALUES(%s,%s)", [("V-A", 100), ("V-B", 30)])
        else:
            for table in ("service_cards", "service_labor", "service_parts", "finance_current", "finance_counterfactual", "sla_current", "sla_counterfactual"):
                _admin_execute(self.admin, self.counter, sql.SQL("TRUNCATE ulcp_service.{}").format(sql.Identifier(table)))
            _admin_execute(self.admin, self.counter, "INSERT INTO ulcp_service.service_cards VALUES('A-1','T-1',TRUE)")
            if action_handle == "TARGET_DISCREPANCY":
                labor = [("L-1", "A-1", "T-1", 2), ("L-2", "A-1", "T-1", 3)]
                parts = [("P-1", "A-1", "T-1", 40), ("P-2", "A-1", "T-1", 60)]
                finance = 200
            elif action_handle == "PROTECTED_ONLY_DISCREPANCY":
                labor = [("L-1", "A-1", "T-1", 5)]
                parts = [("P-1", "A-1", "T-1", 101)]
                finance = 101
            else:
                labor = [("L-1", "A-1", "T-1", 5)]
                parts = [("P-1", "A-1", "T-1", 100)]
                finance = 100
            _admin_many(self.admin, self.counter, "INSERT INTO ulcp_service.service_labor VALUES(%s,%s,%s,%s)", labor)
            _admin_many(self.admin, self.counter, "INSERT INTO ulcp_service.service_parts VALUES(%s,%s,%s,%s)", parts)
            _admin_execute(self.admin, self.counter, "INSERT INTO ulcp_service.finance_current VALUES('A-1','T-1',%s)", (finance,))
            _admin_execute(self.admin, self.counter, "INSERT INTO ulcp_service.finance_counterfactual VALUES('A-1','T-1',100)")
            _admin_execute(self.admin, self.counter, "INSERT INTO ulcp_service.sla_current VALUES('A-1','T-1',30)")
            _admin_execute(self.admin, self.counter, "INSERT INTO ulcp_service.sla_counterfactual VALUES('A-1','T-1',30)")
        self.admin.commit()
        self.state[registration_id] = action_handle
        return {"status": "PROVISIONED", "registration_id": registration_id, "action_handle": action_handle}

    def reference(self, registration_id: str, binding: Mapping[str, str], now: datetime) -> Mapping[str, Any]:
        if registration_id == "ULCP-REG-EVENT":
            statement = "SELECT vendor AS cohort,COUNT(*)::bigint AS event_count,SUM(amount)::bigint AS amount_total FROM ulcp_event.invoice_reference GROUP BY vendor ORDER BY vendor"
        elif registration_id == "ULCP-REG-SERVICE":
            statement = "SELECT account_id,ticket_id,labor_hours,parts_cost FROM ulcp_service.service_reference ORDER BY account_id,ticket_id"
        else:
            raise ValueError("REFERENCE_REGISTRATION_NOT_ALLOWLISTED")
        with self.admin.cursor() as cursor:
            self.counter.add()
            cursor.execute(statement)
            document = {
                "columns": [str(item.name) for item in cursor.description or ()],
                "rows": [list(row) for row in cursor.fetchall()],
            }
        snapshot_id = binding["snapshot_id"]
        if self.state.get(registration_id) == "STALE_REFERENCE":
            snapshot_id = "ULCP-STALE-SNAPSHOT"
        return approve_reference({
            "reference_id": "ULCP-REF-" + sha256(f"{registration_id}:{snapshot_id}:{document}".encode()).hexdigest()[:24].upper(),
            "issuer": REFERENCE_ISSUER,
            "authorization_id": binding["authorization_id"],
            "connector_id": binding["connector_id"],
            "snapshot_id": snapshot_id,
            "contract_id": binding["contract_id"],
            "contract_version": binding["contract_version"],
            "plan_id": binding["plan_id"],
            "issued_at_utc": (now - timedelta(minutes=1)).isoformat(),
            "expires_at_utc": (now + timedelta(hours=1)).isoformat(),
            "reference_document": document,
        }, REFERENCE_KEY)

    def exception(self, registration_id: str, binding: Mapping[str, str], now: datetime) -> Mapping[str, Any] | None:
        if registration_id != "ULCP-REG-EVENT" or self.state.get(registration_id) != "VALID_EXCEPTION":
            return None
        return approve_exception({
            "exception_id": "ULCP-EXCEPTION-EVENT-COUNT-01",
            "issuer": EXCEPTION_ISSUER,
            "authorization_id": binding["authorization_id"],
            "policy_id": "ULCP-POLICY-AUTHORIZED-ZERO-EVENT",
            "connector_id": binding["connector_id"],
            "snapshot_id": binding["snapshot_id"],
            "contract_id": binding["contract_id"],
            "contract_version": binding["contract_version"],
            "metric_id": binding["metric_id"],
            "cohort_digest": binding["cohort_digest"],
            "issued_at_utc": (now - timedelta(minutes=1)).isoformat(),
            "expires_at_utc": (now + timedelta(hours=1)).isoformat(),
        }, EXCEPTION_KEY)


def _dispatch(service: UnifiedLiveProductService, auth: Mapping[str, str], action: str, suffix: str, **fields: Any) -> dict[str, Any]:
    return service.dispatch(
        {"action": action, "request_id": f"ULCP-{suffix}-{secrets.token_hex(4)}", **fields},
        session_id=auth["session_id"], session_token=auth["session_token"],
    )


def _workflow(service: UnifiedLiveProductService, auth: Mapping[str, str], harness: Harness, registration_id: str, handle: str, method: str) -> dict[str, Any]:
    harness.provision(registration_id, handle)
    scanned = _dispatch(service, auth, "SCAN", handle + "-SCAN", registration_id=registration_id)
    incident_id = scanned["incident"]["incident_id"]
    candidates = _dispatch(service, auth, "GENERATE_CANDIDATES", handle + "-CAND", incident_id=incident_id)
    diagnosis = _dispatch(service, auth, "DIAGNOSE", handle + "-DIAG", incident_id=incident_id, method=method)
    impact = _dispatch(service, auth, "MEASURE_IMPACT", handle + "-IMPACT", incident_id=incident_id)
    exported = _dispatch(service, auth, "EXPORT_EVIDENCE", handle + "-EXPORT", incident_id=incident_id)
    return {"registration_id": registration_id, "action_handle": handle, "method": method, "scan": scanned, "candidates": candidates, "diagnosis": diagnosis, "impact": impact, "export": exported}


def _browser(service: UnifiedLiveProductService, harness: Harness) -> dict[str, Any]:
    metadata = {
        "registrations": [{"registration_id": "ULCP-REG-SERVICE"}, {"registration_id": "ULCP-REG-EVENT"}],
        "action_handles": {
            "ULCP-REG-SERVICE": ["TARGET_DISCREPANCY", "CLEAN", "PROTECTED_ONLY_DISCREPANCY"],
            "ULCP-REG-EVENT": ["TARGET_DISCREPANCY", "VALID_EXCEPTION", "STALE_REFERENCE"],
        },
    }
    server = create_server(port=0, live_service=service, provisioner=harness.provision, live_metadata=metadata)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        from playwright.sync_api import sync_playwright
        edge = Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")
        if not edge.is_file():
            return {"status": "BLOCKED", "reason": "SYSTEM_EDGE_UNAVAILABLE"}
        with sync_playwright() as runtime:
            browser = runtime.chromium.launch(executable_path=str(edge), headless=True)
            page = browser.new_page(viewport={"width": 1440, "height": 1100})
            page.goto(f"http://127.0.0.1:{server.server_address[1]}/", wait_until="networkidle")
            page.get_by_role("button", name="Service composite").click()
            page.get_by_role("button", name="Chạy luồng live").click()
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline:
                if "hoàn tất" in (page.locator("#status").text_content() or ""):
                    break
                page.wait_for_timeout(200)
            else:
                raise RuntimeError(
                    "BROWSER_WORKFLOW_TIMEOUT:" +
                    str(page.locator("#status").text_content())
                )
            value = json.loads(page.locator("#result").text_content())
            page.screenshot(path=str(SCREENSHOT), full_page=True)
            title = page.title()
            browser.close()
        return {
            "status": "PASS",
            "title": title,
            "screenshot": str(SCREENSHOT.relative_to(ROOT)).replace("\\", "/"),
            "screenshot_bytes": SCREENSHOT.stat().st_size,
            "detection_state": value["scanned"]["incident"]["detection_state"],
            "candidate_count": value["candidates"]["candidate_count"],
            "verdict": value["diagnosis"]["diagnosis"]["verdict"],
            "impact_status": value["impact"]["impact"]["status"],
            "evidence_classification": value["exported"]["evidence_classification"],
            "n6_enabled": value["exported"]["n6_enabled"],
        }
    finally:
        server.shutdown(); server.server_close(); thread.join(timeout=5)


def _negative_access(factory: Any, counter: SqlCounter, schema: str, source_table: str, reference_table: str) -> dict[str, Any]:
    connection = factory()
    result = {"source_select": False, "source_write_denied": False, "reference_read_denied": False}
    try:
        with connection.cursor() as cursor:
            cursor.execute("BEGIN READ ONLY")
            cursor.execute(sql.SQL("SELECT COUNT(*) FROM {}.{}").format(sql.Identifier(schema), sql.Identifier(source_table)))
            result["source_select"] = cursor.fetchone() is not None
        connection.rollback()
        try:
            with connection.cursor() as cursor:
                cursor.execute(sql.SQL("UPDATE {}.{} SET {}={}").format(sql.Identifier(schema), sql.Identifier(source_table), sql.Identifier("row_id" if schema == "ulcp_event" else "active"), sql.Identifier("row_id" if schema == "ulcp_event" else "active")))
            connection.commit()
        except psycopg.Error as exc:
            connection.rollback(); result["source_write_denied"] = True; result["write_sqlstate"] = exc.sqlstate
        try:
            with connection.cursor() as cursor:
                cursor.execute(sql.SQL("SELECT COUNT(*) FROM {}.{}").format(sql.Identifier(schema), sql.Identifier(reference_table)))
        except psycopg.Error as exc:
            connection.rollback(); result["reference_read_denied"] = True; result["reference_sqlstate"] = exc.sqlstate
    finally:
        connection.close()
    return result


def _cleanup(admin: Any, counter: SqlCounter) -> None:
    admin.rollback()
    for schema in ("ulcp_event", "ulcp_service"):
        _admin_execute(admin, counter, sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))
    for role in (EVENT_ROLE, SERVICE_ROLE):
        with admin.cursor() as cursor:
            counter.add()
            try:
                cursor.execute("SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=%s)", (role,))
                exists = bool(cursor.fetchone()[0])
            except Exception:
                counter.failed += 1
                raise
        if exists:
            _admin_execute(admin, counter, sql.SQL("DROP OWNED BY {}").format(sql.Identifier(role)))
            _admin_execute(admin, counter, sql.SQL("DROP ROLE {}").format(sql.Identifier(role)))
    admin.commit()


def main() -> int:
    if OUT.exists():
        raise RuntimeError("ONE_SHOT_ACCEPTANCE_ALREADY_MATERIALIZED")
    RUN.mkdir(parents=True, exist_ok=True)
    started = time.perf_counter()
    counter = SqlCounter()
    event_password = secrets.token_urlsafe(32)
    service_password = secrets.token_urlsafe(32)
    admin = connect(ROOT)
    artifact: dict[str, Any] = {}
    try:
        _setup(admin, counter, event_password, service_password)
        event_factory = _reader_factory(EVENT_ROLE, event_password, counter)
        service_factory = _reader_factory(SERVICE_ROLE, service_password, counter)
        harness = Harness(admin, counter)
        backend = PostgresLiveBackend(
            REGISTRATION_ROOT,
            {
                "ULCP-SOURCE-READONLY-EVENT": event_factory,
                "ULCP-SOURCE-READONLY-SERVICE": service_factory,
            },
            TrustedReferenceAuthority(REFERENCE_KEY, harness.reference),
            BROKER_KEY,
            ROOT / ".state" / RUN_ID / "browser_broker_budget.sqlite3",
            exception_authority=TrustedExceptionAuthority(EXCEPTION_KEY, harness.exception),
            run_id=RUN_ID,
        )
        browser_service = UnifiedLiveProductService(
            ROOT / ".state" / RUN_ID / "browser_live.sqlite3", backend.dependencies()
        )
        browser_result = _browser(browser_service, harness)

        api_backend = PostgresLiveBackend(
            REGISTRATION_ROOT,
            {
                "ULCP-SOURCE-READONLY-EVENT": event_factory,
                "ULCP-SOURCE-READONLY-SERVICE": service_factory,
            },
            TrustedReferenceAuthority(REFERENCE_KEY, harness.reference),
            BROKER_KEY,
            ROOT / ".state" / RUN_ID / "api_broker_budget.sqlite3",
            exception_authority=TrustedExceptionAuthority(EXCEPTION_KEY, harness.exception),
            run_id=RUN_ID + "-API",
        )
        state_path = ROOT / ".state" / RUN_ID / "api_live.sqlite3"
        service = UnifiedLiveProductService(state_path, api_backend.dependencies())
        auth = service.issue_session()
        # Catalog admission includes a declared positive cardinality floor, so
        # each exposed synthetic structure is provisioned through its safe
        # handle before its first registration attestation.
        harness.provision("ULCP-REG-SERVICE", "CLEAN")
        _dispatch(service, auth, "REGISTER", "SERVICE-REGISTER", registration_id="ULCP-REG-SERVICE")
        harness.provision("ULCP-REG-EVENT", "TARGET_DISCREPANCY")
        _dispatch(service, auth, "REGISTER", "EVENT-REGISTER", registration_id="ULCP-REG-EVENT")
        cases = [
            _workflow(service, auth, harness, "ULCP-REG-SERVICE", "CLEAN", "P0"),
            _workflow(service, auth, harness, "ULCP-REG-SERVICE", "PROTECTED_ONLY_DISCREPANCY", "P0"),
            _workflow(service, auth, harness, "ULCP-REG-EVENT", "TARGET_DISCREPANCY", "P1"),
            _workflow(service, auth, harness, "ULCP-REG-EVENT", "VALID_EXCEPTION", "P0"),
            _workflow(service, auth, harness, "ULCP-REG-EVENT", "STALE_REFERENCE", "P0"),
        ]
        sample = cases[0]["export"]["incident_id"]
        duplicate_request = {"action": "EXPORT_EVIDENCE", "request_id": "ULCP-IDEMPOTENCY-CHECK", "incident_id": sample}
        first = service.dispatch(duplicate_request, session_id=auth["session_id"], session_token=auth["session_token"])
        second = service.dispatch(duplicate_request, session_id=auth["session_id"], session_token=auth["session_token"])
        other = service.issue_session()
        session_mismatch_rejected = False
        try:
            service.dispatch({"action": "EXPORT_EVIDENCE", "request_id": "ULCP-SESSION-MISMATCH", "incident_id": sample}, session_id=other["session_id"], session_token=other["session_token"])
        except LiveProductError as exc:
            session_mismatch_rejected = "SESSION_INCIDENT_MISMATCH" in str(exc)
        restarted = UnifiedLiveProductService(state_path, api_backend.dependencies())
        restart_export = restarted.dispatch({"action": "EXPORT_EVIDENCE", "request_id": "ULCP-RESTART-EXPORT", "incident_id": sample}, session_id=auth["session_id"], session_token=auth["session_token"])
        negative = {
            "event": _negative_access(event_factory, counter, "ulcp_event", "invoice_events", "invoice_reference"),
            "service": _negative_access(service_factory, counter, "ulcp_service", "service_cards", "service_reference"),
        }
        summaries = []
        for case in cases:
            diagnosis = case["diagnosis"]["diagnosis"]
            summaries.append({
                "registration_id": case["registration_id"],
                "action_handle": case["action_handle"],
                "requested_method": case["method"],
                "detection_state": case["scan"]["incident"]["detection_state"],
                "candidate_count": case["candidates"]["candidate_count"],
                "verdict": diagnosis.get("verdict"),
                "ranking": diagnosis.get("ranking"),
                "receipt_count": len(diagnosis.get("receipts", [])),
                "receipt_graph_valid": diagnosis.get("receipt_graph", {}).get("valid"),
                "impact_status": case["impact"]["impact"].get("status"),
                "impact_affected": case["impact"]["impact"].get("measured_affected_reports", []),
                "impact_unaffected": case["impact"]["impact"].get("measured_unaffected_reports", []),
                "stage": case["export"]["live"]["stage"],
            })
        artifact = {
            "schema_version": "datasentinel-unified-live-product-acceptance-1.0.0",
            "claim_status": "MEASURED",
            "run_id": RUN_ID,
            "scope": "EXPOSED_SYNTHETIC_LOCAL_PRODUCT_ACCEPTANCE_NOT_BENCHMARK_PILOT_OR_DEPLOYMENT",
            "browser": browser_result,
            "api_cases": summaries,
            "case_denominator": len(summaries) + (1 if browser_result.get("status") == "PASS" else 0),
            "negative_access": negative,
            "idempotency": {"first_replay": first["idempotent_replay"], "second_replay": second["idempotent_replay"]},
            "session_mismatch_rejected": session_mismatch_rejected,
            "restart_classification": restart_export["evidence_classification"],
            "public_sql_or_credential_input": False,
            "runtime_private_label_gold_or_reference_sql_access": False,
            "reference_tables_hidden_from_source_roles": all(row["reference_read_denied"] for row in negative.values()),
            "source_write_denied": all(row["source_write_denied"] for row in negative.values()),
            "p0_broker_verification_authority": True,
            "p1_p2_ranking_only": True,
            "model_fit_or_update_count": 0,
            "new_benchmark_world_count": 0,
            "pilot_or_confirmatory_execution_count": 0,
            "n6_product_enabled": False,
            "human_reviewer_count": 0,
            "b_i": "BLOCKED",
            "g3_h": "BLOCKED",
            "gsdr": "NOT_ESTABLISHED",
            "superiority": "NO_SUPERIORITY_DEMONSTRATED",
            "sql_executions_before_cleanup": counter.actual,
            "failed_sql_attempts_before_cleanup": counter.failed,
        }
    finally:
        try:
            _cleanup(admin, counter)
        finally:
            admin.close()
    artifact["sql_executions_including_setup_failures_and_cleanup"] = counter.actual
    artifact["failed_sql_attempts_included"] = counter.failed
    artifact["sql_budget_cap"] = 2000
    artifact["sql_budget_within_cap"] = counter.actual <= 2000
    artifact["wall_ms"] = round((time.perf_counter() - started) * 1000, 3)
    OUT.write_text(json.dumps(artifact, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({
        "browser": artifact["browser"]["status"],
        "cases": artifact["case_denominator"],
        "sql": counter.actual,
        "failed_sql": counter.failed,
        "output": str(OUT.relative_to(ROOT)).replace("\\", "/"),
    }, sort_keys=True))
    return 0 if (
        artifact["browser"]["status"] == "PASS"
        and artifact["source_write_denied"]
        and artifact["reference_tables_hidden_from_source_roles"]
        and artifact["sql_budget_within_cap"]
    ) else 1


if __name__ == "__main__":
    raise SystemExit(main())
