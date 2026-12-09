"""Least-privilege registered execution broker for Batch 09."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from dataclasses import replace
from datetime import date, datetime, timezone
from decimal import Decimal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import psycopg
import sqlglot
from sqlglot import exp

from .models import ExecutionReceiptV4
from .registry import broker_plan, load_broker_registry, load_public_bundle
from .session import DurableSessionStore, SessionContext, SessionError
from .event_evidence import evaluate_sealed_event_inventory


ISSUER = "DATASENTINEL_BATCH09_BROKER"
ALLOWED_FUNCTIONS = {"AND", "CAST", "COALESCE", "COUNT", "SUM", "TIME_TO_STR", "TO_CHAR"}


def _jsonable(value: Any) -> Any:
    if isinstance(value, Decimal):
        return {"decimal": format(value, "f")}
    if isinstance(value, (date, datetime)):
        return value.isoformat()
    if isinstance(value, tuple):
        return [_jsonable(item) for item in value]
    if isinstance(value, list):
        return [_jsonable(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    return value


def _canonical(value: Any) -> bytes:
    return json.dumps(_jsonable(value), sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


class PlanExecutionError(RuntimeError):
    def __init__(self, code: str, status: int):
        super().__init__(code)
        self.code = code
        self.status = status


class ExecutionBroker:
    def __init__(self, *, host: str, database: str, role_password: str, public_bundle: str, registry_path: str, run_id: str,
                 signing_key: bytes | None = None, session_store: DurableSessionStore | None = None,
                 client_secret: str | None = None, event_ledger_path: str | None = None):
        self.host = host
        self.database = database
        self.role_password = role_password
        self.public = load_public_bundle(public_bundle)
        self.registry = load_broker_registry(registry_path)
        self.event_ledgers: dict[str, dict[str, Any]] = {}
        if event_ledger_path:
            ledger_bundle = json.loads(Path(event_ledger_path).read_text(encoding="utf-8"))
            if ledger_bundle.get("schema_version") != "1.0.0" or not isinstance(ledger_bundle.get("records"), list):
                raise RuntimeError("SEALED_EVENT_LEDGER_BUNDLE_INVALID")
            self.event_ledgers = {
                row["incident_handle"]: row for row in ledger_bundle["records"]
                if isinstance(row, dict) and row.get("incident_handle")
            }
            if len(self.event_ledgers) != len(ledger_bundle["records"]):
                raise RuntimeError("SEALED_EVENT_LEDGER_DUPLICATE_OR_INVALID_INCIDENT")
        self.run_id = run_id
        self.key = signing_key or secrets.token_bytes(32)
        self.session_store = session_store
        self.client_secret = client_secret
        self.issued: dict[str, dict[str, Any]] = {}
        self.event_contexts: dict[str, dict[str, Any]] = {}
        self.session_sql_used: dict[str, int] = {}
        self._ledger_lock = threading.Lock()

    @property
    def durable_sessions_enabled(self) -> bool:
        return self.session_store is not None

    def open_session(self, incident_handle: str, supplied_client_secret: str) -> dict[str, Any]:
        if self.session_store is None or self.client_secret is None:
            raise PlanExecutionError("DURABLE_SESSION_NOT_ENABLED", 404)
        if not hmac.compare_digest(supplied_client_secret, self.client_secret):
            raise PlanExecutionError("BROKER_CLIENT_AUTH_FAILED", 401)
        public = self.public.get(incident_handle)
        if public is None:
            raise PlanExecutionError("UNAUTHORIZED_INCIDENT", 404)
        limits = public["resource_limits"]
        token, context = self.session_store.create(
            incident_handle, int(limits["max_sql_executions"]), int(limits["max_wall_ms"]),
        )
        self.event_contexts.pop(incident_handle, None)
        return {
            "session_token": token, "session_id": context.session_id,
            "incident_handle": incident_handle, "expires_at_epoch": context.expires_at_epoch,
            "wall_deadline_epoch": context.wall_deadline_epoch,
            "sql_limit": context.sql_limit,
        }

    def _signature(self, value: dict[str, Any]) -> str:
        unsigned = dict(value)
        unsigned["signature_sha256"] = ""
        return hmac.new(self.key, _canonical(unsigned), hashlib.sha256).hexdigest()

    def verify(self, receipts: list[dict[str, Any]], session_id: str | None = None) -> list[str]:
        valid = []
        for row in receipts:
            if self.session_store is not None:
                if session_id is None:
                    continue
                original = self.session_store.receipt(session_id, row.get("receipt_id", ""))
            else:
                original = self.issued.get(row.get("receipt_id", ""))
            if original is None or not hmac.compare_digest(_canonical(original), _canonical(row)):
                continue
            if hmac.compare_digest(row.get("signature_sha256", ""), self._signature(row)):
                valid.append(row["receipt_id"])
        return valid

    @staticmethod
    def _allowed_tables(public: dict[str, Any]) -> set[str]:
        return {str(row["table"]).lower() for row in public["contract"]["relations"]}

    @classmethod
    def _render(cls, statement: str, schema: str, public: dict[str, Any]) -> str:
        parsed = sqlglot.parse(statement, read="postgres")
        if len(parsed) != 1 or not isinstance(parsed[0], exp.Select):
            raise PlanExecutionError("UNREGISTERED_SQL_SHAPE", 403)
        tree = parsed[0]
        allowed_tables = cls._allowed_tables(public)
        cte_names = {node.alias_or_name.lower() for node in tree.find_all(exp.CTE)}
        for table in tree.find_all(exp.Table):
            name = table.name.lower()
            database = table.db.lower() if table.db else ""
            if database == "incident" and name in allowed_tables:
                table.set("db", exp.to_identifier(schema))
            elif not database and name in cte_names:
                continue
            else:
                raise PlanExecutionError("UNAUTHORIZED_TABLE_OR_SCHEMA", 403)
        for function in tree.find_all(exp.Func):
            if function.sql_name().upper() not in ALLOWED_FUNCTIONS:
                raise PlanExecutionError("UNREGISTERED_SQL_FUNCTION", 403)
        return tree.sql(dialect="postgres", pretty=False)

    @staticmethod
    def _snapshot_statement(schema: str, table: str) -> str:
        if not schema.replace("_", "").isalnum() or not table.replace("_", "").isalnum():
            raise PlanExecutionError("UNAUTHORIZED_SNAPSHOT_OBJECT", 403)
        return (
            f'SELECT count(*)::bigint,md5(coalesce(string_agg(md5(row_to_json(s)::text),\'\' '
            f'ORDER BY row_to_json(s)::text),\'\')) FROM (SELECT * FROM "{schema}"."{table}") s'
        )

    def _dsn(self, role: str, max_wall_ms: int) -> str:
        return psycopg.conninfo.make_conninfo(
            host=self.host, port=5432, dbname=self.database, user=role,
            password=self.role_password, connect_timeout=max(1, min(5, max_wall_ms // 1000)),
        )

    def execute_plan(self, incident_handle: str, candidate_id: str, *, session: SessionContext | None = None, request_id: str | None = None) -> dict[str, Any]:
        public = self.public.get(incident_handle)
        if public is None:
            raise PlanExecutionError("UNAUTHORIZED_INCIDENT", 404)
        operation = "OBSERVE" if candidate_id == "DETECTION_ONLY" else "EXECUTE_PLAN"
        prior_event_evidence = self.event_contexts.get(incident_handle)
        if prior_event_evidence is not None and session is not None:
            if prior_event_evidence.get("session_id") != session.session_id:
                prior_event_evidence = None
        try:
            registered = broker_plan(
                public, candidate_id, self.registry,
                event_integrity=prior_event_evidence,
            )
        except KeyError as exc:
            raise PlanExecutionError(str(exc).strip("'"), 404) from exc
        except (PermissionError, ValueError) as exc:
            raise PlanExecutionError(str(exc), 403) from exc
        plan = registered.plan
        request_sha256 = None
        if self.session_store is not None:
            if session is None or request_id is None:
                raise PlanExecutionError("SESSION_REQUIRED", 401)
            if session.incident_handle != incident_handle:
                raise PlanExecutionError("SESSION_INCIDENT_SCOPE_MISMATCH", 403)
            request_sha256 = self.session_store.request_sha256(
                session.session_id, incident_handle, operation, candidate_id, plan.plan_id,
            )
            try:
                cached = self.session_store.claim_request(
                    session.session_id, request_id, operation, request_sha256,
                )
            except SessionError as exc:
                raise PlanExecutionError(exc.code, 409) from exc
            if cached is not None:
                cached["idempotent_replay"] = True
                return cached
        planned_sql = 5 + len(public["contract"]["relations"]) + 2 * len(plan.actions)
        if planned_sql > plan.max_sql_executions:
            raise PlanExecutionError("BUDGET_EXHAUSTED_BEFORE_ACTION", 409)
        if self.session_store is not None:
            try:
                session = self.session_store.reserve(session.session_id, planned_sql)
            except SessionError as exc:
                raise PlanExecutionError(exc.code, 409) from exc
            session_sql_reserved = session.sql_used
        else:
            with self._ledger_lock:
                used = self.session_sql_used.get(incident_handle, 0)
                if used + planned_sql > plan.max_sql_executions:
                    raise PlanExecutionError("SESSION_BUDGET_EXHAUSTED", 409)
                self.session_sql_used[incident_handle] = used + planned_sql
                session_sql_reserved = self.session_sql_used[incident_handle]

        started_plan = time.perf_counter()
        sql_executions = 0
        failed_sql_executions = 0
        receipts: list[ExecutionReceiptV4] = []

        def remaining_ms() -> int:
            plan_remaining = int(plan.max_wall_ms - (time.perf_counter() - started_plan) * 1000)
            return min(plan_remaining, session.remaining_wall_ms) if session is not None else plan_remaining

        def execute(conn: psycopg.Connection[Any], sql: str, params: tuple[Any, ...] | None = None):
            nonlocal sql_executions, failed_sql_executions
            if sql_executions >= plan.max_sql_executions:
                raise PlanExecutionError("SQL_BUDGET_EXHAUSTED", 409)
            if remaining_ms() <= 0:
                raise PlanExecutionError("WALL_BUDGET_EXHAUSTED", 409)
            sql_executions += 1
            try:
                return conn.execute(sql, params)
            except Exception:
                failed_sql_executions += 1
                raise

        connection_started = time.perf_counter()
        with psycopg.connect(self._dsn(registered.db_role, plan.max_wall_ms), autocommit=False) as conn:
            connection_ms = (time.perf_counter() - connection_started) * 1000
            execute(conn, "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            execute(conn, "SET LOCAL search_path = pg_catalog")
            execute(conn, "SET LOCAL lock_timeout = '500ms'")
            execute(conn, "SELECT set_config('statement_timeout', %s, true)", (f"{max(20, min(remaining_ms(), 1000))}ms",))
            meta = execute(conn,
                "SELECT current_user,current_setting('server_version'),current_setting('transaction_isolation'),"
                "current_setting('transaction_read_only'),txid_current_snapshot()::text"
            ).fetchone()
            db_role, server_version, isolation, read_only, snapshot_token = meta
            snapshot_parts = []
            for relation in public["contract"]["relations"]:
                row = execute(conn, self._snapshot_statement(registered.schema, relation["table"])).fetchone()
                snapshot_parts.append((relation["role"], row[0], row[1]))
            snapshot_hash = hashlib.sha256(_canonical(snapshot_parts)).hexdigest()
            snapshot_token_hash = hashlib.sha256(snapshot_token.encode()).hexdigest()

            for action in plan.actions:
                if remaining_ms() <= 0:
                    raise PlanExecutionError("WALL_BUDGET_EXHAUSTED_BEFORE_ACTION", 409)
                execute(conn, "SELECT set_config('statement_timeout', %s, true)", (f"{max(20, min(remaining_ms(), 1000))}ms",))
                sql = self._render(registered.action_sql[action.action_id], registered.schema, public)
                action_started = datetime.now(timezone.utc)
                timer = time.perf_counter()
                status, sqlstate, error_class = "EXECUTED_SUCCESS", None, None
                columns: tuple[str, ...] = ()
                rows: tuple[tuple[Any, ...], ...] = ()
                try:
                    cursor = execute(conn, sql)
                    columns = tuple(column.name for column in (cursor.description or ()))
                    fetched = cursor.fetchmany(plan.max_result_rows + 1)
                    if len(fetched) > plan.max_result_rows:
                        raise PlanExecutionError("RESULT_ROW_LIMIT_EXCEEDED", 422)
                    rows = tuple(tuple(row) for row in fetched)
                except psycopg.Error as exc:
                    status, sqlstate, error_class = "EXECUTED_FAILED", exc.sqlstate, type(exc).__name__
                action_finished = datetime.now(timezone.utc)
                result_digest = hashlib.sha256(_canonical({"columns": columns, "rows": rows})).hexdigest() if status == "EXECUTED_SUCCESS" else None
                receipt = ExecutionReceiptV4(
                    "RCPT4-" + secrets.token_hex(12).upper(), "4.0.0", plan.plan_id,
                    self.run_id, incident_handle, candidate_id, action.action_id, action.role,
                    action.mandatory, ISSUER,
                    f"POSTGRESQL_{server_version}_PSYCOPG_{psycopg.__version__}",
                    "BATCH09_ISOLATED_HTTP_BROKER", action.template_sha256, action.patch_sha256,
                    snapshot_hash, snapshot_token_hash, status, sqlstate, error_class,
                    columns, rows, result_digest, action_started.isoformat(), action_finished.isoformat(),
                    round((time.perf_counter() - timer) * 1000, 3), 1, db_role, server_version,
                    isolation, read_only == "on", "",
                )
                value = receipt.public_dict()
                value["signature_sha256"] = self._signature(value)
                receipt = replace(receipt, signature_sha256=value["signature_sha256"])
                if self.session_store is not None:
                    self.session_store.store_receipt(session.session_id, receipt.receipt_id, receipt.public_dict())
                else:
                    self.issued[receipt.receipt_id] = receipt.public_dict()
                receipts.append(receipt)
                if status != "EXECUTED_SUCCESS":
                    break
            conn.rollback()
        public_receipts = [row.public_dict() for row in receipts]
        verified_ids = set(self.verify(
            public_receipts, session.session_id if session is not None else None,
        ))
        ledger = self.event_ledgers.get(incident_handle)
        binding = self.registry[incident_handle]
        event_evidence = evaluate_sealed_event_inventory(
            public, source_ledger=ledger,
            registered_ledger_sha256=binding.get("event_ledger_sha256"),
            observation_plan=plan.public_dict(), receipts=public_receipts,
            verified_receipt_ids=verified_ids,
            artifact_sha256=binding["public_artifact_sha256"],
        )
        if session is not None:
            event_evidence["session_id"] = session.session_id
        event_evidence_consistent = True
        if candidate_id == "DETECTION_ONLY":
            self.event_contexts[incident_handle] = dict(event_evidence)
        elif prior_event_evidence is None:
            event_evidence_consistent = False
        else:
            event_evidence_consistent = all(
                event_evidence.get(key) == prior_event_evidence.get(key)
                for key in (
                    "status", "source_ledger_sha256", "inventory_sha256",
                    "snapshot_sha256", "snapshot_token_sha256", "artifact_sha256",
                    "contract_sha256", "snapshot_id",
                )
            )
        cost = {
            "accounting_unit": "DRIVER_SQL_EXECUTION",
            "connection_attempts": 1,
            "connection_ms": round(connection_ms, 3),
            "attempted_sql_executions": sql_executions,
            "failed_sql_executions": failed_sql_executions,
            "rollback_calls": 1,
            "result_rows_returned": sum(len(row.result_rows) for row in receipts),
            "wall_ms": round((time.perf_counter() - started_plan) * 1000, 3),
            "budget_max_sql_executions": plan.max_sql_executions,
            "budget_max_wall_ms": plan.max_wall_ms,
            "session_sql_reserved": session_sql_reserved,
            "durable_session": self.session_store is not None,
            "session_id": session.session_id if session is not None else None,
        }
        response = {
            "plan": plan.public_dict(), "receipts": public_receipts, "cost": cost,
            "event_evidence": event_evidence,
            "event_evidence_consistent": event_evidence_consistent,
            "idempotent_replay": False,
        }
        if self.session_store is not None:
            try:
                self.session_store.store_response(
                    session.session_id, request_id, operation, request_sha256, response,
                )
            except SessionError as exc:
                raise PlanExecutionError(exc.code, 409) from exc
        return response


class BrokerHandler(BaseHTTPRequestHandler):
    broker: ExecutionBroker

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send(self, status: int, value: dict[str, Any]) -> None:
        payload = json.dumps(_jsonable(value), sort_keys=True).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:
        if self.path != "/health":
            self._send(404, {"error": "NOT_FOUND"})
            return
        durable_ready = self.broker.session_store.health() if self.broker.session_store is not None else False
        self._send(200, {
            "status": "ready", "issuer": ISSUER,
            "durable_sessions_enabled": self.broker.durable_sessions_enabled,
            "durable_ledger_ready": durable_ready,
        })

    def _session(self, incident_handle: str | None = None) -> SessionContext | None:
        if self.broker.session_store is None:
            return None
        authorization = self.headers.get("Authorization", "")
        if not authorization.startswith("Bearer "):
            raise PlanExecutionError("SESSION_TOKEN_REQUIRED", 401)
        try:
            return self.broker.session_store.authenticate(authorization.removeprefix("Bearer "), incident_handle)
        except SessionError as exc:
            status = 403 if exc.code == "SESSION_INCIDENT_SCOPE_MISMATCH" else 401
            raise PlanExecutionError(exc.code, status) from exc

    def _request_id(self) -> str | None:
        if self.broker.session_store is None:
            return None
        value = self.headers.get("X-Request-ID", "")
        if not (8 <= len(value) <= 128) or not value.replace("-", "").isalnum():
            raise PlanExecutionError("IDEMPOTENCY_KEY_INVALID", 400)
        return value

    def do_POST(self) -> None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 1_000_000:
                raise PlanExecutionError("INVALID_REQUEST_SIZE", 400)
            value = json.loads(self.rfile.read(length).decode())
            if self.path == "/session":
                if set(value) != {"incident_handle"}:
                    raise PlanExecutionError("UNEXPECTED_REQUEST_FIELDS", 400)
                secret = self.headers.get("X-Broker-Client-Secret", "")
                self._send(201, self.broker.open_session(value["incident_handle"], secret))
            elif self.path == "/observe":
                if set(value) != {"incident_handle"}:
                    raise PlanExecutionError("UNEXPECTED_REQUEST_FIELDS", 400)
                session = self._session(value["incident_handle"])
                self._send(200, self.broker.execute_plan(
                    value["incident_handle"], "DETECTION_ONLY", session=session, request_id=self._request_id(),
                ))
            elif self.path == "/execute-plan":
                if set(value) != {"incident_handle", "candidate_id"}:
                    raise PlanExecutionError("UNEXPECTED_REQUEST_FIELDS", 400)
                session = self._session(value["incident_handle"])
                self._send(200, self.broker.execute_plan(
                    value["incident_handle"], value["candidate_id"], session=session, request_id=self._request_id(),
                ))
            elif self.path == "/verify":
                if set(value) != {"receipts"} or not isinstance(value["receipts"], list):
                    raise PlanExecutionError("INVALID_VERIFY_REQUEST", 400)
                session = self._session()
                self._send(200, {"verified_receipt_ids": self.broker.verify(
                    value["receipts"], session.session_id if session is not None else None,
                )})
            else:
                raise PlanExecutionError("UNREGISTERED_OPERATION", 404)
        except PlanExecutionError as exc:
            self._send(exc.status, {"error": exc.code})
        except (json.JSONDecodeError, KeyError, TypeError, ValueError):
            self._send(400, {"error": "INVALID_REQUEST"})
        except psycopg.Error as exc:
            self._send(503, {"error": "EXECUTION_UNAVAILABLE", "sqlstate": exc.sqlstate, "error_class": type(exc).__name__})


def main() -> int:
    password_path = Path(os.environ.get("DS_BATCH09_ROLE_PASSWORD_FILE", "/run/secrets/batch09_role_password"))
    durable = os.environ.get("DS_REQUIRE_DURABLE_SESSION") == "1"
    session_store = None
    signing_key = None
    client_secret = None
    if durable:
        signing_key = Path(os.environ["DS_BROKER_SIGNING_KEY_FILE"]).read_bytes().strip()
        client_secret = Path(os.environ["DS_BROKER_CLIENT_SECRET_FILE"]).read_text(encoding="utf-8").strip()
        if len(signing_key) < 32 or len(client_secret) < 32:
            raise RuntimeError("BROKER_SECRET_MATERIAL_TOO_SHORT")
        session_store = DurableSessionStore(os.environ["DS_BROKER_SESSION_DB"])
    broker = ExecutionBroker(
        host=os.environ.get("DS_SANDBOX_HOST", "sandbox-db"), database="datasentinel_sandbox",
        role_password=password_path.read_text(encoding="utf-8").strip(),
        public_bundle=os.environ["DS_PUBLIC_BUNDLE"], registry_path=os.environ["DS_BROKER_REGISTRY"],
        run_id=os.environ.get("DS_RUN_ID", "20261203_batch09"), signing_key=signing_key,
        session_store=session_store, client_secret=client_secret,
        event_ledger_path=os.environ.get("DS_EVENT_LEDGER_FILE"),
    )
    BrokerHandler.broker = broker
    ThreadingHTTPServer(("0.0.0.0", 8080), BrokerHandler).serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
