"""Isolated allowlisted PostgreSQL execution broker for Batch 08."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time
from dataclasses import asdict, replace
from datetime import date, datetime, timezone
from decimal import Decimal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import psycopg

from .models import ExecutionReceiptV3
from .registry import broker_plan, load_public_bundle


ISSUER = "DATASENTINEL_BATCH08_BROKER"
MAX_SNAPSHOT_ROWS_PER_TABLE = 1000
MAX_RESULT_ROWS = 50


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
    return json.dumps(_jsonable(value), sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


class PlanExecutionError(RuntimeError):
    def __init__(self, code: str, status: int):
        super().__init__(code)
        self.code = code
        self.status = status


class ExecutionBroker:
    def __init__(self, dsn: str, public_bundle: str, run_id: str):
        self.dsn = dsn
        self.public = load_public_bundle(public_bundle)
        self.run_id = run_id
        self.key = secrets.token_bytes(32)
        self.issued: dict[str, dict[str, Any]] = {}

    def _signature(self, value: dict[str, Any]) -> str:
        unsigned = dict(value)
        unsigned["signature_sha256"] = ""
        return hmac.new(self.key, _canonical(unsigned), hashlib.sha256).hexdigest()

    def verify(self, receipts: list[dict[str, Any]]) -> list[str]:
        valid = []
        for row in receipts:
            original = self.issued.get(row.get("receipt_id", ""))
            if original is None:
                continue
            if not hmac.compare_digest(_canonical(original), _canonical(row)):
                continue
            signature = row.get("signature_sha256", "")
            if hmac.compare_digest(signature, self._signature(row)):
                valid.append(row["receipt_id"])
        return valid

    @staticmethod
    def _render(sql: str, schema: str) -> str:
        if not schema.startswith("b08_dev_") or not schema.replace("_", "").isalnum():
            raise PlanExecutionError("UNAUTHORIZED_SCHEMA", 403)
        return sql.format(schema='"' + schema + '"').strip()

    @staticmethod
    def _snapshot(conn: psycopg.Connection[Any], schema: str) -> tuple[str, int]:
        payload = []
        trips = 0
        for table, order in (
            ("orders", "order_id"),
            ("order_items", "order_id,item_id,ctid"),
            ("order_payments", "order_id,payment_sequence,ctid"),
        ):
            statement = f'SELECT * FROM "{schema}".{table} ORDER BY {order} LIMIT {MAX_SNAPSHOT_ROWS_PER_TABLE + 1}'
            values = conn.execute(statement).fetchall()
            trips += 1
            if len(values) > MAX_SNAPSHOT_ROWS_PER_TABLE:
                raise PlanExecutionError("SNAPSHOT_ROW_LIMIT_EXCEEDED", 422)
            payload.append(values)
        return hashlib.sha256(_canonical(payload)).hexdigest(), trips

    def run_control_test(self, control_id: str) -> dict[str, Any]:
        if control_id != "ACTUAL_TIMEOUT_57014":
            raise PlanExecutionError("UNREGISTERED_CONTROL", 404)
        with psycopg.connect(self.dsn, connect_timeout=5, autocommit=False) as conn:
            conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            conn.execute("SET LOCAL statement_timeout = '20ms'")
            try:
                conn.execute("SELECT pg_sleep(0.2)").fetchone()
            except psycopg.Error as exc:
                conn.rollback()
                return {
                    "control_id": control_id, "execution_status": "EXECUTED_FAILED",
                    "sqlstate": exc.sqlstate, "error_class": type(exc).__name__,
                    "fallback_used": False,
                }
        return {"control_id": control_id, "execution_status": "UNEXPECTED_SUCCESS", "sqlstate": None, "fallback_used": False}

    def execute_plan(self, incident_handle: str, candidate_id: str) -> dict[str, Any]:
        public = self.public.get(incident_handle)
        if public is None:
            raise PlanExecutionError("UNAUTHORIZED_INCIDENT", 404)
        try:
            registered = broker_plan(public, candidate_id)
        except KeyError as exc:
            raise PlanExecutionError(str(exc).strip("'"), 404) from exc
        except PermissionError as exc:
            raise PlanExecutionError(str(exc), 403) from exc
        plan = registered.plan
        control_round_trips = 4  # transaction, search_path, lock timeout, metadata
        snapshot_round_trips = 3
        action_round_trips = len(plan.actions) * 2  # timeout clamp plus registered SQL
        teardown_round_trips = 1  # rollback/read-only state reset
        expected_round_trips = control_round_trips + snapshot_round_trips + action_round_trips + teardown_round_trips
        if expected_round_trips > plan.max_round_trips:
            raise PlanExecutionError("BUDGET_EXHAUSTED_BEFORE_ACTION", 409)
        started_plan = time.perf_counter()
        receipts: list[ExecutionReceiptV3] = []
        with psycopg.connect(self.dsn, connect_timeout=5, autocommit=False) as conn:
            conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            conn.execute("SET LOCAL search_path = pg_catalog")
            conn.execute("SET LOCAL lock_timeout = '500ms'")
            meta = conn.execute(
                "SELECT current_user,current_setting('server_version'),current_setting('transaction_isolation'),current_setting('transaction_read_only'),txid_current_snapshot()::text"
            ).fetchone()
            db_role, server_version, isolation, read_only, snapshot_token = meta
            snapshot_hash, snapshot_trips = self._snapshot(conn, registered.schema)
            snapshot_token_hash = hashlib.sha256(snapshot_token.encode()).hexdigest()
            for action in plan.actions:
                elapsed_ms = (time.perf_counter() - started_plan) * 1000
                remaining_ms = int(plan.max_wall_ms - elapsed_ms)
                if remaining_ms <= 0:
                    raise PlanExecutionError("WALL_BUDGET_EXHAUSTED_BEFORE_ACTION", 409)
                conn.execute("SELECT set_config('statement_timeout', %s, true)", (f"{max(20, min(remaining_ms, 1000))}ms",))
                sql = self._render(registered.action_sql[action.action_id], registered.schema)
                action_started = datetime.now(timezone.utc)
                timer = time.perf_counter()
                status = "EXECUTED_SUCCESS"
                sqlstate = None
                error_class = None
                columns: tuple[str, ...] = ()
                rows: tuple[tuple[Any, ...], ...] = ()
                try:
                    cursor = conn.execute(sql)
                    columns = tuple(column.name for column in (cursor.description or ()))
                    fetched = cursor.fetchmany(MAX_RESULT_ROWS + 1)
                    if len(fetched) > MAX_RESULT_ROWS:
                        raise PlanExecutionError("RESULT_ROW_LIMIT_EXCEEDED", 422)
                    rows = tuple(tuple(row) for row in fetched)
                except psycopg.Error as exc:
                    status = "EXECUTED_FAILED"
                    sqlstate = exc.sqlstate
                    error_class = type(exc).__name__
                action_finished = datetime.now(timezone.utc)
                result_digest = hashlib.sha256(_canonical({"columns": columns, "rows": rows})).hexdigest() if status == "EXECUTED_SUCCESS" else None
                receipt = ExecutionReceiptV3(
                    receipt_id="RCPT3-" + secrets.token_hex(12).upper(),
                    schema_version="3.0.0", plan_id=plan.plan_id, run_id=self.run_id,
                    incident_handle=incident_handle, candidate_id=candidate_id,
                    action_id=action.action_id, role=action.role, mandatory=action.mandatory,
                    issuer=ISSUER,
                    execution_backend=f"POSTGRESQL_{server_version}_PSYCOPG_{psycopg.__version__}",
                    execution_path="BATCH08_ISOLATED_HTTP_BROKER",
                    template_sha256=action.template_sha256, patch_sha256=action.patch_sha256,
                    snapshot_sha256=snapshot_hash, snapshot_token_sha256=snapshot_token_hash,
                    execution_status=status, sqlstate=sqlstate, error_class=error_class,
                    result_columns=columns, result_rows=rows,
                    result_digest_sha256=result_digest,
                    started_at_utc=action_started.isoformat(), finished_at_utc=action_finished.isoformat(),
                    duration_ms=round((time.perf_counter() - timer) * 1000, 3),
                    physical_round_trips=2, db_role=db_role, server_version=server_version,
                    transaction_isolation=isolation, transaction_read_only=(read_only == "on"),
                    signature_sha256="",
                )
                value = receipt.public_dict()
                value["signature_sha256"] = self._signature(value)
                receipt = replace(receipt, signature_sha256=value["signature_sha256"])
                self.issued[receipt.receipt_id] = receipt.public_dict()
                receipts.append(receipt)
            conn.rollback()
        cost = {
            "control_round_trips": control_round_trips,
            "snapshot_round_trips": snapshot_trips,
            "timeout_configuration_round_trips": len(receipts),
            "analytical_round_trips": len(receipts),
            "teardown_round_trips": teardown_round_trips,
            "total_physical_round_trips": expected_round_trips,
            "wall_ms": round((time.perf_counter() - started_plan) * 1000, 3),
            "budget_max_round_trips": plan.max_round_trips,
            "budget_max_wall_ms": plan.max_wall_ms,
        }
        return {"plan": plan.public_dict(), "receipts": [row.public_dict() for row in receipts], "cost": cost}


class BrokerHandler(BaseHTTPRequestHandler):
    broker: ExecutionBroker

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send(self, status: int, value: dict[str, Any]) -> None:
        payload = json.dumps(_jsonable(value), sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:
        if self.path == "/health":
            self._send(200, {"status": "ok", "issuer": ISSUER})
        else:
            self._send(404, {"error": "NOT_FOUND"})

    def do_POST(self) -> None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 1_000_000:
                raise PlanExecutionError("INVALID_REQUEST_SIZE", 400)
            value = json.loads(self.rfile.read(length).decode("utf-8"))
            if self.path == "/execute-plan":
                if set(value) != {"incident_handle", "candidate_id"}:
                    raise PlanExecutionError("UNEXPECTED_REQUEST_FIELDS", 400)
                result = self.broker.execute_plan(value["incident_handle"], value["candidate_id"])
                self._send(200, result)
            elif self.path == "/control-test":
                if set(value) != {"control_id"}:
                    raise PlanExecutionError("UNEXPECTED_REQUEST_FIELDS", 400)
                self._send(200, self.broker.run_control_test(value["control_id"]))
            elif self.path == "/verify":
                if set(value) != {"receipts"} or not isinstance(value["receipts"], list):
                    raise PlanExecutionError("INVALID_VERIFY_REQUEST", 400)
                self._send(200, {"verified_receipt_ids": self.broker.verify(value["receipts"])})
            else:
                raise PlanExecutionError("UNREGISTERED_OPERATION", 404)
        except PlanExecutionError as exc:
            self._send(exc.status, {"error": exc.code})
        except (json.JSONDecodeError, KeyError, TypeError):
            self._send(400, {"error": "INVALID_REQUEST"})
        except psycopg.Error as exc:
            self._send(503, {"error": "EXECUTION_UNAVAILABLE", "sqlstate": exc.sqlstate, "error_class": type(exc).__name__})


def main() -> int:
    secret_path = os.environ.get("DS_DIAGNOSE_PASSWORD_FILE", "/run/secrets/batch08_diagnose_password")
    password = open(secret_path, encoding="utf-8").read().strip()
    dsn = psycopg.conninfo.make_conninfo(
        host="sandbox-db", port=5432, dbname="datasentinel_sandbox",
        user="ds_diagnose_b08", password=password,
    )
    broker = ExecutionBroker(dsn, os.environ["DS_PUBLIC_BUNDLE"], os.environ.get("DS_RUN_ID", "20261203_batch08"))
    BrokerHandler.broker = broker
    server = ThreadingHTTPServer(("0.0.0.0", 8080), BrokerHandler)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
