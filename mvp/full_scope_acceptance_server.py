"""Local-only acceptance product: frozen P2 display + P0/BCRV live verification."""
from __future__ import annotations

import json
import os
from pathlib import Path
import secrets
import sqlite3
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Mapping
from urllib.error import URLError
from urllib.parse import unquote, urlsplit
from urllib.request import urlopen

from research.bcrv_v4.candidates import derive_candidates
from research.bcrv_v4.client import BrokerClient, BrokerError
from research.full_scope_acceptance.integrated import integrated_diagnose
from research.full_scope_acceptance.ranker import FrozenP2Adapter


ROOT = Path(os.environ.get("DS_REPOSITORY_ROOT", Path(__file__).resolve().parents[1])).resolve()
PUBLIC_PATH = Path(os.environ.get(
    "DS_PUBLIC_BUNDLE",
    ROOT / "data/derived/ds_rca_v8_batch14_v2/public_incidents.json",
))
PUBLIC_DOC = json.loads(PUBLIC_PATH.read_text(encoding="utf-8"))
INCIDENTS = {row["incident_handle"]: row for row in PUBLIC_DOC["incidents"]}
BROKER_URL = os.environ.get("DS_BROKER_URL", "http://127.0.0.1:18087")
STORE_PATH = Path(os.environ.get("DS_ACCEPTANCE_STORE_PATH", ROOT / ".state/full_scope_acceptance_product/results.sqlite3"))
INDEX = Path(__file__).with_name("index_full_scope_acceptance.html").read_bytes()
ADAPTER = FrozenP2Adapter(ROOT)
FORBIDDEN = {"sql", "query", "dsn", "password", "credential", "private_label", "gold", "oracle", "enable_n6"}


def initialize_store() -> None:
    STORE_PATH.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(STORE_PATH) as connection:
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("""CREATE TABLE IF NOT EXISTS acceptance_results(
            record_id TEXT PRIMARY KEY,
            incident_handle TEXT NOT NULL,
            executed_at_utc TEXT NOT NULL,
            result_json TEXT NOT NULL
        )""")


def save_result(result: Mapping[str, Any]) -> None:
    with sqlite3.connect(STORE_PATH) as connection:
        connection.execute(
            "INSERT INTO acceptance_results VALUES(?,?,?,?)",
            (result["record_id"], result["incident_handle"], result["executed_at_utc"], json.dumps(result, sort_keys=True)),
        )


def load_result(record_id: str) -> dict[str, Any] | None:
    with sqlite3.connect(STORE_PATH) as connection:
        row = connection.execute(
            "SELECT result_json FROM acceptance_results WHERE record_id=?", (record_id,),
        ).fetchone()
    return None if row is None else json.loads(row[0])


def broker_health() -> dict[str, Any]:
    try:
        with urlopen(BROKER_URL.rstrip("/") + "/health", timeout=3) as response:
            value = json.loads(response.read())
        return {"ready": value.get("status") == "ready" and value.get("durable_ledger_ready") is True, "broker": value}
    except (OSError, URLError, ValueError, json.JSONDecodeError) as exc:
        return {"ready": False, "error_class": type(exc).__name__}


def public_inventory_row(index: int, incident: Mapping[str, Any]) -> dict[str, Any]:
    candidates = derive_candidates(dict(incident))
    patchable = any(row.patch_plan_id is not None for row in candidates)
    return {
        "incident_handle": incident["incident_handle"],
        "label": f"Tình huống synthetic development {index + 1:02d}",
        "contract_id": incident["contract"]["id"],
        "pipeline_scope": "O2C_OR_CONFIGURED_SYNTHETIC_PIPELINE",
        "public_sql_shape": "CTE_ROLLUP" if str(incident["observed_sql"]).lstrip().upper().startswith("WITH ") else "DIRECT_QUERY",
        "p0_patchable_candidate_present": patchable,
        "evidence_source_declared": bool(incident["contract"].get("authorized_event_sources")),
        "category_hint": "PUBLIC_CAPABILITY_ONLY_NOT_VERDICT",
    }


def evidence_view(result: Mapping[str, Any]) -> dict[str, Any]:
    observation = list(result.get("observation", {}).get("receipts", ()))
    replay = list(result.get("receipts", ()))
    actions = []
    for phase, receipt in [("OBSERVATION", row) for row in observation] + [("REPLAY_AND_CONSTRAINT", row) for row in replay]:
        actions.append({
            "phase": phase,
            "receipt_id": receipt.get("receipt_id"),
            "action_id": receipt.get("action_id"),
            "role": receipt.get("role"),
            "execution_status": receipt.get("execution_status"),
            "result_columns": receipt.get("result_columns", []),
            "result_rows": receipt.get("result_rows", []),
            "result_digest_sha256": receipt.get("result_digest_sha256"),
            "duration_ms": receipt.get("duration_ms"),
        })
    decision = result.get("decision") or {}
    return {
        "actions": actions,
        "observed_reference_and_after_values_are_receipt_bound": bool(actions),
        "target_recovered": decision.get("target_recovered"),
        "target_was_discrepant": decision.get("target_was_discrepant"),
        "all_independent_constraints_passed": decision.get("all_independent_constraints_passed"),
        "ambiguity_resolved": decision.get("ambiguity_resolved"),
        "receipt_count": len(actions),
    }


class Handler(BaseHTTPRequestHandler):
    server_version = "DataSentinelFullScopeAcceptance/1.0"

    def log_message(self, format: str, *args: Any) -> None:
        return

    def send_json(self, status: int, value: Any, download: str | None = None) -> None:
        payload = json.dumps(value, indent=2, sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        if download:
            self.send_header("Content-Disposition", f'attachment; filename="{download}"')
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:
        path = urlsplit(self.path).path
        if path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(INDEX)))
            self.end_headers()
            self.wfile.write(INDEX)
            return
        if path == "/api/health":
            health = broker_health()
            value = {
                "status": "ready" if health["ready"] else "not_ready",
                "scope": "LOCAL_BOUNDED_INTEGRATED_DEVELOPMENT_DEMO",
                "engine": "FROZEN_P2_ADAPTER_PLUS_DETERMINISTIC_P0_BCRV_V4",
                "broker": health,
                "incidents": len(INCIDENTS),
                "model_sha256": ADAPTER.provenance.sha256,
                "model_retrained": False,
                "p2_drives_verification": False,
                "database_credentials_present_in_product": False,
                "n6_enabled": False,
                "human_reviewer_count": 0,
                "deployment": "LOCAL_ONLY_NOT_DEPLOYED",
            }
            self.send_json(200 if health["ready"] else 503, value)
            return
        if path == "/api/incidents":
            self.send_json(200, {"incidents": [
                public_inventory_row(index, incident)
                for index, incident in enumerate(INCIDENTS.values())
            ]})
            return
        if path.startswith("/api/result/") or path.startswith("/api/export/"):
            is_export = path.startswith("/api/export/")
            prefix = "/api/export/" if is_export else "/api/result/"
            record_id = unquote(path.removeprefix(prefix))
            result = load_result(record_id)
            if result is None:
                self.send_json(404, {"error": "RESULT_NOT_AVAILABLE"})
            else:
                self.send_json(200, result, f"{record_id}-evidence.json" if is_export else None)
            return
        self.send_json(404, {"error": "NOT_FOUND"})

    def do_POST(self) -> None:
        if self.path != "/api/diagnose":
            self.send_json(404, {"error": "NOT_FOUND"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 4096:
                raise ValueError("INVALID_REQUEST_SIZE")
            value = json.loads(self.rfile.read(length))
            if not isinstance(value, dict) or set(value) != {"incident_handle"} or set(value) & FORBIDDEN:
                raise ValueError("INVALID_OR_FORBIDDEN_REQUEST_FIELDS")
            incident = INCIDENTS.get(str(value["incident_handle"]))
            if incident is None:
                self.send_json(404, {"error": "UNREGISTERED_INCIDENT"})
                return
            # A fresh client opens a fresh bounded durable broker session.  The
            # product receives no DSN/password and cannot submit SQL.
            result = integrated_diagnose(
                dict(incident), BrokerClient(BROKER_URL, timeout=30.0), ADAPTER,
            )
            result["executed_at_utc"] = datetime.now(timezone.utc).isoformat()
            result["record_id"] = "FSA-PROD-" + secrets.token_hex(10).upper()
            result["product_scope"] = {
                "local_only": True,
                "synthetic_development": True,
                "not_confirmatory": True,
                "not_production_ready": True,
                "n6_enabled": False,
                "human_review": "PENDING_0",
            }
            result["evidence_view"] = evidence_view(result)
            save_result(result)
            self.send_json(200, result)
        except BrokerError as exc:
            self.send_json(exc.status or 503, {"error": exc.code})
        except (ValueError, json.JSONDecodeError) as exc:
            self.send_json(400, {"error": str(exc)})


def main() -> int:
    initialize_store()
    host = os.environ.get("DS_ACCEPTANCE_HOST", "127.0.0.1")
    port = int(os.environ.get("DS_ACCEPTANCE_PORT", "18086"))
    ThreadingHTTPServer((host, port), Handler).serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
