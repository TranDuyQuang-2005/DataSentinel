"""Durable local competition MVP over the real isolated execution broker."""
from __future__ import annotations

import json
import os
import secrets
import sqlite3
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.error import URLError
from urllib.parse import unquote, urlsplit
from urllib.request import urlopen

from research.bcrv_v4.client import BrokerClient, BrokerError
from research.bcrv_v4.diagnose import diagnose


PUBLIC_PATH = Path(os.environ["DS_PUBLIC_BUNDLE"])
PUBLIC_DOC = json.loads(PUBLIC_PATH.read_text(encoding="utf-8"))
INCIDENTS = {row["incident_handle"]: row for row in PUBLIC_DOC["incidents"]}
BROKER_URL = os.environ["DS_BROKER_URL"]
STORE_PATH = Path(os.environ.get("DS_MVP_STORE_PATH", "/tmp/datasentinel-mvp.sqlite3"))
INDEX = Path(__file__).with_name(os.environ.get("DS_MVP_INDEX_FILE", "index.html")).read_bytes()
ONBOARDING_PATH = Path(
    os.environ.get(
        "DS_MVP_ONBOARDING_FILE",
        str(Path(__file__).with_name("onboarding") / "batch14_o2c_f03_public.json"),
    )
)
ONBOARDING = (
    json.loads(ONBOARDING_PATH.read_text(encoding="utf-8"))
    if ONBOARDING_PATH.is_file()
    else {"status": "NOT_AVAILABLE", "reason": "PUBLIC_ONBOARDING_CONFIG_NOT_FOUND"}
)


def initialize_store() -> None:
    STORE_PATH.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(STORE_PATH) as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("""CREATE TABLE IF NOT EXISTS results(
            incident_handle TEXT PRIMARY KEY, demo_run_id TEXT NOT NULL,
            executed_at_utc TEXT NOT NULL, result_json TEXT NOT NULL
        )""")


def save_result(handle: str, result: dict[str, Any]) -> None:
    with sqlite3.connect(STORE_PATH) as conn:
        conn.execute(
            "INSERT INTO results VALUES(?,?,?,?) ON CONFLICT(incident_handle) DO UPDATE SET demo_run_id=excluded.demo_run_id,executed_at_utc=excluded.executed_at_utc,result_json=excluded.result_json",
            (handle, result["demo_run_id"], result["executed_at_utc"], json.dumps(result, sort_keys=True)),
        )


def load_result(handle: str) -> dict[str, Any] | None:
    with sqlite3.connect(STORE_PATH) as conn:
        row = conn.execute("SELECT result_json FROM results WHERE incident_handle=?", (handle,)).fetchone()
    return None if row is None else json.loads(row[0])


def broker_health() -> dict[str, Any]:
    try:
        with urlopen(BROKER_URL.rstrip("/") + "/health", timeout=3) as response:
            value = json.loads(response.read())
        ready = value.get("status") == "ready" and value.get("durable_ledger_ready") is True
        return {"ready": ready, "broker": value}
    except (OSError, URLError, ValueError, json.JSONDecodeError) as exc:
        return {"ready": False, "error_class": type(exc).__name__}


def metric_catalog(incident: dict[str, Any]) -> list[dict[str, Any]]:
    relation_metrics: dict[str, dict[str, Any]] = {}
    for relation in incident["contract"].get("relations", []):
        for metric_id, definition in relation.get("metrics", {}).items():
            relation_metrics[metric_id] = definition
    result = []
    targets = set(incident["contract"].get("target_metrics", []))
    for spec in incident["contract"].get("metric_specs", []):
        metric_id = spec["metric_id"]
        definition = relation_metrics.get(metric_id, {})
        expression = str(definition.get("expression", ""))
        is_count = definition.get("kind") == "COUNT_ROWS" or metric_id in {"m01", "m05"}
        unit = "rows" if is_count else "cents" if "_cents" in expression else "contract_unit"
        result.append({
            "metric_id": metric_id,
            "unit": unit,
            "value_type": spec.get("value_type"),
            "target": metric_id in targets,
            "definition": copy_metric_definition(definition),
        })
    return result


def copy_metric_definition(value: dict[str, Any]) -> dict[str, Any]:
    return {key: value[key] for key in ("kind", "expression") if key in value}


def incident_label(handle: str, index: int) -> str:
    modes = {
        "-SUPPORTED-": "Scenario public — F03 được hỗ trợ",
        "-CLEAN-": "Scenario public — clean control",
        "-UNSUPPORTED-": "Scenario public — grammar không hỗ trợ",
    }
    return next((label for marker, label in modes.items() if marker in handle), f"Tình huống development {index + 1:02d}")


def context_for(incident: dict[str, Any], result: dict[str, Any] | None = None) -> dict[str, Any]:
    relations = incident["contract"]["relations"]
    parent = next((row for row in relations if row.get("kind") == "PARENT"), None)
    edges = [
        {
            "from": parent["role"],
            "to": row["role"],
            "cardinality": row.get("cardinality_to_parent", "UNKNOWN"),
            "lineage_kind": "DECLARED_CONTRACT",
        }
        for row in relations if parent is not None and row.get("kind") == "CHILD"
    ]
    selected = (result or {}).get("selected_candidate") or {}
    resolved_lineage = [
        {
            "role": role,
            "object": obj,
            "operator_paths": list(selected.get("operator_paths", [])),
            "mechanism": selected.get("mechanism"),
            "candidate_id": selected.get("candidate_id"),
        }
        for role, obj in zip(
            selected.get("relation_roles", []), selected.get("resolved_objects", [])
        )
    ]
    return {
        "scope": PUBLIC_DOC["scope"], "data_source": "Synthetic exposed development / PostgreSQL sandbox",
        "contract_id": incident["contract"]["id"],
        "contract_version": incident["contract"].get("version"),
        "target_metrics": incident["contract"].get("target_metrics", []),
        "metric_specs": incident["contract"].get("metric_specs", []),
        "metric_catalog": metric_catalog(incident),
        "relations": [
            {
                "role": row["role"],
                "table": row["table"],
                "kind": row["kind"],
                "declared_parent_key": row.get("parent_key"),
                "event_key_columns": row.get("event_key_columns", []),
            }
            for row in relations
        ],
        "edges": edges, "authorized_cohorts": incident["authorized_cohorts"],
        "resolved_lineage": resolved_lineage,
        "event_evidence_available": bool(incident["contract"].get("authorized_event_sources")) or "authorized_event_evidence" in incident,
        "source_model": "SEALED_SYNTHETIC_LEDGER_VIA_BROKER" if any(
            source.get("source_kind") == "SYNTHETIC_UPSTREAM_EVENT_LEDGER"
            for source in incident["contract"].get("authorized_event_sources", [])
        ) else "NO_SEALED_SOURCE_DECLARED",
        "event_evidence_roles": sorted({
            row.get("role", "UNKNOWN") for row in incident.get("authorized_event_evidence", [])
        }),
        "observed_sql": incident["observed_sql"],
        "evidence_semantics": {
            "sql_repair_verified_is_not_unique_upstream_cause": True,
            "ledger_scope": "KEY_COHORT_MULTIPLICITY_ONLY",
            "amount_status_integrity_established": False,
            "external_source_authentication_established": False,
            "human_review": "PENDING",
        },
    }


class Handler(BaseHTTPRequestHandler):
    server_version = "DataSentinelMVP/4.0"

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _json(self, status: int, value: Any, *, download: str | None = None) -> None:
        payload = json.dumps(value, indent=2, sort_keys=True).encode()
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
                "engine": "bcrv_v4_real_broker", "broker_readiness": health,
                "scope": PUBLIC_DOC["scope"], "incidents": len(INCIDENTS),
                "database_credentials_present": False, "durable_result_store_ready": STORE_PATH.exists(),
                "public_onboarding_available": ONBOARDING_PATH.is_file(),
                "human_review": "PENDING",
            }
            self._json(200 if health["ready"] else 503, value)
            return
        if path == "/api/incidents":
            self._json(200, {"incidents": [
                {
                    "incident_handle": handle,
                    "label": incident_label(handle, index),
                    "contract_id": incident["contract"]["id"],
                    "event_evidence_declared": bool(incident["contract"].get("authorized_event_sources")) or "authorized_event_evidence" in incident,
                    "sql_shape": "CTE_ROLLUP" if incident["observed_sql"].lstrip().upper().startswith("WITH ") else "DIRECT_JOIN",
                    "registered_scope": incident.get("evidence_scope"),
                }
                for index, (handle, incident) in enumerate(INCIDENTS.items())
            ]})
            return
        if path == "/api/onboarding":
            self._json(200, ONBOARDING)
            return
        for prefix, download in (("/api/result/", False), ("/api/export/", True)):
            if path.startswith(prefix):
                handle = unquote(path.removeprefix(prefix))
                result = load_result(handle)
                if result is None:
                    self._json(404, {"error": "RESULT_NOT_AVAILABLE"})
                else:
                    self._json(200, result, download=f"{handle}-evidence.json" if download else None)
                return
        self._json(404, {"error": "NOT_FOUND"})

    def do_POST(self) -> None:
        if self.path != "/api/diagnose":
            self._json(404, {"error": "NOT_FOUND"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 4096:
                raise ValueError("INVALID_REQUEST_SIZE")
            value = json.loads(self.rfile.read(length))
            if set(value) != {"incident_handle"}:
                raise ValueError("INVALID_REQUEST_FIELDS")
            handle = value["incident_handle"]
            incident = INCIDENTS.get(handle)
            if incident is None:
                self._json(404, {"error": "UNREGISTERED_INCIDENT"})
                return
            # A fresh client opens a fresh bounded broker session for every demo run.
            result = diagnose(incident, BrokerClient(BROKER_URL, timeout=30.0))
            result.update({
                "demo_run_id": "DEMO-" + secrets.token_hex(8).upper(),
                "executed_at_utc": datetime.now(timezone.utc).isoformat(),
                "mvp_result_source": "FRESH_BROKER_SESSION_NOT_INCIDENT_CACHE",
                "mvp_context": context_for(incident, result),
            })
            save_result(handle, result)
            self._json(200, result)
        except BrokerError as exc:
            self._json(exc.status or 503, {"error": exc.code})
        except (ValueError, json.JSONDecodeError) as exc:
            self._json(400, {"error": str(exc)})


def main() -> int:
    initialize_store()
    host = os.environ.get("DS_MVP_HOST", "0.0.0.0")
    port = int(os.environ.get("DS_MVP_PORT", "8081"))
    ThreadingHTTPServer((host, port), Handler).serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
