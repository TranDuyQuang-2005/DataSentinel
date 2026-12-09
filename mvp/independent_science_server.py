"""Local-only P2-ordered/P0-verified demonstration; N6 remains disabled."""
from __future__ import annotations

from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import sqlite3
import sys
from urllib.parse import unquote, urlsplit

ROOT = Path(os.environ.get("DS_REPOSITORY_ROOT", Path(__file__).resolve().parents[1])).resolve()
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from research.full_scope_acceptance.ranker import FrozenP2Adapter  # noqa: E402
from research.independent_science.methods import build_live_feature_bundle, rank_live_candidates  # noqa: E402
from scripts.run_independent_science_predictions import BrokerProcess  # noqa: E402

PUBLIC_PATH = ROOT / "data/derived/independent_science/public_incidents.json"
OBSERVATION_PATH = ROOT / "runs/20261204_independent_science_01/broker_observations.json"
PUBLIC = json.loads(PUBLIC_PATH.read_text(encoding="utf-8"))
OBSERVATIONS = json.loads(OBSERVATION_PATH.read_text(encoding="utf-8"))
EVIDENCE = {row["incident_handle"]: row["evidence"] for row in OBSERVATIONS["observations"]}
INCIDENTS = {
    row["incident_handle"]: row for row in PUBLIC["incidents"]
    if row["contract"]["pipeline"] in {"O2C", "FULFILLMENT"}
    and not row["observed_sql"].lstrip().upper().startswith("WITH ")
    and row["evidence_scope"] == "FULL_RELATIONAL"
}
ADAPTER = FrozenP2Adapter(ROOT)
STORE = ROOT / ".state/independent_science_product/results.sqlite3"
FORBIDDEN = {"sql", "query", "dsn", "password", "credential", "gold", "private_label", "enable_n6"}
HTML = """<!doctype html><html lang='vi'><meta charset='utf-8'><title>DataSentinel — Independent Science</title>
<style>body{font:16px system-ui;max-width:960px;margin:40px auto;padding:0 20px;color:#172033}code{background:#eef2f7;padding:2px 5px}.card{border:1px solid #ccd6e3;border-radius:12px;padding:20px;margin:16px 0}</style>
<h1>DataSentinel — chẩn đoán có kiểm chứng</h1><div class='card'><b>P2 chỉ sắp thứ tự điều tra.</b> P0/broker quyết định verification. N6 OFF trong sản phẩm chính.</div>
<p>Demo synthetic development cục bộ, không phải confirmatory holdout, không deploy và chưa có human review độc lập.</p>
<p>API: <code>/api/health</code>, <code>/api/incidents</code>, POST <code>/api/diagnose</code>.</p></html>""".encode("utf-8")


def initialize() -> None:
    STORE.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(STORE) as connection:
        connection.execute("CREATE TABLE IF NOT EXISTS results(record_id text primary key,result_json text not null)")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, _format, *_args):
        return

    def send_json(self, status, value):
        payload = json.dumps(value, indent=2, sort_keys=True).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/":
            self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(HTML))); self.end_headers(); self.wfile.write(HTML); return
        if path == "/api/health":
            self.send_json(200, {
                "status": "ready", "scope": "LOCAL_SYNTHETIC_DEVELOPMENT_NOT_DEPLOYED",
                "model_sha256": ADAPTER.provenance.sha256, "model_retrained": False,
                "p2_drives_verification": False, "verification_driver": "P0_BROKER_MULTI_CONSTRAINT",
                "database_credentials_present_in_product": False, "n6_enabled": False,
                "human_reviewer_count": 0, "incidents": len(INCIDENTS),
            }); return
        if path == "/api/incidents":
            self.send_json(200, {"incidents": [{
                "incident_handle": row["incident_handle"], "pipeline": row["contract"]["pipeline"],
                "category_hint": "PUBLIC_CAPABILITY_ONLY_NOT_ANSWER",
            } for row in INCIDENTS.values()]}); return
        if path.startswith("/api/export/"):
            record_id = unquote(path.removeprefix("/api/export/"))
            with sqlite3.connect(STORE) as connection:
                row = connection.execute("SELECT result_json FROM results WHERE record_id=?", (record_id,)).fetchone()
            self.send_json(404 if row is None else 200, {"error": "NOT_FOUND"} if row is None else json.loads(row[0])); return
        self.send_json(404, {"error": "NOT_FOUND"})

    def do_POST(self):
        if self.path != "/api/diagnose":
            self.send_json(404, {"error": "NOT_FOUND"}); return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            value = json.loads(self.rfile.read(length))
            if not isinstance(value, dict) or set(value) != {"incident_handle"} or set(value) & FORBIDDEN:
                raise ValueError("INVALID_OR_FORBIDDEN_REQUEST")
            incident = INCIDENTS.get(str(value["incident_handle"]))
            if incident is None:
                self.send_json(404, {"error": "UNREGISTERED_INCIDENT"}); return
            ranked = rank_live_candidates(incident, EVIDENCE[incident["incident_handle"]], ADAPTER)
            by_id = {row["candidate_id"]: row for row in ranked["bundle"]["candidates"]}
            broker = BrokerProcess(
                ROOT / "runs/20261204_independent_science_01/product_broker_receipts.json"
            )
            visited, response = [], None
            try:
                for candidate_id in ranked["verification_order"]:
                    visited.append(candidate_id)
                    if by_id[candidate_id].get("candidate_has_patch") is not True:
                        continue
                    candidate_response = broker.verify(incident["incident_handle"], candidate_id)
                    if candidate_response.get("outcome") == "ACCEPTED":
                        response = candidate_response; break
            finally:
                shutdown = broker.close()
            result = {
                "record_id": "IS-PROD-" + secrets.token_hex(10).upper(),
                "incident_handle": incident["incident_handle"],
                "executed_at_utc": datetime.now(timezone.utc).isoformat(),
                "verdict": response.get("verdict") if response else "ABSTAINED",
                "receipt_ids": response.get("receipt_ids", []) if response else [],
                "ranking": {
                    "requested_method": "P2", "verification_order": ranked["verification_order"],
                    "p0_order": ranked["p0_order"], "p2_order": ranked["p2_order"],
                    "fallback": ranked["fallback"], "verification_driver": "P0_BROKER_MULTI_CONSTRAINT",
                    "ranker_never_sets_verdict": True,
                },
                "visited_candidate_ids": visited, "broker_receipts": shutdown["receipts"],
                "n6": {"enabled": False, "status": "DEVELOPMENT_DISABLED_IN_MAIN_PRODUCT"},
                "oracle_fields_seen": [], "database_credentials_present_in_product": False,
                "scope": "LOCAL_SYNTHETIC_DEVELOPMENT_NOT_CONFIRMATORY",
            }
            with sqlite3.connect(STORE) as connection:
                connection.execute("INSERT INTO results VALUES(?,?)", (result["record_id"], json.dumps(result, sort_keys=True)))
            self.send_json(200, result)
        except (ValueError, json.JSONDecodeError) as exc:
            self.send_json(400, {"error": str(exc)})


def main() -> int:
    initialize()
    ThreadingHTTPServer(("127.0.0.1", int(os.environ.get("DS_INDEPENDENT_PRODUCT_PORT", "18088"))), Handler).serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
