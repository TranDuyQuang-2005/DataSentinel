"""Loopback-only Phase 09B monitoring product server."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
from typing import Any
from urllib.parse import urlparse

from research.enterprise_v1 import EnterpriseProduct, ProductError
from research.monitoring_v1 import MonitoringError, MonitoringService


ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "mvp/phase09b.html"
MAX_BODY = 524288


class Handler(BaseHTTPRequestHandler):
    product: EnterpriseProduct
    monitoring: MonitoringService
    static_path: Path = STATIC
    sessions: set[str] = set()

    def _headers(self, content_type: str, length: int) -> None:
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")

    def _json(self, status: int, value: Any) -> None:
        payload = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")
        self.send_response(status)
        self._headers("application/json; charset=utf-8", len(payload))
        self.end_headers()
        self.wfile.write(payload)

    def _same_origin(self) -> None:
        origin = self.headers.get("Origin")
        if origin and urlparse(origin).netloc != self.headers.get("Host", ""):
            raise ProductError("CROSS_ORIGIN_FORBIDDEN")

    def _authorized(self) -> None:
        self._same_origin()
        if self.headers.get("X-DataSentinel-Session", "") not in self.sessions:
            raise ProductError("LOCAL_SESSION_REQUIRED")

    def _body(self) -> dict[str, Any]:
        if self.headers.get_content_type() != "application/json":
            raise ProductError("JSON_BODY_REQUIRED")
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0 or length > MAX_BODY:
            raise ProductError("BODY_SIZE_INVALID")
        value = json.loads(self.rfile.read(length))
        if not isinstance(value, dict):
            raise ProductError("BODY_OBJECT_REQUIRED")
        return value

    def do_GET(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        if path == "/":
            payload = self.static_path.read_bytes()
            self.send_response(200)
            self._headers("text/html; charset=utf-8", len(payload))
            self.end_headers()
            self.wfile.write(payload)
            return
        if path == "/favicon.ico":
            self.send_response(204); self._headers("image/x-icon", 0); self.end_headers(); return
        if path == "/api/session":
            token = secrets.token_urlsafe(32)
            self.sessions.add(token)
            self._json(200, {"session_token": token, "storage": "MEMORY_ONLY", "loopback_only": True})
            return
        try:
            self._authorized()
            routes = {
                "/api/dashboard": self.monitoring.dashboard,
                "/api/sources": lambda: {"sources": self.product.sources()},
                "/api/contracts": lambda: {"contracts": self.product.contracts()},
                "/api/references": lambda: {"references": self.monitoring.references()},
                "/api/policies": lambda: {"policies": self.monitoring.policies()},
                "/api/checks": lambda: {"checks": self.monitoring.checks()},
                "/api/jobs": lambda: {"jobs": self.monitoring.jobs()},
                "/api/incidents": lambda: {"incidents": self.monitoring.incidents()},
                "/api/notifications": lambda: {"notifications": self.monitoring.notifications()},
                "/api/report-dependencies": lambda: {"reports": self.monitoring.report_dependencies()},
                "/api/impacts": lambda: {"impacts": self.monitoring.impact_measurements()},
                "/api/accounting": lambda: {"product": self.product.accounting(), "monitoring": self.monitoring.accounting()},
            }
            if path in routes:
                self._json(200, routes[path]())
            elif path.startswith("/api/investigations/"):
                self._json(200, self.product.investigation(path.rsplit("/", 1)[-1]))
            else:
                self._json(404, {"error": "NOT_FOUND"})
        except (ProductError, MonitoringError) as exc:
            self._json(403, {"error": str(exc)})

    def do_POST(self) -> None:  # noqa: N802
        try:
            self._authorized()
            body = self._body()
            path = urlparse(self.path).path
            if path == "/api/sources/enroll-duckdb":
                result = self.monitoring.enroll_duckdb_source(body)
            elif path == "/api/sources/enroll-postgresql":
                result = self.monitoring.enroll_postgres_source(body)
            elif path == "/api/sources/enroll-parquet":
                result = self.monitoring.enroll_parquet_source(body)
            elif path == "/api/sources/revalidate":
                result = self.product.revalidate_source(str(body["source_id"]))
            elif path == "/api/sources/state":
                result = self.product.set_source_state(str(body["source_id"]), str(body["state"]))
            elif path == "/api/business-configurations":
                result = self.monitoring.register_business_configuration(body)
            elif path == "/api/contracts/register":
                result = self.product.register_contract(body)
            elif path == "/api/references/register":
                result = self.monitoring.register_reference(body)
            elif path == "/api/policies/create":
                result = self.monitoring.create_policy(body)
            elif path == "/api/policies/state":
                result = self.monitoring.set_policy_enabled(str(body["policy_key"]), bool(body["enabled"]))
            elif path == "/api/checks/run-now":
                result = self.monitoring.admit_job(
                    str(body["policy_key"]), trigger_type="MANUAL",
                    requested_mode=str(body.get("mode", "")) or None,
                )
            elif path == "/api/incidents/acknowledge":
                result = self.monitoring.acknowledge_incident(str(body["incident_id"]), str(body.get("note", "")))
            elif path == "/api/incidents/recheck":
                result = self.monitoring.request_recheck(str(body["incident_id"]))
            elif path == "/api/notifications/read":
                result = self.monitoring.mark_notification_read(str(body["notification_id"]))
            elif path == "/api/report-dependencies/register":
                result = self.monitoring.register_report_dependency(body)
            elif path == "/api/incidents/impact":
                result = self.monitoring.measure_incident_impact(str(body["incident_id"]))
            elif path == "/api/incidents/export":
                result = self.monitoring.export_incident(str(body["incident_id"]))
            elif path == "/api/investigate":
                result = self.product.investigate(str(body["source_id"]), str(body["contract_id"]), str(body["version"]))
            else:
                self._json(404, {"error": "NOT_FOUND"}); return
            self._json(200, result)
        except (ProductError, MonitoringError, ValueError, KeyError, json.JSONDecodeError) as exc:
            self._json(400, {"error": str(exc)})
        except Exception as exc:
            self._json(500, {"error": "TRUSTED_BOUNDARY_FAILURE:" + type(exc).__name__})

    def log_message(self, _format: str, *_args: Any) -> None:
        return


def create_server(
    product: EnterpriseProduct,
    monitoring: MonitoringService,
    host: str = "127.0.0.1",
    port: int = 0,
    *,
    static_path: Path = STATIC,
) -> ThreadingHTTPServer:
    if host not in {"127.0.0.1", "localhost", "::1"}:
        raise ProductError("LOOPBACK_ONLY")
    bound = type("Phase09BHandler", (Handler,), {
        "product": product, "monitoring": monitoring,
        "static_path": Path(static_path), "sessions": set(),
    })
    return ThreadingHTTPServer((host, port), bound)
