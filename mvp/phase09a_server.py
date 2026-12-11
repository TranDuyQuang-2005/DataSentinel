"""Loopback-only Phase 09A business-first product server."""

from __future__ import annotations

from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
from typing import Any, Mapping
from urllib.parse import urlparse

from research.enterprise_v1 import EnterpriseProduct, ProductError


ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "mvp/phase09a.html"
MAX_BODY = 262144


class Handler(BaseHTTPRequestHandler):
    product: EnterpriseProduct
    static_path: Path = STATIC
    sessions: set[str] = set()

    def _headers(self, content_type: str, length: int) -> None:
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")

    def _json(self, status: int, value: Any) -> None:
        payload = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")
        self.send_response(status)
        self._headers("application/json; charset=utf-8", len(payload))
        self.end_headers()
        self.wfile.write(payload)

    def _same_origin(self) -> None:
        host = self.headers.get("Host", "")
        origin = self.headers.get("Origin")
        if origin and urlparse(origin).netloc != host:
            raise ProductError("CROSS_ORIGIN_FORBIDDEN")

    def _authorized(self) -> None:
        self._same_origin()
        token = self.headers.get("X-DataSentinel-Session", "")
        if token not in self.sessions:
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
            self.send_response(200); self._headers("text/html; charset=utf-8", len(payload)); self.end_headers(); self.wfile.write(payload); return
        if path == "/favicon.ico":
            self.send_response(204); self._headers("image/x-icon", 0); self.end_headers(); return
        if path == "/api/session":
            token = secrets.token_urlsafe(32); self.sessions.add(token)
            self._json(200, {"session_token":token,"storage":"MEMORY_ONLY","loopback_only":True}); return
        try:
            self._authorized()
            if path == "/api/dashboard": self._json(200, self.product.dashboard())
            elif path == "/api/sources": self._json(200, {"sources":self.product.sources()})
            elif path == "/api/contracts": self._json(200, {"contracts":self.product.contracts()})
            elif path == "/api/accounting": self._json(200, self.product.accounting())
            else: self._json(404, {"error":"NOT_FOUND"})
        except ProductError as exc: self._json(403, {"error":str(exc)})

    def do_POST(self) -> None:  # noqa: N802
        try:
            self._authorized(); body = self._body(); path = urlparse(self.path).path
            if path == "/api/sources/register": result = self.product.register_source(body)
            elif path == "/api/sources/revalidate":
                if set(body) != {"source_id"}: raise ProductError("SOURCE_REVALIDATION_FIELDS_INVALID")
                result = self.product.revalidate_source(str(body["source_id"]))
            elif path == "/api/sources/state":
                if set(body) != {"source_id","state"}: raise ProductError("SOURCE_STATE_FIELDS_INVALID")
                result = self.product.set_source_state(str(body["source_id"]),str(body["state"]))
            elif path == "/api/contracts/register": result = self.product.register_contract(body)
            elif path == "/api/investigate":
                if set(body) != {"source_id","contract_id","version"}: raise ProductError("INVESTIGATION_FIELDS_INVALID")
                result = self.product.investigate(str(body["source_id"]),str(body["contract_id"]),str(body["version"]))
            elif path == "/api/export":
                if set(body) != {"investigation_id"}: raise ProductError("EXPORT_FIELDS_INVALID")
                result = self.product.investigation(str(body["investigation_id"]))
            else: self._json(404,{"error":"NOT_FOUND"}); return
            self._json(200,result)
        except (ProductError, ValueError, json.JSONDecodeError) as exc: self._json(400,{"error":str(exc)})
        except Exception as exc: self._json(500,{"error":"TRUSTED_BOUNDARY_FAILURE:"+type(exc).__name__})

    def log_message(self, _format: str, *_args: Any) -> None:
        return


def create_server(product: EnterpriseProduct, host: str = "127.0.0.1", port: int = 0, *, static_path: Path = STATIC) -> ThreadingHTTPServer:
    if host not in {"127.0.0.1","localhost","::1"}: raise ProductError("LOOPBACK_ONLY")
    bound = type("Phase09AHandler", (Handler,), {"product":product,"static_path":Path(static_path),"sessions":set()})
    return ThreadingHTTPServer((host,port),bound)
