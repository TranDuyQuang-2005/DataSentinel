#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from mvp.full_scope_app import FullScopeApp  # noqa: E402

APP = FullScopeApp(ROOT, ROOT / ".state/full_scope_v1_mvp")
HTML = (ROOT / "mvp/index_full_scope.html").read_bytes()


class Handler(BaseHTTPRequestHandler):
    def _json(self, status: int, value: object) -> None:
        data = json.dumps(value, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _auth(self) -> tuple[str, str]:
        return self.headers.get("X-Session-ID", ""), self.headers.get("Authorization", "").removeprefix("Bearer ")

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/":
            self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(HTML))); self.end_headers(); self.wfile.write(HTML); return
        if parsed.path == "/api/scenarios":
            self._json(200, {"scenarios": APP.scenarios, "local_only": True}); return
        if parsed.path == "/api/export":
            try:
                self._json(200, APP.export(*self._auth()))
            except PermissionError as exc:
                self._json(401, {"error": str(exc)})
            return
        self._json(404, {"error": "NOT_FOUND"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        try:
            payload = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            self._json(400, {"error": "INVALID_JSON"}); return
        try:
            if self.path == "/api/session":
                self._json(201, APP.create_session()); return
            if self.path == "/api/diagnose":
                self._json(200, APP.diagnose(payload, *self._auth())); return
            self._json(404, {"error": "NOT_FOUND"})
        except PermissionError as exc:
            self._json(401, {"error": str(exc)})
        except ValueError as exc:
            self._json(400, {"error": str(exc)})

    def log_message(self, _format, *_args):
        return


if __name__ == "__main__":
    host, port = "127.0.0.1", int(os.environ.get("DS_FULL_SCOPE_MVP_PORT", "18085"))
    print(json.dumps({"status": "ready", "url": f"http://{host}:{port}", "local_only": True}))
    ThreadingHTTPServer((host, port), Handler).serve_forever()
