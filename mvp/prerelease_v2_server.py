"""Loopback-only DataSentinel pre-release server.

Without injected trusted boundaries the server preserves the immutable recorded
evidence console. With a ``UnifiedLiveProductService`` it exposes only the
safe-handle workflow; SQL, credentials, reference material and evaluator data
are never accepted from the browser.
"""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import argparse
import json
from pathlib import Path
from typing import Any, Callable, Mapping

from research.prerelease_v2.live_product import LiveProductError, UnifiedLiveProductService


ROOT = Path(__file__).resolve().parents[1]
RUN = ROOT / "runs/20261207_prerelease_research_product_ssiic_closure_v2_01"
PRODUCT = RUN / "CONFIGURABLE_PRODUCT_POSTGRES_ACCEPTANCE.json"
BROKER = RUN / "CONFIGURABLE_BROKER_POSTGRES_DIAGNOSIS.json"
STATIC = ROOT / "mvp/prerelease_v2.html"
MAX_BODY = 16 * 1024
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


def _load(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError("ARTEFACT_OBJECT_REQUIRED")
    return value


def public_evidence() -> dict[str, Any]:
    product = _load(PRODUCT)
    broker = _load(BROKER)
    return {
        "scope": "RECORDED_MEASURED_EXPOSED_SYNTHETIC_ACCEPTANCE",
        "live_execution_endpoint": False,
        "public_sql_endpoint": False,
        "public_credential_endpoint": False,
        "n6_product_enabled": False,
        "registrations": product["registrations"],
        "worlds": product["worlds"],
        "impact": product["impact"],
        "broker_results": broker["results"],
        "limitations": [
            "UI hiển thị bằng chứng đã đo; không chạy lại PostgreSQL.",
            "Hai cấu trúc synthetic đã lộ không phải benchmark hay pilot độc lập.",
            "B-I và G3-H vẫn BLOCKED; số human reviewer bằng 0.",
        ],
    }


def _live_evidence(metadata: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "scope": "LIVE_EXPOSED_SYNTHETIC_LOCAL_PRODUCT_ACCEPTANCE",
        "claim_status": "MEASURED",
        "live_execution_endpoint": True,
        "historical_endpoint_separate": "/api/historical",
        "public_sql_endpoint": False,
        "public_credential_endpoint": False,
        "n6_product_enabled": False,
        "registrations": list(metadata.get("registrations", [])),
        "action_handles": dict(metadata.get("action_handles", {})),
        "n4_capabilities": dict(metadata.get("n4_capabilities", {})),
        "impact_status_inventory": list(metadata.get("impact_status_inventory", [])),
        "limitations": [
            "Local exposed synthetic product acceptance; not deployment or independent evaluation.",
            "P0/BCRV and broker alone set verification; P1/P2 are ranking-only.",
            "B-I and G3-H remain BLOCKED; human reviewer count is zero; N6 is OFF.",
            "N4 cause-set verification remains development-only and is not activated in this live single-cause workflow.",
        ],
    }


class Handler(BaseHTTPRequestHandler):
    server_version = "DataSentinelPreReleaseV2/2"
    live_service: UnifiedLiveProductService | None = None
    provisioner: Callable[[str, str], Mapping[str, Any]] | None = None
    live_metadata: Mapping[str, Any] = {}

    def _headers(self, content_type: str, length: int) -> None:
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; object-src 'none'; frame-ancestors 'none'",
        )

    def _json(self, status: int, value: Any) -> None:
        payload = json.dumps(value, ensure_ascii=False, sort_keys=True).encode("utf-8")
        self.send_response(status)
        self._headers("application/json; charset=utf-8", len(payload))
        self.end_headers()
        self.wfile.write(payload)

    def _body(self) -> dict[str, Any]:
        if self.headers.get_content_type() != "application/json":
            raise ValueError("CONTENT_TYPE_JSON_REQUIRED")
        length = int(self.headers.get("Content-Length", "0"))
        if not 0 < length <= MAX_BODY:
            raise ValueError("BODY_SIZE_INVALID")
        value = json.loads(self.rfile.read(length))
        if not isinstance(value, dict):
            raise ValueError("BODY_OBJECT_REQUIRED")
        return value

    def _same_origin(self) -> None:
        origin = self.headers.get("Origin")
        host = self.headers.get("Host", "")
        if origin and origin not in {"http://" + host, "https://" + host}:
            raise ValueError("CROSS_ORIGIN_FORBIDDEN")

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/":
            payload = STATIC.read_bytes()
            self.send_response(200)
            self._headers("text/html; charset=utf-8", len(payload))
            self.end_headers()
            self.wfile.write(payload)
            return
        if self.path == "/api/evidence":
            self._json(200, _live_evidence(self.live_metadata) if self.live_service else public_evidence())
            return
        if self.path == "/api/historical":
            self._json(200, public_evidence())
            return
        self._json(404, {"error": "NOT_FOUND"})

    def do_POST(self) -> None:  # noqa: N802
        try:
            self._same_origin()
            value = self._body()
            if self.path == "/api/session":
                if self.live_service is None or value:
                    raise ValueError("LIVE_SESSION_UNAVAILABLE_OR_BODY_NOT_EMPTY")
                self._json(201, self.live_service.issue_session())
                return
            if self.path == "/api/live":
                if self.live_service is None:
                    raise ValueError("LIVE_SERVICE_UNAVAILABLE")
                result = self.live_service.dispatch(
                    value,
                    session_id=self.headers.get("X-DataSentinel-Session", ""),
                    session_token=self.headers.get("X-DataSentinel-Token", ""),
                )
                self._json(200, result)
                return
            if self.path == "/api/provision":
                if self.provisioner is None or set(value) != {"registration_id", "action_handle"}:
                    raise ValueError("SAFE_PROVISION_HANDLE_REQUIRED")
                result = self.provisioner(
                    str(value["registration_id"]), str(value["action_handle"]),
                )
                self._json(200, dict(result))
                return
            if self.path == "/api/select":
                if set(value) != {"registration_id"}:
                    raise ValueError("ONLY_REGISTRATION_ID_ACCEPTED")
                registration_id = str(value["registration_id"])
                evidence = public_evidence()
                registration = next(
                    (row for row in evidence["registrations"] if row["registration_id"] == registration_id), None,
                )
                if registration is None:
                    raise ValueError("REGISTRATION_NOT_ALLOWLISTED")
                connector_id = registration["connector"]["connector_id"]
                broker_registration_id = {
                    "PRC2-REG-SERVICE": "PRC2-REG-SERVICE-BROKER",
                    "PRC2-REG-EVENT": "PRC2-REG-EVENT-BROKER",
                }[registration_id]
                self._json(200, {
                    "registration": registration,
                    "worlds": [row for row in evidence["worlds"] if row["connector_id"] == connector_id],
                    "broker_results": [
                        row for row in evidence["broker_results"]
                        if row["registration_id"] == broker_registration_id
                    ],
                    "mode": "RECORDED_MEASURED_EVIDENCE_NOT_LIVE_RERUN",
                })
                return
            self._json(404, {"error": "NOT_FOUND"})
        except (ValueError, json.JSONDecodeError, LiveProductError) as exc:
            self._json(400, {"error": str(exc)})
        except Exception as exc:  # fail closed without traceback or secrets
            self._json(500, {"error": "TRUSTED_BOUNDARY_FAILURE:" + type(exc).__name__})

    def log_message(self, _format: str, *_args: Any) -> None:
        return


def create_server(
    host: str = "127.0.0.1", port: int = 0, *,
    live_service: UnifiedLiveProductService | None = None,
    provisioner: Callable[[str, str], Mapping[str, Any]] | None = None,
    live_metadata: Mapping[str, Any] | None = None,
) -> ThreadingHTTPServer:
    if host not in LOOPBACK_HOSTS:
        raise ValueError("LOOPBACK_ONLY")
    bound_handler = type("BoundDataSentinelHandler", (Handler,), {
        "live_service": live_service,
        "provisioner": staticmethod(provisioner) if provisioner is not None else None,
        "live_metadata": dict(live_metadata or {}),
    })
    return ThreadingHTTPServer((host, port), bound_handler)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=18091)
    args = parser.parse_args()
    server = create_server(args.host, args.port)
    print(json.dumps({"status": "ready", "url": f"http://{args.host}:{server.server_address[1]}"}), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
