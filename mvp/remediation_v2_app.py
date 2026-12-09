"""Local-only remediation v2 product shell over the canonical trusted broker.

The HTTP process intentionally has no database route, signing key, evaluator, or
private artefact access.  It accepts only registered handles and declarative
contract metadata; the broker remains the sole decision and execution authority.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import unquote, urlsplit
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parents[1]
STATIC_PATH = ROOT / "mvp" / "remediation_v2" / "index.html"
ONBOARDING_PATH = ROOT / "mvp" / "remediation_v2" / "public_onboarding_v1.json"
MAX_BODY_BYTES = 16_384
MAX_RESPONSE_BYTES = 1_048_576
MAX_STRING = 8_192
IDENTIFIER = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,62}$")
HANDLE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
IDEMPOTENCY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{15,127}$")
SQL_MARKERS = re.compile(r"(?:;|--|/\*|\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|GRANT|COPY)\b)", re.I)
DB_CREDENTIAL_ENV = {
    "DATABASE_URL", "PGHOST", "PGPORT", "PGUSER", "PGPASSWORD", "PGSERVICE",
    "DSN", "DS_DATABASE_DSN", "DS_BROKER_SIGNING_KEY", "DS_SIGNING_KEY",
}
FORBIDDEN_INPUT_KEYS = {
    "sql", "query", "statement", "dsn", "password", "credential", "token",
    "gold", "label", "private_world", "pristine", "correct_sql", "enable_n6",
}
FORBIDDEN_OUTPUT_FRAGMENTS = (
    "password", "credential", "dsn", "signing", "private", "gold", "pristine",
    "correct_sql", "expected_answer", "hidden_label", "hmac", "secret", "token",
)
ALLOWED_BROKER_TOP_LEVEL = {
    "run_id", "incident_id", "incident_handle", "scenario_handle", "engine_version",
    "snapshot_id", "verdict", "status", "detection", "contract", "metric", "lineage",
    "impact", "candidates", "ranking", "selected_candidate", "evidence",
    "supporting_evidence", "contradicting_evidence", "replay", "controls",
    "alternatives", "uncertainty", "budget", "cost", "receipts", "receipt_ids",
    "errors", "limitations", "p2", "n6", "executed_at_utc", "source_profile",
    "capability", "profile", "mappings", "incident", "registered_artifacts",
    "scenarios",
}


class ApiError(Exception):
    def __init__(self, status: int, code: str) -> None:
        super().__init__(code)
        self.status = status
        self.code = code


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _loopback_url(value: str) -> str:
    parsed = urlsplit(value)
    if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError("BROKER_MUST_BE_LOOPBACK_HTTP")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("BROKER_URL_MUST_NOT_CONTAIN_CREDENTIALS")
    return value.rstrip("/")


def detect_db_credentials(environment: dict[str, str] | None = None) -> list[str]:
    source = environment if environment is not None else os.environ
    return sorted(name for name in DB_CREDENTIAL_ENV if source.get(name))


@dataclass(frozen=True)
class AppConfig:
    broker_url: str
    store_path: Path
    host: str = "127.0.0.1"
    port: int = 18089
    broker_timeout_seconds: float = 20.0

    def __post_init__(self) -> None:
        object.__setattr__(self, "broker_url", _loopback_url(self.broker_url))
        if self.host not in {"127.0.0.1", "localhost", "::1"}:
            raise ValueError("PRODUCT_MUST_BIND_LOOPBACK")
        # Port zero is useful for isolated tests and asks the OS for an
        # ephemeral loopback port; it never broadens the bind interface.
        if not (0 <= self.port <= 65535):
            raise ValueError("INVALID_PORT")
        if not (0.5 <= self.broker_timeout_seconds <= 30.0):
            raise ValueError("INVALID_BROKER_TIMEOUT")

    @classmethod
    def from_env(cls) -> "AppConfig":
        return cls(
            broker_url=os.environ.get("DS_REMEDIATION_V2_BROKER_URL", "http://127.0.0.1:18189"),
            store_path=Path(os.environ.get(
                "DS_REMEDIATION_V2_STORE", str(ROOT / ".state" / "remediation_v2" / "product.sqlite3")
            )).resolve(),
            host=os.environ.get("DS_REMEDIATION_V2_HOST", "127.0.0.1"),
            port=int(os.environ.get("DS_REMEDIATION_V2_PORT", "18089")),
            broker_timeout_seconds=float(os.environ.get("DS_REMEDIATION_V2_BROKER_TIMEOUT", "20")),
        )


class ProductStore:
    """Durable session/result ledger. Raw bearer tokens are never persisted."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=5.0, isolation_level=None)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA busy_timeout=5000")
        return connection

    def initialize(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            db.executescript("""
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS sessions(
                    session_id TEXT PRIMARY KEY,
                    token_sha256 TEXT NOT NULL,
                    created_at_utc TEXT NOT NULL,
                    last_seen_at_utc TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS requests(
                    session_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    operation TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    state TEXT NOT NULL,
                    record_id TEXT,
                    created_at_utc TEXT NOT NULL,
                    updated_at_utc TEXT NOT NULL,
                    PRIMARY KEY(session_id,idempotency_key),
                    FOREIGN KEY(session_id) REFERENCES sessions(session_id)
                );
                CREATE TABLE IF NOT EXISTS results(
                    record_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    operation TEXT NOT NULL,
                    result_json TEXT NOT NULL,
                    result_sha256 TEXT NOT NULL,
                    created_at_utc TEXT NOT NULL,
                    FOREIGN KEY(session_id) REFERENCES sessions(session_id)
                );
                CREATE TABLE IF NOT EXISTS reviewer_notes(
                    note_id TEXT PRIMARY KEY,
                    record_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    note_text TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at_utc TEXT NOT NULL,
                    FOREIGN KEY(record_id) REFERENCES results(record_id),
                    FOREIGN KEY(session_id) REFERENCES sessions(session_id)
                );
            """)

    def ready(self) -> bool:
        try:
            with self.connect() as db:
                return db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        except sqlite3.Error:
            return False

    def create_session(self) -> tuple[str, str]:
        session_id = "RV2-S-" + secrets.token_hex(12).upper()
        token = secrets.token_urlsafe(32)
        now = utc_now()
        with self.connect() as db:
            db.execute(
                "INSERT INTO sessions VALUES(?,?,?,?)",
                (session_id, sha256(token.encode()).hexdigest(), now, now),
            )
        return session_id, token

    def authenticate(self, session_id: str, token: str) -> bool:
        if not HANDLE.fullmatch(session_id) or not token:
            return False
        with self.connect() as db:
            row = db.execute("SELECT token_sha256 FROM sessions WHERE session_id=?", (session_id,)).fetchone()
            valid = row is not None and hmac.compare_digest(row[0], sha256(token.encode()).hexdigest())
            if valid:
                db.execute("UPDATE sessions SET last_seen_at_utc=? WHERE session_id=?", (utc_now(), session_id))
            return valid

    def reserve(self, session_id: str, key: str, operation: str, payload_digest: str) -> tuple[str, str | None]:
        now = utc_now()
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT operation,payload_sha256,state,record_id FROM requests WHERE session_id=? AND idempotency_key=?",
                (session_id, key),
            ).fetchone()
            if row is not None:
                db.execute("COMMIT")
                if row["operation"] != operation or row["payload_sha256"] != payload_digest:
                    raise ApiError(409, "IDEMPOTENCY_KEY_PAYLOAD_CONFLICT")
                if row["state"] == "COMPLETE":
                    return "REPLAY", row["record_id"]
                raise ApiError(409, "REQUEST_ALREADY_IN_PROGRESS_OR_FAILED")
            db.execute(
                "INSERT INTO requests VALUES(?,?,?,?,?,?,?,?)",
                (session_id, key, operation, payload_digest, "IN_PROGRESS", None, now, now),
            )
            db.execute("COMMIT")
            return "NEW", None

    def fail(self, session_id: str, key: str) -> None:
        with self.connect() as db:
            db.execute(
                "UPDATE requests SET state='FAILED',updated_at_utc=? WHERE session_id=? AND idempotency_key=?",
                (utc_now(), session_id, key),
            )

    def complete(self, session_id: str, key: str, operation: str, value: dict[str, Any]) -> str:
        record_id = "RV2-R-" + secrets.token_hex(12).upper()
        encoded = canonical_json(value)
        now = utc_now()
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "INSERT INTO results VALUES(?,?,?,?,?,?)",
                (record_id, session_id, operation, encoded.decode("utf-8"), sha256(encoded).hexdigest(), now),
            )
            changed = db.execute(
                "UPDATE requests SET state='COMPLETE',record_id=?,updated_at_utc=? "
                "WHERE session_id=? AND idempotency_key=? AND state='IN_PROGRESS'",
                (record_id, now, session_id, key),
            ).rowcount
            if changed != 1:
                db.execute("ROLLBACK")
                raise ApiError(409, "REQUEST_RESERVATION_LOST")
            db.execute("COMMIT")
        return record_id

    def result(self, session_id: str, record_id: str) -> dict[str, Any] | None:
        with self.connect() as db:
            row = db.execute(
                "SELECT record_id,operation,result_json,result_sha256,created_at_utc FROM results "
                "WHERE session_id=? AND record_id=?", (session_id, record_id),
            ).fetchone()
        if row is None:
            return None
        return {
            "record_id": row["record_id"], "operation": row["operation"],
            "result": json.loads(row["result_json"]), "result_sha256": row["result_sha256"],
            "created_at_utc": row["created_at_utc"],
        }

    def history(self, session_id: str) -> list[dict[str, Any]]:
        with self.connect() as db:
            rows = db.execute(
                "SELECT record_id,operation,result_sha256,created_at_utc FROM results "
                "WHERE session_id=? ORDER BY created_at_utc DESC LIMIT 100", (session_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def add_note(self, session_id: str, record_id: str, note: str) -> dict[str, Any]:
        if self.result(session_id, record_id) is None:
            raise ApiError(404, "RESULT_NOT_FOUND")
        note_id, now = "RV2-N-" + secrets.token_hex(8).upper(), utc_now()
        with self.connect() as db:
            db.execute(
                "INSERT INTO reviewer_notes VALUES(?,?,?,?,?,?)",
                (note_id, record_id, session_id, note, "UNVERIFIED_PERSONAL_NOTE", now),
            )
        return {"note_id": note_id, "status": "UNVERIFIED_PERSONAL_NOTE", "created_at_utc": now}


class BrokerGateway:
    def __init__(self, base_url: str, timeout: float) -> None:
        self.base_url = _loopback_url(base_url)
        self.timeout = timeout

    def request(self, method: str, path: str, value: dict[str, Any] | None = None,
                idempotency_key: str | None = None) -> dict[str, Any]:
        body = canonical_json(value) if value is not None else None
        headers = {"Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        if idempotency_key:
            headers["Idempotency-Key"] = idempotency_key
        request = Request(self.base_url + path, data=body, headers=headers, method=method)
        try:
            with urlopen(request, timeout=self.timeout) as response:
                raw = response.read(MAX_RESPONSE_BYTES + 1)
                if len(raw) > MAX_RESPONSE_BYTES:
                    raise ApiError(502, "BROKER_RESPONSE_TOO_LARGE")
                parsed = json.loads(raw)
                if not isinstance(parsed, dict):
                    raise ApiError(502, "BROKER_RESPONSE_NOT_OBJECT")
                return parsed
        except HTTPError as exc:
            raise ApiError(503, f"BROKER_HTTP_{exc.code}") from None
        except (URLError, TimeoutError):
            raise ApiError(503, "BROKER_UNAVAILABLE") from None
        except json.JSONDecodeError:
            raise ApiError(502, "BROKER_RESPONSE_INVALID_JSON") from None

    def health(self) -> dict[str, Any]:
        return self.request("GET", "/health")

    def scenarios(self) -> dict[str, Any]:
        return self.request("GET", "/v1/scenarios")

    def diagnose(self, value: dict[str, Any], key: str) -> dict[str, Any]:
        return self.request("POST", "/v1/diagnose", value, key)

    def import_contract(self, value: dict[str, Any], key: str) -> dict[str, Any]:
        return self.request("POST", "/v1/onboarding/import", value, key)


def _forbidden_key(key: str) -> bool:
    lowered = key.lower()
    return any(fragment in lowered for fragment in FORBIDDEN_OUTPUT_FRAGMENTS)


def sanitize_broker_value(value: Any, depth: int = 0) -> Any:
    if depth > 8:
        raise ApiError(502, "BROKER_RESPONSE_TOO_DEEP")
    if isinstance(value, dict):
        clean: dict[str, Any] = {}
        for key, child in value.items():
            if not isinstance(key, str) or _forbidden_key(key):
                raise ApiError(502, "BROKER_RESPONSE_CONTAINS_FORBIDDEN_FIELD")
            clean[key] = sanitize_broker_value(child, depth + 1)
        return clean
    if isinstance(value, list):
        if len(value) > 500:
            raise ApiError(502, "BROKER_RESPONSE_LIST_TOO_LARGE")
        return [sanitize_broker_value(child, depth + 1) for child in value]
    if isinstance(value, str):
        if len(value) > MAX_STRING:
            raise ApiError(502, "BROKER_RESPONSE_STRING_TOO_LARGE")
        return value
    if value is None or isinstance(value, (bool, int, float)):
        return value
    raise ApiError(502, "BROKER_RESPONSE_INVALID_VALUE")


def sanitize_broker_result(value: dict[str, Any]) -> dict[str, Any]:
    if any(_forbidden_key(key) for key in value):
        raise ApiError(502, "BROKER_RESPONSE_CONTAINS_FORBIDDEN_FIELD")
    unknown = set(value) - ALLOWED_BROKER_TOP_LEVEL
    if unknown:
        raise ApiError(502, "BROKER_RESPONSE_UNKNOWN_TOP_LEVEL_FIELD")
    return sanitize_broker_value(value)


def validate_diagnose(value: Any) -> dict[str, str]:
    if not isinstance(value, dict) or set(value) != {"scenario_handle", "ranking_mode"}:
        raise ApiError(400, "DIAGNOSE_FIELDS_INVALID")
    if set(value) & FORBIDDEN_INPUT_KEYS:
        raise ApiError(400, "FORBIDDEN_REQUEST_FIELD")
    scenario, mode = value.get("scenario_handle"), value.get("ranking_mode")
    if not isinstance(scenario, str) or not HANDLE.fullmatch(scenario):
        raise ApiError(400, "SCENARIO_HANDLE_INVALID")
    if mode != "P0_DETERMINISTIC":
        raise ApiError(400, "RANKING_MODE_INVALID")
    return {"scenario_handle": scenario, "ranking_mode": mode}


def _safe_identifier(value: Any) -> str:
    if not isinstance(value, str) or not IDENTIFIER.fullmatch(value) or SQL_MARKERS.search(value):
        raise ApiError(400, "DECLARATIVE_IDENTIFIER_INVALID")
    return value


def validate_contract_import(value: Any) -> dict[str, Any]:
    required = {"dataset_id", "version", "source_kind", "schema_profile", "contract", "mappings"}
    if not isinstance(value, dict) or set(value) != required:
        raise ApiError(400, "CONTRACT_IMPORT_FIELDS_INVALID")
    if value["source_kind"] != "LOCAL_SYNTHETIC":
        raise ApiError(400, "ONLY_LOCAL_SYNTHETIC_ONBOARDING_ALLOWED")
    dataset_id, version = _safe_identifier(value["dataset_id"]), value["version"]
    if not isinstance(version, str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ApiError(400, "VERSION_INVALID")
    profile, contract, mappings = value["schema_profile"], value["contract"], value["mappings"]
    if not isinstance(profile, dict) or set(profile) != {"relations"}:
        raise ApiError(400, "SCHEMA_PROFILE_INVALID")
    relations = profile["relations"]
    if not isinstance(relations, list) or not (1 <= len(relations) <= 12):
        raise ApiError(400, "RELATIONS_INVALID")
    clean_relations = []
    relation_columns: dict[str, set[str]] = {}
    for row in relations:
        if not isinstance(row, dict) or set(row) != {"name", "columns", "key_columns"}:
            raise ApiError(400, "RELATION_FIELDS_INVALID")
        columns = row["columns"]
        if not isinstance(columns, list) or not (1 <= len(columns) <= 64):
            raise ApiError(400, "COLUMNS_INVALID")
        clean_columns = []
        for column in columns:
            if not isinstance(column, dict) or set(column) != {"name", "type", "nullable"}:
                raise ApiError(400, "COLUMN_FIELDS_INVALID")
            if column["type"] not in {"TEXT", "INTEGER", "NUMERIC", "DATE", "TIMESTAMPTZ", "BOOLEAN"}:
                raise ApiError(400, "COLUMN_TYPE_INVALID")
            if not isinstance(column["nullable"], bool):
                raise ApiError(400, "COLUMN_NULLABILITY_INVALID")
            clean_columns.append({"name": _safe_identifier(column["name"]), "type": column["type"], "nullable": column["nullable"]})
        keys = row["key_columns"]
        if not isinstance(keys, list) or not (1 <= len(keys) <= 6):
            raise ApiError(400, "KEY_COLUMNS_INVALID")
        relation_name = _safe_identifier(row["name"])
        column_names = [column["name"] for column in clean_columns]
        key_names = [_safe_identifier(item) for item in keys]
        if len(set(column_names)) != len(column_names) or not set(key_names).issubset(column_names):
            raise ApiError(400, "RELATION_KEY_OR_COLUMN_SET_INVALID")
        if relation_name in relation_columns:
            raise ApiError(400, "DUPLICATE_RELATION")
        relation_columns[relation_name] = set(column_names)
        clean_relations.append({"name": relation_name, "columns": clean_columns, "key_columns": key_names})
    contract_fields = {"contract_id", "pipeline", "metric_ids", "cohort_fields", "unit", "timezone", "allowlisted_artifact_ids"}
    if not isinstance(contract, dict) or set(contract) != contract_fields:
        raise ApiError(400, "CONTRACT_FIELDS_INVALID")
    if contract["timezone"] not in {"UTC", "Asia/Bangkok"}:
        raise ApiError(400, "TIMEZONE_INVALID")
    clean_contract: dict[str, Any] = {
        "contract_id": _safe_identifier(contract["contract_id"]),
        "pipeline": _safe_identifier(contract["pipeline"]),
        "unit": _safe_identifier(contract["unit"]), "timezone": contract["timezone"],
    }
    for field, maximum in (("metric_ids", 12), ("cohort_fields", 12), ("allowlisted_artifact_ids", 20)):
        items = contract[field]
        if not isinstance(items, list) or not (1 <= len(items) <= maximum):
            raise ApiError(400, f"{field.upper()}_INVALID")
        clean_contract[field] = [_safe_identifier(item) for item in items]
    if not isinstance(mappings, list) or not (1 <= len(mappings) <= 24):
        raise ApiError(400, "MAPPINGS_INVALID")
    clean_mappings = []
    roles: set[str] = set()
    for row in mappings:
        if not isinstance(row, dict) or set(row) != {"business_role", "relation", "key_columns"}:
            raise ApiError(400, "MAPPING_FIELDS_INVALID")
        relation = _safe_identifier(row["relation"])
        role = _safe_identifier(row["business_role"])
        keys = row["key_columns"]
        if not isinstance(keys, list) or not (1 <= len(keys) <= 6):
            raise ApiError(400, "MAPPING_KEY_COLUMNS_INVALID")
        key_names = [_safe_identifier(item) for item in keys]
        if relation not in relation_columns or not set(key_names).issubset(relation_columns[relation]):
            raise ApiError(400, "MAPPING_RELATION_OR_KEYS_INVALID")
        if role in roles:
            raise ApiError(400, "DUPLICATE_BUSINESS_ROLE")
        roles.add(role)
        clean_mappings.append({"business_role": role, "relation": relation, "key_columns": key_names})
    return {"dataset_id": dataset_id, "version": version, "source_kind": "LOCAL_SYNTHETIC",
            "schema_profile": {"relations": clean_relations}, "contract": clean_contract, "mappings": clean_mappings}


def build_handler(config: AppConfig, store: ProductStore, gateway: BrokerGateway) -> type[BaseHTTPRequestHandler]:
    index = STATIC_PATH.read_bytes()
    onboarding = json.loads(ONBOARDING_PATH.read_text(encoding="utf-8"))

    class Handler(BaseHTTPRequestHandler):
        server_version = "DataSentinelRemediationV2/1.0"

        def log_message(self, _format: str, *_args: Any) -> None:
            return

        def _headers(self, status: int, content_type: str, length: int, download: str | None = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(length))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'")
            if download:
                self.send_header("Content-Disposition", f'attachment; filename="{download}"')
            self.end_headers()

        def json_response(self, status: int, value: Any, download: str | None = None,
                          replay: bool = False) -> None:
            payload = json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
            if replay:
                self.send_header("X-Idempotent-Replay", "true")
            if download:
                self.send_header("Content-Disposition", f'attachment; filename="{download}"')
            self.end_headers()
            self.wfile.write(payload)

        def read_json(self) -> dict[str, Any]:
            if self.headers.get("Transfer-Encoding"):
                raise ApiError(400, "TRANSFER_ENCODING_NOT_ALLOWED")
            if self.headers.get_content_type() != "application/json":
                raise ApiError(415, "CONTENT_TYPE_MUST_BE_JSON")
            try:
                length = int(self.headers.get("Content-Length", "-1"))
            except ValueError:
                raise ApiError(400, "CONTENT_LENGTH_INVALID") from None
            if length < 2 or length > MAX_BODY_BYTES:
                raise ApiError(413 if length > MAX_BODY_BYTES else 400, "REQUEST_BODY_SIZE_INVALID")
            raw = self.rfile.read(length)
            try:
                value = json.loads(raw)
            except json.JSONDecodeError:
                raise ApiError(400, "INVALID_JSON") from None
            if not isinstance(value, dict):
                raise ApiError(400, "JSON_OBJECT_REQUIRED")
            return value

        def authenticate(self) -> str:
            session_id = self.headers.get("X-Session-ID", "")
            authorization = self.headers.get("Authorization", "")
            token = authorization[7:] if authorization.startswith("Bearer ") else ""
            if not store.authenticate(session_id, token):
                raise ApiError(401, "SESSION_AUTHENTICATION_FAILED")
            return session_id

        def idempotency_key(self) -> str:
            key = self.headers.get("Idempotency-Key", "")
            if not IDEMPOTENCY.fullmatch(key):
                raise ApiError(400, "IDEMPOTENCY_KEY_INVALID")
            return key

        def perform_idempotent(self, session_id: str, key: str, operation: str,
                               value: dict[str, Any], callback: Any) -> None:
            digest = sha256(canonical_json({"operation": operation, "value": value})).hexdigest()
            state, record_id = store.reserve(session_id, key, operation, digest)
            if state == "REPLAY":
                record = store.result(session_id, str(record_id))
                self.json_response(200, record, replay=True)
                return
            try:
                clean = sanitize_broker_result(callback(value, key))
                envelope = {
                    "status": "MEASURED_BROKER_RESPONSE",
                    "product_scope": "LOCAL_SYNTHETIC_DEVELOPMENT_NOT_CONFIRMATORY",
                    "verification_authority": "CANONICAL_BROKER_NOT_UI_OR_RANKER",
                    "p2_can_verify": False,
                    "n6_enabled": False,
                    "human_reviewer_count": 0,
                    "broker_result": clean,
                }
                record_id = store.complete(session_id, key, operation, envelope)
                self.json_response(200, store.result(session_id, record_id))
            except Exception:
                store.fail(session_id, key)
                raise

        def do_GET(self) -> None:
            try:
                path = urlsplit(self.path).path
                if path == "/":
                    self._headers(200, "text/html; charset=utf-8", len(index))
                    self.wfile.write(index)
                    return
                if path == "/api/health":
                    broker_ready, broker_status = False, "UNAVAILABLE"
                    try:
                        broker_health = gateway.health()
                        broker_ready = broker_health.get("ready") is True and broker_health.get("canonical_decision_authority") is True
                        broker_status = "READY" if broker_ready else "NOT_READY"
                    except ApiError as exc:
                        broker_status = exc.code
                    credentials = detect_db_credentials()
                    ready = store.ready() and broker_ready and not credentials
                    self.json_response(200 if ready else 503, {
                        "status": "READY" if ready else "NOT_READY",
                        "scope": "LOCAL_SYNTHETIC_DEVELOPMENT",
                        "broker": broker_status,
                        "store_ready": store.ready(),
                        "database_credentials_present_in_product": bool(credentials),
                        "credential_variable_names": credentials,
                        "arbitrary_sql_endpoint": False,
                        "p0_default": True,
                        "p2_mode": "DEVELOPMENT_RANKING_ONLY",
                        "n6_enabled": False,
                        "human_reviewer_count": 0,
                        "deployment": "LOCAL_ONLY_NOT_DEPLOYED",
                    })
                    return
                if path == "/api/onboarding/template":
                    self.json_response(200, onboarding)
                    return
                if path == "/api/scenarios":
                    self.authenticate()
                    self.json_response(200, sanitize_broker_result(gateway.scenarios()))
                    return
                if path == "/api/history":
                    session_id = self.authenticate()
                    self.json_response(200, {"results": store.history(session_id)})
                    return
                for prefix, export in (("/api/results/", False), ("/api/export/", True)):
                    if path.startswith(prefix):
                        session_id = self.authenticate()
                        record_id = unquote(path.removeprefix(prefix))
                        if not HANDLE.fullmatch(record_id):
                            raise ApiError(404, "RESULT_NOT_FOUND")
                        record = store.result(session_id, record_id)
                        if record is None:
                            raise ApiError(404, "RESULT_NOT_FOUND")
                        self.json_response(200, record, f"{record_id}-evidence.json" if export else None)
                        return
                raise ApiError(404, "NOT_FOUND")
            except ApiError as exc:
                self.json_response(exc.status, {"error": exc.code})

        def do_POST(self) -> None:
            try:
                path = urlsplit(self.path).path
                if path == "/api/session":
                    if self.read_json() != {}:
                        raise ApiError(400, "SESSION_BODY_MUST_BE_EMPTY_OBJECT")
                    session_id, token = store.create_session()
                    self.json_response(201, {"session_id": session_id, "token": token, "token_persisted_raw": False})
                    return
                session_id = self.authenticate()
                if path == "/api/diagnose":
                    key = self.idempotency_key()
                    value = validate_diagnose(self.read_json())
                    self.perform_idempotent(session_id, key, "DIAGNOSE", value, gateway.diagnose)
                    return
                if path == "/api/onboarding/import":
                    key = self.idempotency_key()
                    value = validate_contract_import(self.read_json())
                    self.perform_idempotent(session_id, key, "ONBOARDING_IMPORT", value, gateway.import_contract)
                    return
                if path.startswith("/api/results/") and path.endswith("/notes"):
                    record_id = unquote(path.removeprefix("/api/results/").removesuffix("/notes"))
                    value = self.read_json()
                    if set(value) != {"note"} or not isinstance(value["note"], str) or not (1 <= len(value["note"]) <= 2_000):
                        raise ApiError(400, "NOTE_INVALID")
                    self.json_response(201, store.add_note(session_id, record_id, value["note"]))
                    return
                raise ApiError(404, "NOT_FOUND")
            except ApiError as exc:
                self.json_response(exc.status, {"error": exc.code})

    return Handler


class LocalThreadingServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False


def create_server(config: AppConfig, gateway: BrokerGateway | None = None) -> ThreadingHTTPServer:
    store = ProductStore(config.store_path)
    store.initialize()
    actual_gateway = gateway or BrokerGateway(config.broker_url, config.broker_timeout_seconds)
    return LocalThreadingServer((config.host, config.port), build_handler(config, store, actual_gateway))


def main() -> int:
    config = AppConfig.from_env()
    credentials = detect_db_credentials()
    if credentials:
        raise SystemExit("REFUSING_PRODUCT_START_WITH_DB_CREDENTIAL_ENV:" + ",".join(credentials))
    server = create_server(config)
    try:
        server.serve_forever()
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
