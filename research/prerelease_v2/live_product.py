"""Append-only orchestration core for the unified live product.

This module owns workflow state and public-handle validation only.  PostgreSQL,
catalog attestation, candidate derivation, P0/BCRV diagnosis, and downstream
report execution remain trusted dependency-injected boundaries.  Public calls
can never provide SQL, credentials, reference answers, or snapshot claims.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import hmac
import json
from pathlib import Path
import re
import secrets
import sqlite3
import threading
from typing import Any, Callable, Mapping, Sequence


IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
ALLOWED_ACTIONS = {
    "REGISTER", "SCAN", "GENERATE_CANDIDATES", "DIAGNOSE", "MEASURE_IMPACT",
    "EXPORT_EVIDENCE",
}
ALLOWED_METHODS = {"P0", "P1", "P2"}
FORBIDDEN_PUBLIC_KEYS = {
    "sql", "query", "statement", "dsn", "password", "credential",
    "credential_ref", "connection_string", "secret", "signing_key", "gold",
    "gold_label", "private_label", "reference_sql", "correct_sql",
    "expected_verdict", "hidden_answer", "enable_n6",
}


class LiveProductError(ValueError):
    """A public request, state transition, or trusted boundary failed closed."""


@dataclass(frozen=True)
class LiveProductDependencies:
    """Trusted local boundaries; none is exposed as a public API argument."""

    register_catalog: Callable[[str], Mapping[str, Any]]
    scan: Callable[[Mapping[str, Any]], Mapping[str, Any]]
    reobserve: Callable[[Mapping[str, Any], Mapping[str, Any]], Mapping[str, Any]]
    generate_candidates: Callable[[Mapping[str, Any]], Sequence[Mapping[str, Any]]]
    broker_diagnose: Callable[
        [Mapping[str, Any], Sequence[Mapping[str, Any]], str], Mapping[str, Any]
    ]
    measure_impact: Callable[[Mapping[str, Any]], Mapping[str, Any]]


def _canonical(value: Any) -> str:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        default=str,
    )


def _plain_json(value: Any, error: str) -> Any:
    try:
        return json.loads(_canonical(value))
    except (TypeError, ValueError, json.JSONDecodeError) as exc:
        raise LiveProductError(error) from exc


def _digest(value: Any) -> str:
    return sha256(_canonical(value).encode("ascii")).hexdigest()


def _identifier(value: Any, field: str) -> str:
    if not isinstance(value, str) or not IDENTIFIER.fullmatch(value):
        raise LiveProductError(field + "_INVALID")
    return value


def _sha256(value: Any, field: str) -> str:
    if not isinstance(value, str) or not SHA256.fullmatch(value):
        raise LiveProductError(field + "_INVALID")
    return value


def _forbidden_paths(value: Any, prefix: str = "") -> list[str]:
    found: list[str] = []
    if isinstance(value, Mapping):
        for key, child in value.items():
            name = str(key).lower()
            path = f"{prefix}.{name}" if prefix else name
            if name in FORBIDDEN_PUBLIC_KEYS:
                found.append(path)
            found.extend(_forbidden_paths(child, path))
    elif isinstance(value, (list, tuple)):
        for index, child in enumerate(value):
            found.extend(_forbidden_paths(child, f"{prefix}[{index}]"))
    return found


class UnifiedLiveProductService:
    """Persisted, idempotent state machine for one local live product."""

    def __init__(
        self, state_path: str | Path, dependencies: LiveProductDependencies,
        *, session_ttl_seconds: int = 30 * 60,
    ) -> None:
        if session_ttl_seconds < 60:
            raise LiveProductError("SESSION_TTL_TOO_SHORT")
        self.path = Path(state_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.dependencies = dependencies
        self.session_ttl_seconds = session_ttl_seconds
        self.lock = threading.RLock()
        self._initialize()
        self._historical_records = self._load_all_incidents()
        self._live_incident_ids: set[str] = set()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path)
        connection.row_factory = sqlite3.Row
        return connection

    def _initialize(self) -> None:
        with self._connect() as connection:
            connection.executescript("""
                CREATE TABLE IF NOT EXISTS live_sessions_v1(
                    session_id TEXT PRIMARY KEY,
                    token_sha256 TEXT NOT NULL,
                    issued_at_utc TEXT NOT NULL,
                    expires_at_utc TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS live_registrations_v1(
                    registration_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    record_json TEXT NOT NULL,
                    created_at_utc TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS live_incidents_v1(
                    incident_id TEXT PRIMARY KEY,
                    registration_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    stage TEXT NOT NULL,
                    scan_json TEXT NOT NULL,
                    candidates_json TEXT,
                    diagnosis_json TEXT,
                    impact_json TEXT,
                    updated_at_utc TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS live_requests_v1(
                    request_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    state TEXT NOT NULL,
                    response_json TEXT,
                    created_at_utc TEXT NOT NULL,
                    completed_at_utc TEXT
                );
            """)

    @staticmethod
    def _now() -> datetime:
        return datetime.now(timezone.utc)

    def issue_session(self) -> dict[str, Any]:
        issued = self._now()
        expires = issued + timedelta(seconds=self.session_ttl_seconds)
        session_id = "DSLIVE-" + secrets.token_hex(16).upper()
        token = secrets.token_urlsafe(32)
        with self.lock, self._connect() as connection:
            connection.execute(
                "INSERT INTO live_sessions_v1 VALUES(?,?,?,?)",
                (
                    session_id, sha256(token.encode("ascii")).hexdigest(),
                    issued.isoformat(), expires.isoformat(),
                ),
            )
        return {
            "session_id": session_id,
            "session_token": token,
            "issued_at_utc": issued.isoformat(),
            "expires_at_utc": expires.isoformat(),
        }

    def _validate_session(self, session_id: str, token: str) -> None:
        _identifier(session_id, "SESSION_ID")
        if not isinstance(token, str) or not 32 <= len(token) <= 256:
            raise LiveProductError("SESSION_AUTHENTICATION_INVALID")
        with self._connect() as connection:
            row = connection.execute(
                "SELECT token_sha256,expires_at_utc FROM live_sessions_v1 WHERE session_id=?",
                (session_id,),
            ).fetchone()
        if row is None:
            raise LiveProductError("SESSION_AUTHENTICATION_INVALID")
        actual = sha256(token.encode("utf-8")).hexdigest()
        if not hmac.compare_digest(str(row["token_sha256"]), actual):
            raise LiveProductError("SESSION_AUTHENTICATION_INVALID")
        expires = datetime.fromisoformat(str(row["expires_at_utc"]))
        if expires.tzinfo is None or self._now() >= expires:
            raise LiveProductError("SESSION_EXPIRED")

    @staticmethod
    def _request_fields(action: str) -> set[str]:
        if action in {"REGISTER", "SCAN"}:
            return {"action", "request_id", "registration_id"}
        if action in {
            "GENERATE_CANDIDATES", "MEASURE_IMPACT", "EXPORT_EVIDENCE"
        }:
            return {"action", "request_id", "incident_id"}
        if action == "DIAGNOSE":
            return {"action", "request_id", "incident_id", "method"}
        raise LiveProductError("ACTION_NOT_AUTHORIZED")

    def _validate_request(self, value: Mapping[str, Any]) -> dict[str, str]:
        if not isinstance(value, Mapping):
            raise LiveProductError("REQUEST_OBJECT_REQUIRED")
        forbidden = _forbidden_paths(value)
        if forbidden:
            raise LiveProductError("FORBIDDEN_PUBLIC_FIELD:" + ",".join(sorted(forbidden)))
        action = str(value.get("action", "")).upper()
        if action not in ALLOWED_ACTIONS:
            raise LiveProductError("ACTION_NOT_AUTHORIZED")
        if set(value) != self._request_fields(action):
            raise LiveProductError("REQUEST_FIELDS_INVALID")
        normalized = {
            "action": action,
            "request_id": _identifier(value["request_id"], "REQUEST_ID"),
        }
        if "registration_id" in value:
            normalized["registration_id"] = _identifier(
                value["registration_id"], "REGISTRATION_ID",
            )
        if "incident_id" in value:
            normalized["incident_id"] = _identifier(value["incident_id"], "INCIDENT_ID")
        if "method" in value:
            method = str(value["method"]).upper()
            if method not in ALLOWED_METHODS:
                raise LiveProductError("METHOD_NOT_AUTHORIZED")
            normalized["method"] = method
        return normalized

    def dispatch(
        self, request: Mapping[str, Any], *, session_id: str, session_token: str,
    ) -> dict[str, Any]:
        """Execute one exact, authenticated public-handle request."""

        payload = self._validate_request(request)
        self._validate_session(session_id, session_token)
        payload_hash = _digest(payload)
        request_id = payload["request_id"]
        with self.lock:
            existing = self._request_row(request_id)
            if existing is not None:
                if existing["session_id"] != session_id:
                    raise LiveProductError("IDEMPOTENCY_SESSION_MISMATCH")
                if existing["payload_sha256"] != payload_hash:
                    raise LiveProductError("IDEMPOTENCY_CONFLICT")
                if existing["state"] != "COMPLETED":
                    raise LiveProductError("INDETERMINATE_PREVIOUS_ATTEMPT_FAIL_CLOSED")
                response = json.loads(str(existing["response_json"]))
                return {**response, "idempotent_replay": True}
            self._preflight(payload, session_id)
            created = self._now().isoformat()
            with self._connect() as connection:
                connection.execute(
                    "INSERT INTO live_requests_v1 VALUES(?,?,?,?,?,?,?)",
                    (request_id, session_id, payload_hash, "PENDING", None, created, None),
                )
            response = self._execute(payload, session_id)
            response = _plain_json(response, "RESPONSE_NOT_SERIALIZABLE")
            completed = self._now().isoformat()
            with self._connect() as connection:
                connection.execute(
                    "UPDATE live_requests_v1 SET state='COMPLETED',response_json=?,completed_at_utc=? WHERE request_id=? AND state='PENDING'",
                    (_canonical(response), completed, request_id),
                )
            return {**response, "idempotent_replay": False}

    def _request_row(self, request_id: str) -> sqlite3.Row | None:
        with self._connect() as connection:
            return connection.execute(
                "SELECT * FROM live_requests_v1 WHERE request_id=?", (request_id,),
            ).fetchone()

    def _registration_row(self, registration_id: str) -> sqlite3.Row | None:
        with self._connect() as connection:
            return connection.execute(
                "SELECT * FROM live_registrations_v1 WHERE registration_id=?",
                (registration_id,),
            ).fetchone()

    def _incident_row(self, incident_id: str) -> sqlite3.Row | None:
        with self._connect() as connection:
            return connection.execute(
                "SELECT * FROM live_incidents_v1 WHERE incident_id=?", (incident_id,),
            ).fetchone()

    @staticmethod
    def _owned(row: sqlite3.Row, session_id: str, kind: str) -> None:
        if row["session_id"] != session_id:
            raise LiveProductError("SESSION_" + kind + "_MISMATCH")

    def _preflight(self, payload: Mapping[str, str], session_id: str) -> None:
        action = payload["action"]
        if action == "REGISTER":
            row = self._registration_row(payload["registration_id"])
            if row is not None:
                self._owned(row, session_id, "REGISTRATION")
            return
        if action == "SCAN":
            row = self._registration_row(payload["registration_id"])
            if row is None:
                raise LiveProductError("REGISTRATION_NOT_FOUND")
            self._owned(row, session_id, "REGISTRATION")
            return
        incident = self._incident_row(payload["incident_id"])
        if incident is None:
            raise LiveProductError("INCIDENT_NOT_FOUND")
        self._owned(incident, session_id, "INCIDENT")
        stage = str(incident["stage"])
        required = {
            "GENERATE_CANDIDATES": {"SCANNED"},
            "DIAGNOSE": {"CANDIDATES_GENERATED"},
            "MEASURE_IMPACT": {"DIAGNOSED"},
            "EXPORT_EVIDENCE": {
                "SCANNED", "CANDIDATES_GENERATED", "DIAGNOSED",
                "IMPACT_COMPLETED", "STALE_INCIDENT_RESCAN_REQUIRED",
            },
        }[action]
        if stage not in required:
            raise LiveProductError(
                f"STAGE_ORDER_INVALID:{action}:REQUIRES:{','.join(sorted(required))}:ACTUAL:{stage}"
            )

    def _execute(self, payload: Mapping[str, str], session_id: str) -> dict[str, Any]:
        action = payload["action"]
        if action == "REGISTER":
            return self._register(payload["registration_id"], session_id)
        if action == "SCAN":
            return self._scan(payload["registration_id"], session_id)
        if action == "GENERATE_CANDIDATES":
            return self._candidates(payload["incident_id"])
        if action == "DIAGNOSE":
            return self._diagnose(payload["incident_id"], payload["method"])
        if action == "MEASURE_IMPACT":
            return self._impact(payload["incident_id"])
        return self._export(payload["incident_id"])

    @staticmethod
    def _validate_boundary_output(value: Any, label: str) -> Any:
        if not isinstance(value, (Mapping, list, tuple)):
            raise LiveProductError(label + "_OUTPUT_INVALID")
        forbidden = _forbidden_paths(value)
        if forbidden:
            raise LiveProductError(
                label + "_FORBIDDEN_FIELD:" + ",".join(sorted(forbidden))
            )
        return _plain_json(value, label + "_OUTPUT_NOT_SERIALIZABLE")

    def _register(self, registration_id: str, session_id: str) -> dict[str, Any]:
        existing = self._registration_row(registration_id)
        if existing is not None:
            record = json.loads(str(existing["record_json"]))
            return {"status": "ALREADY_REGISTERED", "registration": record}
        value = self._validate_boundary_output(
            self.dependencies.register_catalog(registration_id), "REGISTRATION",
        )
        required = {
            "registration_id", "connector_id", "registration_commitment_sha256",
            "catalog_commitment_sha256", "contract_commitment_sha256",
        }
        if not isinstance(value, Mapping) or not required <= set(value):
            raise LiveProductError("REGISTRATION_OUTPUT_FIELDS_INVALID")
        if value["registration_id"] != registration_id:
            raise LiveProductError("REGISTRATION_HANDLE_MISMATCH")
        _identifier(value["connector_id"], "CONNECTOR_ID")
        for field in (
            "registration_commitment_sha256", "catalog_commitment_sha256",
            "contract_commitment_sha256",
        ):
            _sha256(value[field], field.upper())
        compatibility = value.get("method_compatibility", {})
        if not isinstance(compatibility, Mapping) or set(compatibility) - {"P1", "P2"}:
            raise LiveProductError("METHOD_COMPATIBILITY_INVALID")
        for method, row in compatibility.items():
            if not isinstance(row, Mapping) or not isinstance(
                row.get("compatible"), bool
            ):
                raise LiveProductError("METHOD_COMPATIBILITY_INVALID:" + str(method))
        record = dict(value)
        with self._connect() as connection:
            connection.execute(
                "INSERT INTO live_registrations_v1 VALUES(?,?,?,?)",
                (registration_id, session_id, _canonical(record), self._now().isoformat()),
            )
        return {"status": "REGISTERED", "registration": record}

    def _registration(self, registration_id: str) -> dict[str, Any]:
        row = self._registration_row(registration_id)
        assert row is not None
        return json.loads(str(row["record_json"]))

    def _scan(self, registration_id: str, session_id: str) -> dict[str, Any]:
        registration = self._registration(registration_id)
        value = self._validate_boundary_output(
            self.dependencies.scan(registration), "SCAN",
        )
        required = {"snapshot_commitment_sha256", "observation_commitment_sha256"}
        if not isinstance(value, Mapping) or not required <= set(value):
            raise LiveProductError("SCAN_OUTPUT_FIELDS_INVALID")
        snapshot = _sha256(value["snapshot_commitment_sha256"], "SNAPSHOT_COMMITMENT")
        observation = _sha256(
            value["observation_commitment_sha256"], "OBSERVATION_COMMITMENT",
        )
        identity = {
            "registration_id": registration_id,
            "registration_commitment_sha256": registration[
                "registration_commitment_sha256"
            ],
            "snapshot_commitment_sha256": snapshot,
            "observation_commitment_sha256": observation,
        }
        token = _digest(identity).upper()
        incident_id = "DSLIVE-INC-" + token[:24]
        scan = {**dict(value), **identity, "incident_id": incident_id}
        existing = self._incident_row(incident_id)
        if existing is None:
            with self._connect() as connection:
                connection.execute(
                    "INSERT INTO live_incidents_v1 VALUES(?,?,?,?,?,?,?,?,?)",
                    (
                        incident_id, registration_id, session_id, "SCANNED",
                        _canonical(scan), None, None, None, self._now().isoformat(),
                    ),
                )
        else:
            self._owned(existing, session_id, "INCIDENT")
            current = self._incident_record(incident_id)
            self._live_incident_ids.add(incident_id)
            return {
                "status": "INCIDENT_ALREADY_EXISTS",
                "incident": current["scan"],
                "stage": current["stage"],
            }
        self._live_incident_ids.add(incident_id)
        return {"status": "SCANNED", "incident": scan, "stage": "SCANNED"}

    def _incident_record(self, incident_id: str) -> dict[str, Any]:
        row = self._incident_row(incident_id)
        assert row is not None
        return {
            "incident_id": incident_id,
            "registration_id": str(row["registration_id"]),
            "stage": str(row["stage"]),
            "scan": json.loads(str(row["scan_json"])),
            "candidates": None if row["candidates_json"] is None else json.loads(
                str(row["candidates_json"])
            ),
            "diagnosis": None if row["diagnosis_json"] is None else json.loads(
                str(row["diagnosis_json"])
            ),
            "impact": None if row["impact_json"] is None else json.loads(
                str(row["impact_json"])
            ),
            "updated_at_utc": str(row["updated_at_utc"]),
        }

    def _candidates(self, incident_id: str) -> dict[str, Any]:
        incident = self._incident_record(incident_id)
        candidates = self._validate_boundary_output(
            self.dependencies.generate_candidates(incident), "CANDIDATE",
        )
        if not isinstance(candidates, list) or any(
            not isinstance(row, Mapping) for row in candidates
        ):
            raise LiveProductError("CANDIDATE_OUTPUT_INVALID")
        candidate_ids = [str(row.get("candidate_id", "")) for row in candidates]
        if (
            any(not IDENTIFIER.fullmatch(item) for item in candidate_ids)
            or len(candidate_ids) != len(set(candidate_ids))
        ):
            raise LiveProductError("CANDIDATE_IDENTITY_INVALID")
        with self._connect() as connection:
            connection.execute(
                "UPDATE live_incidents_v1 SET stage='CANDIDATES_GENERATED',candidates_json=?,updated_at_utc=? WHERE incident_id=? AND stage='SCANNED'",
                (_canonical(candidates), self._now().isoformat(), incident_id),
            )
        self._live_incident_ids.add(incident_id)
        return {
            "status": "CANDIDATES_GENERATED", "incident_id": incident_id,
            "candidate_count": len(candidates), "candidates": candidates,
            "stage": "CANDIDATES_GENERATED",
        }

    @staticmethod
    def _method(
        registration: Mapping[str, Any], requested: str,
    ) -> dict[str, Any]:
        if requested == "P0":
            return {
                "requested_method": "P0", "effective_method": "P0",
                "fallback_reason": None, "ranker_can_set_verdict": False,
            }
        compatibility = registration.get("method_compatibility", {})
        row = compatibility.get(requested, {}) if isinstance(compatibility, Mapping) else {}
        if isinstance(row, Mapping) and row.get("compatible") is True:
            return {
                "requested_method": requested, "effective_method": requested,
                "fallback_reason": None,
                "model_sha256": row.get("model_sha256"),
                "ranker_can_set_verdict": False,
            }
        reason = row.get("reason") if isinstance(row, Mapping) else None
        return {
            "requested_method": requested, "effective_method": "P0",
            "fallback_reason": str(reason or "MODEL_INCOMPATIBLE_OR_NOT_AUTHORIZED"),
            "ranker_can_set_verdict": False,
        }

    def _diagnose(self, incident_id: str, requested_method: str) -> dict[str, Any]:
        incident = self._incident_record(incident_id)
        registration = self._registration(incident["registration_id"])
        reobserved = self._validate_boundary_output(
            self.dependencies.reobserve(registration, incident), "REOBSERVATION",
        )
        required = {"snapshot_commitment_sha256", "observation_commitment_sha256"}
        if not isinstance(reobserved, Mapping) or not required <= set(reobserved):
            raise LiveProductError("REOBSERVATION_OUTPUT_FIELDS_INVALID")
        snapshot = _sha256(
            reobserved["snapshot_commitment_sha256"], "SNAPSHOT_COMMITMENT",
        )
        observation = _sha256(
            reobserved["observation_commitment_sha256"], "OBSERVATION_COMMITMENT",
        )
        scan = incident["scan"]
        if (
            snapshot != scan["snapshot_commitment_sha256"]
            or observation != scan["observation_commitment_sha256"]
        ):
            with self._connect() as connection:
                connection.execute(
                    "UPDATE live_incidents_v1 SET stage='STALE_INCIDENT_RESCAN_REQUIRED',updated_at_utc=? WHERE incident_id=?",
                    (self._now().isoformat(), incident_id),
                )
            self._live_incident_ids.add(incident_id)
            return {
                "status": "STALE_INCIDENT_RESCAN_REQUIRED",
                "incident_id": incident_id,
                "fail_closed": True,
                "broker_called": False,
                "impact_called": False,
                "expected_commitments": {
                    "snapshot": scan["snapshot_commitment_sha256"],
                    "observation": scan["observation_commitment_sha256"],
                },
                "reobserved_commitments": {
                    "snapshot": snapshot, "observation": observation,
                },
                "stage": "STALE_INCIDENT_RESCAN_REQUIRED",
            }
        method = self._method(registration, requested_method)
        diagnosis = self._validate_boundary_output(
            self.dependencies.broker_diagnose(
                incident, incident["candidates"], method["effective_method"],
            ),
            "BROKER_DIAGNOSIS",
        )
        if not isinstance(diagnosis, Mapping):
            raise LiveProductError("BROKER_DIAGNOSIS_OUTPUT_INVALID")
        if diagnosis.get("ranker_can_set_verdict") not in {None, False}:
            raise LiveProductError("RANKER_VERIFICATION_AUTHORITY_FORBIDDEN")
        authority = diagnosis.get("verification_authority")
        if authority not in {None, "P0_BCRV_BROKER"}:
            raise LiveProductError("VERIFICATION_AUTHORITY_INVALID")
        value = {
            **dict(diagnosis),
            "incident_id": incident_id,
            "reobservation": dict(reobserved),
            "ranking": method,
            "verification_authority": "P0_BCRV_BROKER",
            "ranker_can_set_verdict": False,
            "n6_enabled": False,
        }
        with self._connect() as connection:
            connection.execute(
                "UPDATE live_incidents_v1 SET stage='DIAGNOSED',diagnosis_json=?,updated_at_utc=? WHERE incident_id=? AND stage='CANDIDATES_GENERATED'",
                (_canonical(value), self._now().isoformat(), incident_id),
            )
        self._live_incident_ids.add(incident_id)
        return {"status": "DIAGNOSED", "diagnosis": value, "stage": "DIAGNOSED"}

    def _impact(self, incident_id: str) -> dict[str, Any]:
        incident = self._incident_record(incident_id)
        # The impact boundary intentionally receives no diagnosis or verdict.
        impact_incident = {
            "incident_id": incident["incident_id"],
            "registration_id": incident["registration_id"],
            "scan": incident["scan"],
        }
        impact = self._validate_boundary_output(
            self.dependencies.measure_impact(impact_incident), "IMPACT",
        )
        if not isinstance(impact, Mapping):
            raise LiveProductError("IMPACT_OUTPUT_INVALID")
        value = {
            **dict(impact),
            "incident_id": incident_id,
            "verdict_used_as_impact_evidence": False,
            "impact_evidence_source": "REGISTERED_REPORT_QUERY_COMPARISON_ONLY",
            "n6_enabled": False,
        }
        with self._connect() as connection:
            connection.execute(
                "UPDATE live_incidents_v1 SET stage='IMPACT_COMPLETED',impact_json=?,updated_at_utc=? WHERE incident_id=? AND stage='DIAGNOSED'",
                (_canonical(value), self._now().isoformat(), incident_id),
            )
        self._live_incident_ids.add(incident_id)
        return {
            "status": "IMPACT_COMPLETED", "impact": value,
            "stage": "IMPACT_COMPLETED",
        }

    def _load_all_incidents(self) -> dict[str, dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT incident_id FROM live_incidents_v1 ORDER BY incident_id"
            ).fetchall()
        return {str(row["incident_id"]): self._incident_record(str(row["incident_id"])) for row in rows}

    def _export(self, incident_id: str) -> dict[str, Any]:
        current = self._incident_record(incident_id)
        historical = self._historical_records.get(incident_id)
        live = current if incident_id in self._live_incident_ids else None
        if historical is not None and live is not None:
            classification = "LIVE_WITH_HISTORICAL_REOPENED_BASE"
        elif historical is not None:
            classification = "HISTORICAL_RECORDED_EVIDENCE"
        else:
            classification = "LIVE_INVESTIGATION"
        return {
            "status": "EVIDENCE_EXPORTED",
            "incident_id": incident_id,
            "evidence_classification": classification,
            "live": live,
            "historical": historical,
            "n6_enabled": False,
            "n6_status": "OFF",
            "historical_is_not_live_execution": True,
        }
