"""Local-only full-scope development product service helpers."""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

import joblib

from research.full_scope_v1.runtime import diagnose as runtime_diagnose


FORBIDDEN_INPUT_KEYS = {"sql", "query", "dsn", "password", "credential", "private_label", "gold", "oracle"}


def load(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def select_scenarios(public: Mapping[str, Any]) -> list[dict[str, Any]]:
    selected: dict[str, Mapping[str, Any]] = {}
    for incident in public["incidents"]:
        mechanisms = {row["mechanism"] for row in incident["candidates"] if int(row["technical_score"]) >= 85}
        if "JOIN_INTERACTION_FANOUT" in mechanisms and "F03_SUPPORTED" not in selected:
            selected["F03_SUPPORTED"] = incident
        if mechanisms & {"DUPLICATE_EVENT_KEY_MULTIPLICITY", "MISSING_EXPECTED_EVENT_KEY", "FILTER_SCOPE_MISMATCH", "GRAIN_MISMATCH"} and "NON_F03_DIAGNOSIS" not in selected:
            selected["NON_F03_DIAGNOSIS"] = incident
        evidence = incident.get("authorized_event_evidence", {})
        if evidence.get("status") == "INCOMPLETE" and "AMBIGUOUS_UNSUPPORTED" not in selected:
            selected["AMBIGUOUS_UNSUPPORTED"] = incident
    labels = {
        "F03_SUPPORTED": "F03: fan-out có operator rõ",
        "NON_F03_DIAGNOSIS": "Ngoài F03: chẩn đoán từ evidence/operator",
        "AMBIGUOUS_UNSUPPORTED": "Mơ hồ/thiếu evidence: giữ abstention",
    }
    return [{
        "scenario_id": key, "title": labels[key],
        "incident_handle": selected[key]["incident_handle"],
        "pipeline": selected[key]["contract"]["pipeline"],
        "evidence_status": selected[key]["authorized_event_evidence"].get("status"),
    } for key in ("F03_SUPPORTED", "NON_F03_DIAGNOSIS", "AMBIGUOUS_UNSUPPORTED") if key in selected]


class FullScopeApp:
    def __init__(self, root: Path, state_dir: Path):
        self.root = root
        self.state_dir = state_dir
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.public = load(root / "data/derived/full_scope_v1/public_incidents.json")
        self.incidents = {row["incident_handle"]: row for row in self.public["incidents"]}
        self.scenarios = select_scenarios(self.public)
        self.scenario_by_id = {row["scenario_id"]: row for row in self.scenarios}
        training = load(root / "runs/20261204_full_scope_v1_01/model_training.json")
        self.model = joblib.load(root / training["selected_model_path"])
        self.model_meta = training
        self.key = (root / ".secrets/batch11_broker_signing_key.txt").read_text(encoding="utf-8").strip().encode()
        self.sessions_path = self.state_dir / "sessions.json"
        self.ledger_path = self.state_dir / "diagnosis_ledger.json"
        if not self.sessions_path.exists():
            self._write(self.sessions_path, {"sessions": {}})
        if not self.ledger_path.exists():
            self._write(self.ledger_path, {"records": []})

    @staticmethod
    def _write(path: Path, value: Any) -> None:
        path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    def create_session(self) -> dict[str, str]:
        session_id = "FS-SESSION-" + secrets.token_hex(12).upper()
        token = hmac.new(self.key, session_id.encode(), hashlib.sha256).hexdigest()
        sessions = load(self.sessions_path)
        sessions["sessions"][session_id] = {"token_sha256": hashlib.sha256(token.encode()).hexdigest(), "active": True}
        self._write(self.sessions_path, sessions)
        return {"session_id": session_id, "token": token}

    def authorize(self, session_id: str, token: str) -> bool:
        row = load(self.sessions_path)["sessions"].get(session_id)
        return bool(row and row["active"] and hmac.compare_digest(row["token_sha256"], hashlib.sha256(token.encode()).hexdigest()))

    def diagnose(self, payload: Mapping[str, Any], session_id: str, token: str) -> dict[str, Any]:
        if FORBIDDEN_INPUT_KEYS.intersection(payload):
            raise ValueError("PRODUCT_ARBITRARY_SQL_CREDENTIAL_OR_ORACLE_FORBIDDEN")
        if set(payload) - {"scenario_id", "enable_n6_development"}:
            raise ValueError("PRODUCT_INPUT_SCHEMA_INVALID")
        if not self.authorize(session_id, token):
            raise PermissionError("SESSION_UNAUTHORIZED")
        scenario = self.scenario_by_id.get(str(payload.get("scenario_id", "")))
        if scenario is None:
            raise ValueError("SCENARIO_NOT_REGISTERED")
        incident = self.incidents[scenario["incident_handle"]]
        diagnosis = runtime_diagnose(incident)
        model_rows = [{
            "group_key": incident["incident_handle"], "candidate_id": candidate["candidate_id"],
            "features": incident["candidate_features"][candidate["candidate_id"]],
        } for candidate in incident["candidates"]]
        model_scores = sorted(self.model.score(model_rows), key=lambda row: (-row["ranking_score"], row["candidate_id"]))
        ambiguous = scenario["scenario_id"] == "AMBIGUOUS_UNSUPPORTED"
        result = {
            "schema_version": "full-scope-local-product-1.0.0",
            "scope": "LOCAL_DEVELOPMENT_ONLY_NOT_DEPLOYED",
            "scenario": scenario,
            "runtime_verdict": "ABSTAIN_INSUFFICIENT_EVIDENCE" if ambiguous else diagnosis["verdict"],
            "uncertainty_visible": True,
            "selected_candidate": None if ambiguous else diagnosis["selected_candidate"],
            "p2_selected_candidate_id": None if ambiguous else model_scores[0]["candidate_id"],
            "model_status": self.model_meta["g_ml_model"],
            "n3_live_verification": "NOT_RUN_IN_PRODUCT_DEMO",
            "n6": {
                "enabled": bool(payload.get("enable_n6_development", False)),
                "scope": "DEVELOPMENT_ONLY_NOT_P3",
                "benefit_claim": "NOT_ESTABLISHED",
            },
            "receipt_and_cost_provenance": "runs/20261204_full_scope_v1_01/prediction_receipts.json",
            "created_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "session_id": session_id,
        }
        ledger = load(self.ledger_path)
        result["record_id"] = "FS-REC-" + hashlib.sha256(json.dumps(result, sort_keys=True).encode()).hexdigest()[:20].upper()
        ledger["records"].append(result)
        self._write(self.ledger_path, ledger)
        return result

    def export(self, session_id: str, token: str) -> dict[str, Any]:
        if not self.authorize(session_id, token):
            raise PermissionError("SESSION_UNAUTHORIZED")
        records = [row for row in load(self.ledger_path)["records"] if row["session_id"] == session_id]
        return {"schema_version": "full-scope-local-export-1.0.0", "session_id": session_id, "records": records}
