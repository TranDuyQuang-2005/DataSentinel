"""Unit tests for the append-only unified live orchestration service."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

import pytest

from research.prerelease_v2.live_product import (
    LiveProductDependencies,
    LiveProductError,
    UnifiedLiveProductService,
)


@dataclass
class FakeBoundaries:
    calls: list[str] = field(default_factory=list)
    snapshot: str = "d" * 64
    observation: str = "e" * 64
    reobserved_snapshot: str = "d" * 64
    reobserved_observation: str = "e" * 64

    def register_catalog(self, registration_id: str) -> Mapping[str, Any]:
        self.calls.append("register")
        return {
            "registration_id": registration_id,
            "connector_id": "LIVE-CONNECTOR-1",
            "registration_commitment_sha256": "a" * 64,
            "catalog_commitment_sha256": "b" * 64,
            "contract_commitment_sha256": "c" * 64,
            "method_compatibility": {
                "P1": {"compatible": True, "model_sha256": "1" * 64},
                "P2": {
                    "compatible": False,
                    "reason": "FEATURE_SCHEMA_INCOMPATIBLE",
                },
            },
        }

    def scan(self, registration: Mapping[str, Any]) -> Mapping[str, Any]:
        self.calls.append("scan")
        assert registration["registration_id"] == "REG-1"
        return {
            "snapshot_commitment_sha256": self.snapshot,
            "observation_commitment_sha256": self.observation,
            "detection_state": "TARGET_DISCREPANT",
        }

    def reobserve(
        self, registration: Mapping[str, Any], incident: Mapping[str, Any]
    ) -> Mapping[str, Any]:
        self.calls.append("reobserve")
        assert registration["registration_id"] == incident["registration_id"]
        return {
            "snapshot_commitment_sha256": self.reobserved_snapshot,
            "observation_commitment_sha256": self.reobserved_observation,
        }

    def generate_candidates(
        self, incident: Mapping[str, Any]
    ) -> Sequence[Mapping[str, Any]]:
        self.calls.append("candidates")
        assert incident["stage"] == "SCANNED"
        return [{"candidate_id": "CAND-1", "family": "F03"}]

    def broker_diagnose(
        self,
        incident: Mapping[str, Any],
        candidates: Sequence[Mapping[str, Any]],
        effective_method: str,
    ) -> Mapping[str, Any]:
        self.calls.append("broker:" + effective_method)
        assert incident["stage"] == "CANDIDATES_GENERATED"
        assert [row["candidate_id"] for row in candidates] == ["CAND-1"]
        return {
            "verdict": "SUPPORTED_NOT_UNIQUE",
            "verification_authority": "P0_BCRV_BROKER",
            "ranker_can_set_verdict": False,
            "receipt_graph_commitment_sha256": "9" * 64,
        }

    def measure_impact(self, incident: Mapping[str, Any]) -> Mapping[str, Any]:
        self.calls.append("impact")
        assert set(incident) == {"incident_id", "registration_id", "scan"}
        assert "diagnosis" not in incident
        assert "verdict" not in incident
        return {
            "status": "MEASURED",
            "potential_report_count": 2,
            "measured_affected_count": 1,
            "measured_unaffected_count": 1,
            "not_measured_count": 0,
        }

    def dependencies(self) -> LiveProductDependencies:
        return LiveProductDependencies(
            register_catalog=self.register_catalog,
            scan=self.scan,
            reobserve=self.reobserve,
            generate_candidates=self.generate_candidates,
            broker_diagnose=self.broker_diagnose,
            measure_impact=self.measure_impact,
        )


def service(tmp_path: Path, fake: FakeBoundaries) -> UnifiedLiveProductService:
    return UnifiedLiveProductService(tmp_path / "live.sqlite3", fake.dependencies())


def auth(value: UnifiedLiveProductService) -> dict[str, str]:
    session = value.issue_session()
    return {
        "session_id": session["session_id"],
        "session_token": session["session_token"],
    }


def call(
    value: UnifiedLiveProductService,
    credentials: Mapping[str, str],
    request: Mapping[str, Any],
) -> dict[str, Any]:
    return value.dispatch(request, **credentials)


def register_and_scan(
    value: UnifiedLiveProductService, credentials: Mapping[str, str]
) -> str:
    call(
        value,
        credentials,
        {"action": "REGISTER", "request_id": "REQ-register", "registration_id": "REG-1"},
    )
    scanned = call(
        value,
        credentials,
        {"action": "SCAN", "request_id": "REQ-scan", "registration_id": "REG-1"},
    )
    return str(scanned["incident"]["incident_id"])


def test_public_input_rejects_extra_and_nested_forbidden_fields(tmp_path: Path) -> None:
    fake = FakeBoundaries()
    value = service(tmp_path, fake)
    credentials = auth(value)

    with pytest.raises(LiveProductError, match="FORBIDDEN_PUBLIC_FIELD:sql"):
        call(
            value,
            credentials,
            {
                "action": "REGISTER",
                "request_id": "REQ-unsafe-sql",
                "registration_id": "REG-1",
                "sql": "SELECT 1",
            },
        )
    with pytest.raises(LiveProductError, match="FORBIDDEN_PUBLIC_FIELD:options.dsn"):
        call(
            value,
            credentials,
            {
                "action": "REGISTER",
                "request_id": "REQ-unsafe-dsn",
                "registration_id": "REG-1",
                "options": {"dsn": "postgres://private"},
            },
        )
    with pytest.raises(LiveProductError, match="FORBIDDEN_PUBLIC_FIELD:answers.gold"):
        call(
            value,
            credentials,
            {
                "action": "REGISTER",
                "request_id": "REQ-unsafe-gold",
                "registration_id": "REG-1",
                "answers": {"gold": "F03"},
            },
        )
    with pytest.raises(LiveProductError, match="ACTION_NOT_AUTHORIZED"):
        call(
            value,
            credentials,
            {"action": "EXECUTE_SQL", "request_id": "REQ-action"},
        )
    assert fake.calls == []


def test_stage_order_and_full_workflow(tmp_path: Path) -> None:
    fake = FakeBoundaries()
    value = service(tmp_path, fake)
    credentials = auth(value)

    with pytest.raises(LiveProductError, match="REGISTRATION_NOT_FOUND"):
        call(
            value,
            credentials,
            {"action": "SCAN", "request_id": "REQ-early-scan", "registration_id": "REG-1"},
        )
    incident_id = register_and_scan(value, credentials)
    with pytest.raises(LiveProductError, match="STAGE_ORDER_INVALID:DIAGNOSE"):
        call(
            value,
            credentials,
            {
                "action": "DIAGNOSE",
                "request_id": "REQ-early-diagnose",
                "incident_id": incident_id,
                "method": "P0",
            },
        )
    with pytest.raises(LiveProductError, match="STAGE_ORDER_INVALID:MEASURE_IMPACT"):
        call(
            value,
            credentials,
            {"action": "MEASURE_IMPACT", "request_id": "REQ-early-impact", "incident_id": incident_id},
        )
    generated = call(
        value,
        credentials,
        {"action": "GENERATE_CANDIDATES", "request_id": "REQ-candidates", "incident_id": incident_id},
    )
    assert generated["candidate_count"] == 1
    diagnosed = call(
        value,
        credentials,
        {
            "action": "DIAGNOSE",
            "request_id": "REQ-diagnose",
            "incident_id": incident_id,
            "method": "P0",
        },
    )
    assert diagnosed["diagnosis"]["verification_authority"] == "P0_BCRV_BROKER"
    measured = call(
        value,
        credentials,
        {"action": "MEASURE_IMPACT", "request_id": "REQ-impact", "incident_id": incident_id},
    )
    assert measured["impact"]["verdict_used_as_impact_evidence"] is False
    exported = call(
        value,
        credentials,
        {"action": "EXPORT_EVIDENCE", "request_id": "REQ-export", "incident_id": incident_id},
    )
    assert exported["evidence_classification"] == "LIVE_INVESTIGATION"
    assert exported["live"]["stage"] == "IMPACT_COMPLETED"
    assert exported["historical"] is None
    assert exported["n6_status"] == "OFF"
    assert fake.calls == [
        "register", "scan", "candidates", "reobserve", "broker:P0", "impact"
    ]


def test_duplicate_request_id_is_idempotent_and_conflict_fails(tmp_path: Path) -> None:
    fake = FakeBoundaries()
    value = service(tmp_path, fake)
    credentials = auth(value)
    call(
        value,
        credentials,
        {"action": "REGISTER", "request_id": "REQ-register", "registration_id": "REG-1"},
    )
    request = {"action": "SCAN", "request_id": "REQ-scan-once", "registration_id": "REG-1"}
    first = call(value, credentials, request)
    replay = call(value, credentials, request)
    assert first["idempotent_replay"] is False
    assert replay["idempotent_replay"] is True
    assert replay["incident"] == first["incident"]
    assert fake.calls.count("scan") == 1

    with pytest.raises(LiveProductError, match="IDEMPOTENCY_CONFLICT"):
        call(
            value,
            credentials,
            {"action": "SCAN", "request_id": "REQ-scan-once", "registration_id": "REG-2"},
        )


def test_session_and_idempotency_session_mismatch(tmp_path: Path) -> None:
    fake = FakeBoundaries()
    value = service(tmp_path, fake)
    owner = auth(value)
    other = auth(value)
    incident_id = register_and_scan(value, owner)

    with pytest.raises(LiveProductError, match="SESSION_INCIDENT_MISMATCH"):
        call(
            value,
            other,
            {"action": "GENERATE_CANDIDATES", "request_id": "REQ-other", "incident_id": incident_id},
        )
    request = {
        "action": "GENERATE_CANDIDATES",
        "request_id": "REQ-owner-candidates",
        "incident_id": incident_id,
    }
    call(value, owner, request)
    with pytest.raises(LiveProductError, match="IDEMPOTENCY_SESSION_MISMATCH"):
        call(value, other, request)


def test_restart_reopens_historical_state_and_can_continue(tmp_path: Path) -> None:
    fake = FakeBoundaries()
    state_path = tmp_path / "restart.sqlite3"
    first = UnifiedLiveProductService(state_path, fake.dependencies())
    credentials = auth(first)
    incident_id = register_and_scan(first, credentials)

    restarted = UnifiedLiveProductService(state_path, fake.dependencies())
    historical = call(
        restarted,
        credentials,
        {"action": "EXPORT_EVIDENCE", "request_id": "REQ-export-history", "incident_id": incident_id},
    )
    assert historical["evidence_classification"] == "HISTORICAL_RECORDED_EVIDENCE"
    assert historical["live"] is None
    assert historical["historical"]["stage"] == "SCANNED"

    call(
        restarted,
        credentials,
        {"action": "GENERATE_CANDIDATES", "request_id": "REQ-restart-candidates", "incident_id": incident_id},
    )
    reopened = call(
        restarted,
        credentials,
        {"action": "EXPORT_EVIDENCE", "request_id": "REQ-export-reopened", "incident_id": incident_id},
    )
    assert reopened["evidence_classification"] == "LIVE_WITH_HISTORICAL_REOPENED_BASE"
    assert reopened["historical"]["stage"] == "SCANNED"
    assert reopened["live"]["stage"] == "CANDIDATES_GENERATED"


def test_snapshot_mismatch_fails_closed_before_broker_and_impact(tmp_path: Path) -> None:
    fake = FakeBoundaries()
    value = service(tmp_path, fake)
    credentials = auth(value)
    incident_id = register_and_scan(value, credentials)
    call(
        value,
        credentials,
        {"action": "GENERATE_CANDIDATES", "request_id": "REQ-candidates", "incident_id": incident_id},
    )
    fake.reobserved_snapshot = "f" * 64
    result = call(
        value,
        credentials,
        {
            "action": "DIAGNOSE",
            "request_id": "REQ-stale",
            "incident_id": incident_id,
            "method": "P1",
        },
    )
    assert result["status"] == "STALE_INCIDENT_RESCAN_REQUIRED"
    assert result["fail_closed"] is True
    assert result["broker_called"] is False
    assert not any(item.startswith("broker:") for item in fake.calls)
    with pytest.raises(LiveProductError, match="STAGE_ORDER_INVALID:MEASURE_IMPACT"):
        call(
            value,
            credentials,
            {"action": "MEASURE_IMPACT", "request_id": "REQ-stale-impact", "incident_id": incident_id},
        )


def test_incompatible_p2_explicitly_falls_back_to_p0(tmp_path: Path) -> None:
    fake = FakeBoundaries()
    value = service(tmp_path, fake)
    credentials = auth(value)
    incident_id = register_and_scan(value, credentials)
    call(
        value,
        credentials,
        {"action": "GENERATE_CANDIDATES", "request_id": "REQ-candidates", "incident_id": incident_id},
    )
    result = call(
        value,
        credentials,
        {
            "action": "DIAGNOSE",
            "request_id": "REQ-p2",
            "incident_id": incident_id,
            "method": "P2",
        },
    )
    ranking = result["diagnosis"]["ranking"]
    assert ranking == {
        "requested_method": "P2",
        "effective_method": "P0",
        "fallback_reason": "FEATURE_SCHEMA_INCOMPATIBLE",
        "ranker_can_set_verdict": False,
    }
    assert result["diagnosis"]["verification_authority"] == "P0_BCRV_BROKER"
    assert result["diagnosis"]["n6_enabled"] is False
    assert fake.calls[-1] == "broker:P0"
