from __future__ import annotations

import sqlite3
import threading

import pytest

from mvp.independent_engine_v1_server import HTML, SessionManager, Store, _forbidden_paths


def test_vietnamese_ui_is_utf8_source_text() -> None:
    for token in (
        "Chẩn đoán", "P0/BCRV", "P2 development", "N6 tắt", "Đang chạy PostgreSQL",
        "KPI kỳ vọng và quan sát", "Trace PostgreSQL và receipt graph",
        "Impact có bằng chứng", "@media(max-width:760px)",
    ):
        assert token in HTML
    assert "showCase().then(()=>{if(lastCase&&lastCase.incident_id===$('incident').value)" in HTML
    assert "Tráº" not in HTML
    assert "Ä" not in HTML


def test_forbidden_paths_are_recursive() -> None:
    payload = {"safe": [{"reference_sql": "SELECT 1"}], "nested": {"password": "x"}}
    assert _forbidden_paths(payload) == ["safe[0].reference_sql", "nested.password"]


def test_server_issued_session_token_is_bound_and_expiring(tmp_path) -> None:
    manager = SessionManager(tmp_path / "sessions.sqlite3", ttl_seconds=60)
    issued = manager.issue()
    manager.validate(issued["session_id"], issued["session_token"])
    with pytest.raises(ValueError, match="SESSION_AUTHENTICATION_INVALID"):
        manager.validate(issued["session_id"], issued["session_token"] + "wrong")
    with sqlite3.connect(tmp_path / "sessions.sqlite3") as connection:
        connection.execute(
            "UPDATE product_sessions_v1 SET expires_at_utc=? WHERE session_id=?",
            ("2000-01-01T00:00:00+00:00", issued["session_id"]),
        )
    with pytest.raises(ValueError, match="SESSION_EXPIRED"):
        manager.validate(issued["session_id"], issued["session_token"])


def test_store_enforces_idempotency_and_payload_binding(tmp_path) -> None:
    store = Store(tmp_path / "store.sqlite3", b"i" * 32)
    calls = 0

    def run() -> dict[str, int]:
        nonlocal calls
        calls += 1
        return {"value": calls}

    first, first_replay = store.run_once("request-1", {"incident_id": "i"}, run)
    second, second_replay = store.run_once("request-1", {"incident_id": "i"}, run)
    assert first == second == {"value": 1}
    assert first_replay is False
    assert second_replay is True
    assert calls == 1
    with pytest.raises(ValueError, match="IDEMPOTENCY_CONFLICT"):
        store.run_once("request-1", {"incident_id": "different"}, run)


def test_store_binds_session_incident_snapshot_contract_and_plan(tmp_path) -> None:
    store = Store(tmp_path / "store.sqlite3", b"i" * 32)
    binding = {
        "request_id": "request-1", "session_id": "session-1",
        "incident_id": "incident-1", "snapshot_id": "snapshot-1",
        "contract_version": "contract-1", "plan_version": "plan-1",
    }
    response = {
        "value": 1, "trace": [{"receipt_id": "receipt-1"}],
        "receipt_issuer_identity": "BROKER",
    }
    assert store.run_once(
        "request-1", {"incident_id": "incident-1"}, lambda: response, binding=binding
    ) == (response, False)
    assert store.run_once(
        "request-1", {"incident_id": "incident-1"}, lambda: {"value": 2}, binding=binding
    ) == (response, True)
    wrong = {**binding, "session_id": "session-2"}
    with pytest.raises(ValueError, match="DURABLE_BINDING_CONFLICT:SESSION_ID"):
        store.run_once(
            "request-1", {"incident_id": "incident-1"}, lambda: response, binding=wrong
        )


def test_store_restart_recovery_is_historical_and_integrity_checked(tmp_path) -> None:
    path = tmp_path / "store.sqlite3"
    binding = {
        "request_id": "request-1", "session_id": "session-1",
        "incident_id": "incident-1", "snapshot_id": "snapshot-1",
        "contract_version": "contract-1", "plan_version": "plan-1",
    }
    response = {
        "verdict": "ABSTAIN", "trace": [{"receipt_id": "receipt-1"}],
        "receipt_issuer_identity": "BROKER",
    }
    Store(path, b"i" * 32).run_once(
        "request-1", {"incident_id": "incident-1"}, lambda: response, binding=binding
    )
    recovered = Store(path, b"i" * 32).get("incident-1", session_id="session-1")
    assert recovered is not None
    assert recovered["durable_state"] == "HISTORICAL_INTEGRITY_VERIFIED"
    assert recovered["snapshot_id"] == "snapshot-1"
    assert Store(path, b"i" * 32).get("incident-1", session_id="session-2") is None

    with sqlite3.connect(path) as connection:
        connection.execute(
            "UPDATE durable_results_v2 SET response_json=? WHERE request_id=?",
            ('{"verdict":"VERIFIED_IN_SCOPE"}', "request-1"),
        )
    with pytest.raises(ValueError, match="DURABLE_RECORD_INTEGRITY_INVALID"):
        Store(path, b"i" * 32).get("incident-1", session_id="session-1")


def test_store_interrupted_attempt_fails_closed_after_restart(tmp_path) -> None:
    path = tmp_path / "store.sqlite3"
    binding = {
        "request_id": "request-1", "session_id": "session-1",
        "incident_id": "incident-1", "snapshot_id": "snapshot-1",
        "contract_version": "contract-1", "plan_version": "plan-1",
    }
    calls = 0

    def interrupted() -> dict[str, object]:
        nonlocal calls
        calls += 1
        raise RuntimeError("simulated-crash-after-boundary-start")

    with pytest.raises(RuntimeError, match="simulated-crash"):
        Store(path, b"i" * 32).run_once(
            "request-1", {"incident_id": "incident-1"}, interrupted, binding=binding
        )
    with pytest.raises(ValueError, match="INDETERMINATE_PREVIOUS_ATTEMPT_FAIL_CLOSED"):
        Store(path, b"i" * 32).run_once(
            "request-1", {"incident_id": "incident-1"}, interrupted, binding=binding
        )
    assert calls == 1


def test_store_concurrent_duplicate_does_not_cross_boundary_twice(tmp_path) -> None:
    store = Store(tmp_path / "store.sqlite3", b"i" * 32)
    binding = {
        "request_id": "request-1", "session_id": "session-1",
        "incident_id": "incident-1", "snapshot_id": "snapshot-1",
        "contract_version": "contract-1", "plan_version": "plan-1",
    }
    entered = threading.Event()
    release = threading.Event()
    calls = 0
    completed: list[tuple[dict[str, object], bool]] = []

    def delayed() -> dict[str, object]:
        nonlocal calls
        calls += 1
        entered.set()
        assert release.wait(timeout=5)
        return {"verdict": "ABSTAIN", "trace": []}

    worker = threading.Thread(target=lambda: completed.append(store.run_once(
        "request-1", {"incident_id": "incident-1"}, delayed, binding=binding
    )))
    worker.start()
    assert entered.wait(timeout=5)
    with pytest.raises(ValueError, match="INDETERMINATE_PREVIOUS_ATTEMPT_FAIL_CLOSED"):
        store.run_once(
            "request-1", {"incident_id": "incident-1"}, delayed, binding=binding
        )
    release.set()
    worker.join(timeout=5)
    assert not worker.is_alive()
    assert calls == 1
    assert completed == [({"verdict": "ABSTAIN", "trace": []}, False)]


def test_store_pending_attempt_tampering_is_rejected(tmp_path) -> None:
    path = tmp_path / "store.sqlite3"
    binding = {
        "request_id": "request-1", "session_id": "session-1",
        "incident_id": "incident-1", "snapshot_id": "snapshot-1",
        "contract_version": "contract-1", "plan_version": "plan-1",
    }
    with pytest.raises(RuntimeError):
        Store(path, b"i" * 32).run_once(
            "request-1", {"incident_id": "incident-1"},
            lambda: (_ for _ in ()).throw(RuntimeError("interrupted")), binding=binding,
        )
    with sqlite3.connect(path) as connection:
        connection.execute(
            "UPDATE durable_attempts_v3 SET snapshot_id=? WHERE request_id=?",
            ("snapshot-tampered", "request-1"),
        )
    with pytest.raises(ValueError, match="DURABLE_ATTEMPT_INTEGRITY_INVALID"):
        Store(path, b"i" * 32).run_once(
            "request-1", {"incident_id": "incident-1"}, lambda: {}, binding=binding
        )


def test_ui_declares_generation_tokens_and_not_measured_impact() -> None:
    for token in (
        "viewGeneration", "activeController", "STALE_REPLAY_BINDING",
        "SESSION_NOT_READY", "X-DataSentinel-Token", "NOT_MEASURED",
        "Không suy verdict thành downstream/financial impact",
    ):
        assert token in HTML
