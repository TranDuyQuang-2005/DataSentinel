"""A31/A37 durable session ledger unit regressions."""
from __future__ import annotations

import sqlite3

import pytest

from research.bcrv_v4.session import DurableSessionStore, SessionError


def test_session_token_scope_budget_and_restart_persistence(tmp_path):
    path = tmp_path / "ledger.sqlite3"
    first = DurableSessionStore(path)
    token, context = first.create("INC-A", 10, 60_000)
    assert first.authenticate(token, "INC-A").session_id == context.session_id
    with pytest.raises(SessionError, match="SESSION_INCIDENT_SCOPE_MISMATCH"):
        first.authenticate(token, "INC-B")
    assert first.reserve(context.session_id, 4).sql_used == 4

    restarted = DurableSessionStore(path)
    assert restarted.authenticate(token, "INC-A").sql_used == 4
    assert restarted.reserve(context.session_id, 6).sql_used == 10
    with pytest.raises(SessionError, match="SESSION_SQL_BUDGET_EXHAUSTED"):
        restarted.reserve(context.session_id, 1)


def test_idempotent_response_and_receipt_survive_restart(tmp_path):
    path = tmp_path / "ledger.sqlite3"
    store = DurableSessionStore(path)
    _, context = store.create("INC-A", 10, 60_000)
    response = {"status": "ok", "cost": {"sql": 4}}
    digest = store.request_sha256(context.session_id, "INC-A", "OBSERVE", "DETECTION_ONLY", "PLAN-A")
    store.store_response(context.session_id, "REQ-1", "OBSERVE", digest, response)
    store.store_receipt(context.session_id, "RCPT-1", {"receipt_id": "RCPT-1", "value": 2})

    restarted = DurableSessionStore(path)
    assert restarted.cached_response(context.session_id, "REQ-1", "OBSERVE", digest) == response
    assert restarted.receipt(context.session_id, "RCPT-1") == {"receipt_id": "RCPT-1", "value": 2}
    with pytest.raises(SessionError, match="IDEMPOTENCY_KEY_OPERATION_MISMATCH"):
        restarted.cached_response(context.session_id, "REQ-1", "EXECUTE", digest)


def test_expired_token_and_wall_budget_fail_closed(tmp_path):
    store = DurableSessionStore(tmp_path / "ledger.sqlite3")
    token, _ = store.create("INC-TOKEN", 10, 1000, token_ttl_seconds=-1)
    with pytest.raises(SessionError, match="SESSION_TOKEN_EXPIRED"):
        store.authenticate(token)
    _, context = store.create("INC-WALL", 10, -1)
    with pytest.raises(SessionError, match="SESSION_WALL_BUDGET_EXHAUSTED"):
        store.reserve(context.session_id, 1)


def test_health_uses_real_ledger(tmp_path):
    assert DurableSessionStore(tmp_path / "ledger.sqlite3").health() is True


def test_same_request_id_with_changed_candidate_or_plan_fails_closed(tmp_path):
    store = DurableSessionStore(tmp_path / "ledger.sqlite3")
    _, context = store.create("INC-A", 10, 60_000)
    first = store.request_sha256(context.session_id, "INC-A", "EXECUTE_PLAN", "CAND-A", "PLAN-A")
    changed_candidate = store.request_sha256(context.session_id, "INC-A", "EXECUTE_PLAN", "CAND-B", "PLAN-A")
    changed_plan = store.request_sha256(context.session_id, "INC-A", "EXECUTE_PLAN", "CAND-A", "PLAN-B")
    store.store_response(context.session_id, "REQ-BOUND", "EXECUTE_PLAN", first, {"status": "ok"})
    assert store.cached_response(context.session_id, "REQ-BOUND", "EXECUTE_PLAN", first) == {"status": "ok"}
    with pytest.raises(SessionError, match="IDEMPOTENCY_KEY_REQUEST_MISMATCH"):
        store.cached_response(context.session_id, "REQ-BOUND", "EXECUTE_PLAN", changed_candidate)
    with pytest.raises(SessionError, match="IDEMPOTENCY_KEY_REQUEST_MISMATCH"):
        store.cached_response(context.session_id, "REQ-BOUND", "EXECUTE_PLAN", changed_plan)


def test_pending_claim_blocks_concurrent_duplicate_without_double_budget(tmp_path):
    store = DurableSessionStore(tmp_path / "ledger.sqlite3")
    _, context = store.create("INC-A", 10, 60_000)
    digest = store.request_sha256(context.session_id, "INC-A", "OBSERVE", "DETECTION_ONLY", "PLAN-A")
    assert store.claim_request(context.session_id, "REQ-CONCURRENT", "OBSERVE", digest) is None
    reserved = store.reserve(context.session_id, 4)
    with pytest.raises(SessionError, match="IDEMPOTENCY_REQUEST_IN_PROGRESS"):
        store.claim_request(context.session_id, "REQ-CONCURRENT", "OBSERVE", digest)
    assert store.context(context.session_id).sql_used == reserved.sql_used == 4
    store.store_response(context.session_id, "REQ-CONCURRENT", "OBSERVE", digest, {"status": "ok"})
    assert store.claim_request(context.session_id, "REQ-CONCURRENT", "OBSERVE", digest) == {"status": "ok"}
    assert store.context(context.session_id).sql_used == 4


def test_legacy_request_schema_is_migrated_fail_closed(tmp_path):
    path = tmp_path / "legacy.sqlite3"
    with sqlite3.connect(path) as conn:
        conn.execute(
            "CREATE TABLE requests("
            "session_id TEXT NOT NULL,request_id TEXT NOT NULL,operation TEXT NOT NULL,"
            "response_json TEXT NOT NULL,created_at_epoch REAL NOT NULL,"
            "PRIMARY KEY(session_id,request_id))"
        )
    store = DurableSessionStore(path)
    with sqlite3.connect(path) as conn:
        columns = {row[1] for row in conn.execute("PRAGMA table_info(requests)")}
    assert {"request_sha256", "request_status"}.issubset(columns)
    assert store.health() is True
