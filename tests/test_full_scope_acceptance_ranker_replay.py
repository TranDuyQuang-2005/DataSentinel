from __future__ import annotations

import json
from pathlib import Path

import pytest

from research.full_scope_acceptance.ranker import EXPECTED_MODEL_SHA256, FrozenP2Adapter
from research.full_scope_acceptance.replay import ReplayNotSupported, generate_exact_f03_patch


ROOT = Path(__file__).resolve().parents[1]


def load_public():
    return json.loads((ROOT / "data/derived/full_scope_v1/public_incidents.json").read_text(encoding="utf-8"))


def test_frozen_model_hash_and_exact_public_features_score_ranking_only():
    adapter = FrozenP2Adapter(ROOT)
    incident = load_public()["incidents"][0]
    result = adapter.rank_public_candidates(incident, incident["candidates"])
    assert adapter.provenance.sha256 == EXPECTED_MODEL_SHA256
    assert result["compatible"] is True
    assert result["mode"] == "FROZEN_P2_RANKING_ONLY"
    assert result["drives_verification"] is False
    assert set(result["ranked_candidate_ids"]) == {row["candidate_id"] for row in incident["candidates"]}


def test_candidate_identity_mismatch_falls_back_without_family_mapping():
    adapter = FrozenP2Adapter(ROOT)
    incident = load_public()["incidents"][0]
    candidate = dict(incident["candidates"][0])
    candidate["operator_paths"] = ["different/operator/path"]
    result = adapter.rank_public_candidates(incident, [candidate])
    assert result["mode"] == "DETERMINISTIC_P0_FALLBACK"
    assert result["reason"] == "CANDIDATE_EXACT_IDENTITY_MISMATCH"
    assert result["ranked_candidate_ids"] == []


def test_batch14_candidate_features_absent_falls_back():
    adapter = FrozenP2Adapter(ROOT)
    batch14 = json.loads((ROOT / "data/derived/ds_rca_v8_batch14_v2/public_incidents.json").read_text(encoding="utf-8"))
    result = adapter.rank_for_live_v4(batch14["incidents"][0], [])
    assert result["compatible"] is False
    assert result["reason"] == "PUBLIC_FROZEN_FEATURE_BUNDLE_UNAVAILABLE"


def test_exact_f03_patch_uses_public_contract_and_preserves_scope():
    incident = load_public()["incidents"][0]
    candidate = next(row for row in incident["candidates"] if row["mechanism"] == "JOIN_INTERACTION_FANOUT")
    patch = generate_exact_f03_patch(incident, candidate)
    assert patch["source"] == "PUBLIC_SQL_AND_CONTRACT_ONLY"
    assert "child_a_rollup" in patch["sql"]
    assert "sum(amount)" in patch["sql"]
    assert "'delivered'" in patch["sql"]


def test_f03_patch_rejects_wrong_candidate_binding():
    incident = load_public()["incidents"][0]
    candidate = dict(next(row for row in incident["candidates"] if row["mechanism"] == "JOIN_INTERACTION_FANOUT"))
    candidate["resolved_objects"] = ["wrong", "objects"]
    with pytest.raises(ReplayNotSupported, match="CANDIDATE_OBJECT_BINDING_MISMATCH"):
        generate_exact_f03_patch(incident, candidate)
