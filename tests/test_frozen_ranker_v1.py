from __future__ import annotations

from pathlib import Path

from research.frozen_ranker_v1 import (
    FEATURE_NAMES,
    FrozenRankingService,
    public_candidate_features,
)
def _candidate() -> dict:
    return {
        "candidate_id": "C-1",
        "family": "F03",
        "technical_score": 7,
        "resolved_objects": ["sales", "lines"],
        "relation_roles": ["sales", "lines"],
        "details": {
            "join_paths": ["a/b"],
            "key_pairs": [["sale_id", "sale_id"]],
            "observed_predicates": ["status=posted"],
            "required_group_by": ["sale_id"],
            "key_columns": [],
            "predicate_present": True,
            "group_matches": True,
        },
    }


def test_exact_public_feature_schema_ignores_post_replay_and_hidden_fields() -> None:
    candidate = _candidate()
    baseline = public_candidate_features(candidate)
    candidate.update({
        "gold": "F01", "private_label": "VERIFIED_POSITIVE",
        "receipt": {"target_recovered": True}, "reference_sql": "SELECT 1",
    })
    assert public_candidate_features(candidate) == baseline
    assert tuple(sorted(baseline)) == FEATURE_NAMES


def test_pinned_models_load_and_rank_only() -> None:
    service = FrozenRankingService()
    assert service.status()["P1"]["available"] is True
    assert service.status()["P2"]["available"] is True
    candidates = [_candidate(), {**_candidate(), "candidate_id": "C-2", "family": "F04"}]
    for method in ("P1", "P2"):
        result = service.rank(method, "INC-1", candidates)
        assert result.effective_method == method
        assert set(result.ordered_candidate_ids) == {"C-1", "C-2"}
        assert result.ranker_can_set_verdict is False
        assert result.model_sha256 is not None


def test_hash_mismatch_falls_back_to_p0(tmp_path: Path) -> None:
    invalid = tmp_path / "invalid.joblib"
    invalid.write_bytes(b"not-the-pinned-model")
    service = FrozenRankingService(model_paths={"P1": invalid, "P2": invalid})
    candidates = [_candidate()]
    result = service.rank("P2", "INC-1", candidates)
    assert result.effective_method == "P0"
    assert result.ordered_candidate_ids == ("C-1",)
    assert "MODEL_HASH_MISMATCH" in str(result.fallback_reason)


def test_p0_never_requires_a_model() -> None:
    service = FrozenRankingService(model_paths={
        "P1": Path("missing-p1"), "P2": Path("missing-p2"),
    })
    result = service.rank("P0", "INC-1", [_candidate()])
    assert result.effective_method == "P0"
    assert result.model_sha256 is None


def test_malformed_and_non_finite_features_fail_closed_to_p0() -> None:
    service = FrozenRankingService()
    malformed = {**_candidate(), "details": {**_candidate()["details"], "join_paths": "not-a-list"}}
    malformed_result = service.rank("P2", "INC-1", [malformed])
    assert malformed_result.effective_method == "P0"
    assert "MALFORMED_FEATURE" in str(malformed_result.fallback_reason)

    non_finite = {**_candidate(), "technical_score": float("nan")}
    non_finite_result = service.rank("P1", "INC-1", [non_finite])
    assert non_finite_result.effective_method == "P0"
    assert "NON_FINITE_FEATURE" in str(non_finite_result.fallback_reason)


def test_model_scoring_exception_fails_closed_to_p0() -> None:
    class BrokenModel:
        def score(self, rows: list[dict]) -> list[dict]:
            raise RuntimeError("controlled scoring failure")

    service = object.__new__(FrozenRankingService)
    service.decision_path = Path("unused")
    service.model_paths = {}
    service._models = {"P2": BrokenModel()}
    service._errors = {}
    result = service.rank("P2", "INC-1", [_candidate()])
    assert result.effective_method == "P0"
    assert result.ordered_candidate_ids == ("C-1",)
    assert "MODEL_SCORING_FAILED" in str(result.fallback_reason)
