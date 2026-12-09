"""Pinned P1/P2 adapters for controlled, ranking-only runtime use.

The adapter consumes only public candidate rows produced before replay.  It
never reads labels, evaluator state, reference SQL, or receipt outcomes.  A
model may reorder investigation; it cannot create a verdict.
"""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from math import isfinite
from pathlib import Path
from typing import Any, Mapping, Sequence

from research.gate_authority_v1 import require_model_authorization


ROOT = Path(__file__).resolve().parents[1]
SOURCE_RUN = ROOT / "runs/20261206_structural_diversity_r3_recovery_01"
DECISION_PATH = SOURCE_RUN / "FINAL_GATE_DECISION.json"
MODEL_PATHS = {
    "P1": SOURCE_RUN / "models/p1_logistic.joblib",
    "P2": SOURCE_RUN / "models/p2_lightgbm_ranker.joblib",
}
MODEL_HASHES = {
    "P1": "8c92deba157d423f6fbab2c7c3483a5b0ece535602b14fa7af6755a3017e626f",
    "P2": "de98bcd614ad387a47057d28d60db0c7a173c7d3a82b5f2ee79ad6fb9eef864b",
}
FEATURE_NAMES = (
    "event_key_count", "evidence_declared", "family_f01", "family_f02",
    "family_f03", "family_f04", "family_f05", "group_matches",
    "join_path_count", "key_pair_count", "observed_predicate_count",
    "predicate_present", "relation_role_count", "required_group_count",
    "resolved_object_count", "technical_score",
)


def _file_sha256(path: Path) -> str:
    value = sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def public_candidate_features(candidate: Mapping[str, Any]) -> dict[str, float]:
    """Rebuild the exact frozen 16-feature schema from pre-replay fields."""

    details = candidate.get("details", {})
    if not isinstance(details, Mapping):
        details = {}
    family = str(candidate.get("family", "UNKNOWN"))
    def count(value: Any, field: str) -> float:
        if value is None:
            return 0.0
        if not isinstance(value, (list, tuple)):
            raise ValueError("MALFORMED_FEATURE:" + field)
        return float(len(value))

    technical_score = float(candidate.get("technical_score", 0))
    if not isfinite(technical_score):
        raise ValueError("NON_FINITE_FEATURE:technical_score")
    result = {
        "technical_score": technical_score,
        "resolved_object_count": count(candidate.get("resolved_objects", []), "resolved_objects"),
        "relation_role_count": count(candidate.get("relation_roles", []), "relation_roles"),
        "join_path_count": count(details.get("join_paths", []), "join_paths"),
        "key_pair_count": count(details.get("key_pairs", []), "key_pairs"),
        "observed_predicate_count": count(details.get("observed_predicates", []), "observed_predicates"),
        "required_group_count": count(details.get("required_group_by", []), "required_group_by"),
        "event_key_count": count(details.get("key_columns", []), "key_columns"),
        "evidence_declared": float(bool(details.get("evidence_declaration_id"))),
        "predicate_present": float(details.get("predicate_present") is True),
        "group_matches": float(details.get("group_matches") is True),
    }
    for value in ("F01", "F02", "F03", "F04", "F05"):
        result["family_" + value.lower()] = float(family == value)
    if tuple(sorted(result)) != FEATURE_NAMES:
        raise RuntimeError("FROZEN_FEATURE_SCHEMA_MISMATCH")
    return result


@dataclass(frozen=True)
class RankingResult:
    requested_method: str
    effective_method: str
    ordered_candidate_ids: tuple[str, ...]
    scores: tuple[dict[str, Any], ...]
    model_sha256: str | None
    fallback_reason: str | None
    ranker_can_set_verdict: bool = False


class FrozenRankingService:
    """Load exact pinned models after authority and hash validation."""

    def __init__(
        self, *, decision_path: Path = DECISION_PATH,
        model_paths: Mapping[str, Path] = MODEL_PATHS,
    ) -> None:
        self.decision_path = Path(decision_path)
        self.model_paths = {str(key): Path(value) for key, value in model_paths.items()}
        self._models: dict[str, Any] = {}
        self._errors: dict[str, str] = {}
        try:
            require_model_authorization(
                self.decision_path, action="PRODUCT_RANKING_ACTIVATION",
                repository_root=ROOT,
            )
        except (OSError, ValueError, RuntimeError) as exc:
            reason = "AUTHORITY_INVALID:" + str(exc)
            self._errors = {"P1": reason, "P2": reason}
            return
        for method in ("P1", "P2"):
            try:
                path = self.model_paths[method]
                actual = _file_sha256(path)
                if actual != MODEL_HASHES[method]:
                    raise RuntimeError("MODEL_HASH_MISMATCH")
                # Deserialize only after both action authorization and exact
                # content hash have passed.
                import joblib

                model = joblib.load(path)
                if tuple(getattr(model, "feature_names", ())) != FEATURE_NAMES:
                    raise RuntimeError("MODEL_FEATURE_SCHEMA_MISMATCH")
                if bool(getattr(model, "exportable", False)) is not True:
                    raise RuntimeError("MODEL_NOT_EXPERIMENTAL_R3_EXPORTABLE")
                self._models[method] = model
            except Exception as exc:  # dependency and compatibility fail to P0
                self._errors[method] = type(exc).__name__ + ":" + str(exc)

    def status(self) -> dict[str, Any]:
        return {
            method: {
                "available": method in self._models,
                "model_sha256": MODEL_HASHES[method],
                "error": self._errors.get(method),
                "role": "RANKING_ONLY",
                "can_set_verdict": False,
            }
            for method in ("P1", "P2")
        }

    def rank(
        self, method: str, incident_id: str,
        candidates: Sequence[Mapping[str, Any]],
    ) -> RankingResult:
        method = str(method).upper()
        original_ids = tuple(str(row["candidate_id"]) for row in candidates)
        if len(original_ids) != len(set(original_ids)):
            raise ValueError("DUPLICATE_CANDIDATE_ID")
        if method == "P0":
            return RankingResult("P0", "P0", original_ids, tuple(), None, None)
        if method not in {"P1", "P2"}:
            raise ValueError("RANKING_METHOD_UNSUPPORTED")
        model = self._models.get(method)
        if model is None:
            return RankingResult(
                method, "P0", original_ids, tuple(), None,
                self._errors.get(method, "MODEL_UNAVAILABLE"),
            )
        try:
            rows = [{
                "group_key": str(incident_id),
                "candidate_id": str(candidate["candidate_id"]),
                "features": public_candidate_features(candidate),
            } for candidate in candidates]
            scored = model.score(rows)
            if not isinstance(scored, (list, tuple)) or not all(
                isinstance(row, Mapping) for row in scored
            ):
                raise RuntimeError("MODEL_SCORE_ROWS_INVALID")
            score_by_id = {
                str(row["candidate_id"]): float(row["ranking_score"])
                for row in scored
            }
            if set(score_by_id) != set(original_ids):
                raise RuntimeError("MODEL_SCORE_CANDIDATE_SET_MISMATCH")
            if not all(isfinite(value) for value in score_by_id.values()):
                raise RuntimeError("MODEL_SCORE_NON_FINITE")
        except Exception as exc:
            return RankingResult(
                method, "P0", original_ids, tuple(), None,
                "MODEL_SCORING_FAILED:" + type(exc).__name__ + ":" + str(exc),
            )
        tie_index = {candidate_id: index for index, candidate_id in enumerate(original_ids)}
        ordered = tuple(sorted(
            original_ids,
            key=lambda candidate_id: (
                -score_by_id[candidate_id], tie_index[candidate_id], candidate_id,
            ),
        ))
        score_rows = tuple({
            "candidate_id": candidate_id,
            "ranking_score": score_by_id[candidate_id],
        } for candidate_id in ordered)
        return RankingResult(
            method, method, ordered, score_rows, MODEL_HASHES[method], None,
        )
