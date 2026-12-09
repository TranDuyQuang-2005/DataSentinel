"""Hash-pinned frozen P2 adapter with exact-identity compatibility checks."""
from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
from pathlib import Path
from typing import Any, Mapping, Sequence


EXPECTED_MODEL_SHA256 = "648b9d5e35b93c032c6fd0cbd27157a0e6f48a81bcb2475a8b1662747077110d"
IDENTITY_FIELDS = (
    "candidate_id", "mechanism", "operator_paths", "relation_roles",
    "resolved_objects", "structural_artifact_sha256",
)


def file_sha256(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


@dataclass(frozen=True)
class ModelProvenance:
    status: str
    path: str
    sha256: str
    expected_sha256: str
    selected_trial_id: str | None
    model_family: str | None
    feature_count: int
    trusted_local_hash_match: bool
    deployment_authorized: bool


class FrozenP2Adapter:
    """Load only the known local artifact and never turn a score into a verdict."""

    def __init__(self, root: Path):
        self.root = root.resolve()
        self.model_path = (self.root / "models/full_scope_v1/selected_development_model.joblib").resolve()
        self.card_path = self.root / "models/full_scope_v1/model_card.json"
        self.schema_path = self.root / "configs/evaluation/full_scope_v1_feature_schema_v1.json"
        if self.root not in self.model_path.parents:
            raise RuntimeError("MODEL_PATH_OUTSIDE_REPOSITORY")
        self.card = json.loads(self.card_path.read_text(encoding="utf-8"))
        self.schema = json.loads(self.schema_path.read_text(encoding="utf-8"))
        actual = file_sha256(self.model_path)
        declared = str(self.card.get("selected_model_sha256", ""))
        if actual != EXPECTED_MODEL_SHA256 or declared != EXPECTED_MODEL_SHA256:
            raise RuntimeError("FROZEN_MODEL_HASH_OR_PROVENANCE_MISMATCH")
        if self.card.get("selected_model_path") != "models/full_scope_v1/selected_development_model.joblib":
            raise RuntimeError("FROZEN_MODEL_PATH_PROVENANCE_MISMATCH")

        # joblib/pickle is loaded only after the locally produced artifact and
        # model-card hashes have both matched the pinned value.
        import joblib

        self.model = joblib.load(self.model_path)
        expected_features = tuple(row["name"] for row in self.schema["features"])
        if tuple(getattr(self.model, "feature_names", ())) != expected_features:
            raise RuntimeError("FROZEN_MODEL_FEATURE_SCHEMA_MISMATCH")
        if getattr(self.model, "model_family", None) != "P2_LIGHTGBM_RANKER":
            raise RuntimeError("FROZEN_MODEL_FAMILY_MISMATCH")
        self.feature_names = expected_features
        self.provenance = ModelProvenance(
            status="TRUSTED_LOCAL_ARTIFACT_READ_BACK",
            path=str(self.model_path.relative_to(self.root)).replace("\\", "/"),
            sha256=actual,
            expected_sha256=EXPECTED_MODEL_SHA256,
            selected_trial_id=self.card.get("selected_trial_id"),
            model_family=self.card.get("selected_family"),
            feature_count=len(expected_features),
            trusted_local_hash_match=True,
            deployment_authorized=False,
        )

    @staticmethod
    def _identity(candidate: Mapping[str, Any]) -> dict[str, Any]:
        return {field: candidate.get(field) for field in IDENTITY_FIELDS}

    def rank_public_candidates(
        self,
        incident: Mapping[str, Any],
        candidates: Sequence[Mapping[str, Any]],
    ) -> dict[str, Any]:
        features = incident.get("candidate_features")
        public_candidates = incident.get("candidates")
        if not isinstance(features, Mapping) or not isinstance(public_candidates, list):
            return self._fallback(candidates, "PUBLIC_FROZEN_FEATURE_BUNDLE_UNAVAILABLE")
        exact = {str(row.get("candidate_id")): row for row in public_candidates if isinstance(row, Mapping)}
        rows: list[dict[str, Any]] = []
        for candidate in candidates:
            candidate_id = str(candidate.get("candidate_id", ""))
            frozen = exact.get(candidate_id)
            row_features = features.get(candidate_id)
            if frozen is None or not isinstance(row_features, Mapping):
                return self._fallback(candidates, "CANDIDATE_IDENTITY_OR_FEATURE_ROW_MISSING")
            if self._identity(frozen) != self._identity(candidate):
                return self._fallback(candidates, "CANDIDATE_EXACT_IDENTITY_MISMATCH")
            if set(row_features) != set(self.feature_names):
                return self._fallback(candidates, "CANDIDATE_FEATURE_SCHEMA_MISMATCH")
            rows.append({
                "group_key": str(incident.get("incident_handle", "")),
                "candidate_id": candidate_id,
                "features": dict(row_features),
            })
        scored = self.model.score(rows)
        ordered = sorted(scored, key=lambda row: (-float(row["ranking_score"]), str(row["candidate_id"])))
        return {
            "mode": "FROZEN_P2_RANKING_ONLY",
            "compatible": True,
            "reason": "EXACT_FROZEN_CANDIDATE_AND_FEATURE_SCHEMA_MATCH",
            "ranked_candidate_ids": [str(row["candidate_id"]) for row in ordered],
            "scores": ordered,
            "drives_verification": False,
            "gate_revalidation": "PARTIAL_EXACT_CAUSE_AND_DEPENDENCY_REVALIDATION",
            "model": asdict(self.provenance),
        }

    def _fallback(self, candidates: Sequence[Mapping[str, Any]], reason: str) -> dict[str, Any]:
        return {
            "mode": "DETERMINISTIC_P0_FALLBACK",
            "compatible": False,
            "reason": reason,
            "ranked_candidate_ids": [],
            "scores": [],
            "drives_verification": False,
            "gate_revalidation": "PARTIAL_EXACT_CAUSE_AND_DEPENDENCY_REVALIDATION",
            "model": asdict(self.provenance),
            "candidate_count": len(candidates),
        }

    def rank_for_live_v4(
        self,
        incident: Mapping[str, Any],
        candidates: Sequence[Mapping[str, Any]],
    ) -> dict[str, Any]:
        """Attempt exact scoring; Batch14/v4 identities fail closed by design."""

        return self.rank_public_candidates(incident, candidates)
