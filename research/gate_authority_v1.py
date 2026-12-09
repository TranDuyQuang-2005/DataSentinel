"""Authoritative, fail-closed gate decision helpers.

Preliminary benchmark audits are evidence inputs only.  They can never grant
training authority.  The final decision must bind the canonical dependency
graph and every R3 floor in one append-only artifact.
"""

from __future__ import annotations

from collections import Counter
import hashlib
import json
from pathlib import Path
from typing import Any, Iterable, Mapping


FINAL_SCHEMA = "datasentinel-authoritative-r3-decision-1.0.0"
FAMILIES = ("F01", "F02", "F03", "F04", "F05")
MANDATORY_CHECKS = (
    "strict_usable_groups_min_45",
    "train_groups_min_30",
    "validation_groups_min_15",
    "train_canonical_components_min_3",
    "validation_canonical_components_min_2",
    "component_split_overlap_zero",
    "family_coverage_f01_f05",
    "usable_per_family_min_5",
    "family_split_coverage",
    "all_groups_have_causal_positive_and_negative",
    "unknown_not_negative",
    "canonical_component_complete",
    "dependency_graph_commitment_present",
    "evidence_bundle_commitment_present",
)
FINAL_REQUIRED_FIELDS = {
    "schema_version", "claim_status", "decision_source", "decision",
    "model_fit_authorized", "model_evaluation_authorized", "pilot_authorized",
    "checks", "failed_checks", "group_count", "strict_usable_groups",
    "split_counts", "family_counts", "family_split_counts",
    "canonical_components", "component_overlap", "dependency_graph_sha256",
    "evidence_bundle_sha256", "preliminary_decisions_preserved_not_authoritative",
    "authority_precedence", "decision_commitment_sha256",
}
ACTION_SCHEMA = "datasentinel-frozen-model-action-authorization-1.0.0"
TRUSTED_ISSUER = "DATASENTINEL_PROJECT_R3_AUTHORITY_V1"
CURRENT_AUTHORIZATION_REVISION = "FMIFSA-20261206-01"
REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
TRUSTED_STORE_PATH = REPOSITORY_ROOT / "runs/20261206_frozen_model_integration_acceptance_01/MODEL_ACTION_AUTHORIZATION.json"
# Set only after the append-only authorization record has been independently
# regenerated from the frozen R3 evidence bundle. A blank value fails closed.
TRUSTED_STORE_SHA256 = "0d672f61a51a850ea6b7128e2a617a838f1517b18035f02a47ccbbfb81215968"
ACTION_FIELDS = {
    "MODEL_FIT", "MODEL_EVALUATION", "PRODUCT_RANKING_ACTIVATION",
    "PRODUCT_VERDICT", "PILOT_EXECUTION",
}
REQUIRED_PUBLIC_EVIDENCE = {
    "runs/20261206_structural_diversity_r3_recovery_01/FINAL_GATE_DECISION.json",
    "runs/20261206_structural_diversity_r3_recovery_01/ACTUAL_DEPENDENCY_GRAPH.json",
    "runs/20261206_structural_diversity_r3_recovery_01/CAUSAL_LABEL_AUDIT.json",
    "runs/20261206_structural_diversity_r3_recovery_01/R3_DECISION_AND_MODEL_AUTHORIZATION.json",
    "runs/20261206_structural_diversity_r3_recovery_01/development_execution_summary.json",
    "runs/20261206_structural_diversity_r3_recovery_01/model_evaluation.json",
    "runs/20261206_structural_diversity_r3_recovery_01/models/model_card.json",
    "runs/20261206_structural_diversity_r3_recovery_01/models/p1_logistic.joblib",
    "runs/20261206_structural_diversity_r3_recovery_01/models/p2_lightgbm_ranker.joblib",
    "research/protocol/structural_diversity_r3_recovery_01.json",
    "research/protocol/frozen_model_integration_acceptance_01.json",
}


def canonical_digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        allow_nan=False, default=str,
    ).encode("ascii")).hexdigest()


def compute_authoritative_r3_decision(
    groups: Iterable[Mapping[str, Any]],
    *,
    canonical_components: Mapping[str, str],
    dependency_graph_sha256: str,
    evidence_bundle_sha256: str,
    historical_preliminary_decisions: Iterable[Mapping[str, Any]] = (),
) -> dict[str, Any]:
    rows = [dict(row) for row in groups]
    failures: list[str] = []
    ids = [str(row.get("group_id")) for row in rows]
    if not rows or len(ids) != len(set(ids)) or any(not item or item == "None" for item in ids):
        failures.append("GROUP_INVENTORY_INVALID")
    missing_components = sorted(set(ids) - set(canonical_components))
    if missing_components:
        failures.append("CANONICAL_COMPONENT_MISSING")
    strict = [
        row for row in rows
        if row.get("strict_usable") is True
        and row.get("causal_positive_valid") is True
        and row.get("causal_negative_valid") is True
        and row.get("unknown_treated_as_negative") is False
        and row.get("rights_valid") is True
        and row.get("reference_valid") is True
        and row.get("leakage_audit_pass") is True
        and row.get("group_id") in canonical_components
    ]
    split_counts = Counter(str(row.get("split")) for row in strict)
    family_counts = Counter(str(row.get("family")) for row in strict)
    split_components = {
        split: sorted({
            canonical_components[str(row["group_id"])]
            for row in strict if row.get("split") == split
        })
        for split in ("TRAIN", "VALIDATION")
    }
    overlap = sorted(set(split_components["TRAIN"]) & set(split_components["VALIDATION"]))
    family_split_counts = {
        family: {
            split: sum(row.get("family") == family and row.get("split") == split for row in strict)
            for split in ("TRAIN", "VALIDATION")
        }
        for family in FAMILIES
    }
    checks = {
        "strict_usable_groups_min_45": len(strict) >= 45,
        "train_groups_min_30": split_counts["TRAIN"] >= 30,
        "validation_groups_min_15": split_counts["VALIDATION"] >= 15,
        "train_canonical_components_min_3": len(split_components["TRAIN"]) >= 3,
        "validation_canonical_components_min_2": len(split_components["VALIDATION"]) >= 2,
        "component_split_overlap_zero": not overlap,
        "family_coverage_f01_f05": set(family_counts) >= set(FAMILIES),
        "usable_per_family_min_5": all(family_counts[family] >= 5 for family in FAMILIES),
        "family_split_coverage": all(
            family_split_counts[family]["TRAIN"] > 0 and family_split_counts[family]["VALIDATION"] > 0
            for family in FAMILIES
        ),
        "all_groups_have_causal_positive_and_negative": len(strict) == len(rows),
        "unknown_not_negative": all(row.get("unknown_treated_as_negative") is False for row in rows),
        "canonical_component_complete": not missing_components,
        "dependency_graph_commitment_present": len(dependency_graph_sha256) == 64,
        "evidence_bundle_commitment_present": len(evidence_bundle_sha256) == 64,
    }
    failures.extend(name for name, passed in checks.items() if not passed)
    preliminary = [dict(row) for row in historical_preliminary_decisions]
    body = {
        "schema_version": FINAL_SCHEMA,
        "claim_status": "MEASURED",
        "decision_source": "ACTUAL_CANONICAL_GLOBAL_DEPENDENCY_GRAPH_AND_CAUSAL_ADMISSION",
        "decision": "PASS_R3" if not failures else "FAIL_R3",
        "model_fit_authorized": not failures,
        "model_evaluation_authorized": not failures,
        "pilot_authorized": False,
        "checks": checks,
        "failed_checks": sorted(set(failures)),
        "group_count": len(rows),
        "strict_usable_groups": len(strict),
        "split_counts": dict(sorted(split_counts.items())),
        "family_counts": {family: family_counts[family] for family in FAMILIES},
        "family_split_counts": family_split_counts,
        "canonical_components": split_components,
        "component_overlap": overlap,
        "dependency_graph_sha256": dependency_graph_sha256,
        "evidence_bundle_sha256": evidence_bundle_sha256,
        "preliminary_decisions_preserved_not_authoritative": preliminary,
        "authority_precedence": "THIS_FINAL_DECISION_SUPERSEDES_PRELIMINARY_AUTHORIZATION_FIELDS_FOR_CURRENT_ACTIONS",
    }
    return {**body, "decision_commitment_sha256": canonical_digest(body)}


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _validate_decision_structure(value: Mapping[str, Any]) -> None:
    if set(value) != FINAL_REQUIRED_FIELDS or value.get("schema_version") != FINAL_SCHEMA:
        raise RuntimeError("AUTHORITATIVE_FINAL_R3_DECISION_SCHEMA_INVALID")
    body = dict(value)
    commitment = body.pop("decision_commitment_sha256", None)
    if commitment != canonical_digest(body):
        raise RuntimeError("AUTHORITATIVE_FINAL_R3_DECISION_COMMITMENT_INVALID")
    if value.get("decision_source") != "ACTUAL_CANONICAL_GLOBAL_DEPENDENCY_GRAPH_AND_CAUSAL_ADMISSION":
        raise RuntimeError("AUTHORITATIVE_FINAL_R3_SOURCE_INVALID")
    if value.get("decision") != "PASS_R3":
        raise RuntimeError("G_ML_DATA_AUTHORITATIVE_R3_NOT_PASS")
    checks = value.get("checks")
    if not isinstance(checks, Mapping) or set(checks) != set(MANDATORY_CHECKS):
        raise RuntimeError("AUTHORITATIVE_FINAL_R3_MANDATORY_CHECK_SET_INVALID")
    if any(checks[name] is not True for name in MANDATORY_CHECKS):
        raise RuntimeError("AUTHORITATIVE_FINAL_R3_CHECKS_NOT_ALL_PASS")
    if value.get("failed_checks") != []:
        raise RuntimeError("AUTHORITATIVE_FINAL_R3_FAILURES_PRESENT")
    if value.get("model_fit_authorized") is not True or value.get("model_evaluation_authorized") is not True:
        raise RuntimeError("AUTHORITATIVE_FINAL_R3_HISTORICAL_ACTION_FIELDS_INVALID")
    if value.get("pilot_authorized") is not False:
        raise RuntimeError("AUTHORITATIVE_FINAL_R3_PILOT_FIELD_INVALID")
    if value.get("claim_status") != "MEASURED":
        raise RuntimeError("AUTHORITATIVE_FINAL_R3_CLAIM_STATUS_INVALID")
    split_counts = value.get("split_counts")
    family_counts = value.get("family_counts")
    family_split = value.get("family_split_counts")
    components = value.get("canonical_components")
    if not isinstance(split_counts, Mapping) or set(split_counts) != {"TRAIN", "VALIDATION"}:
        raise RuntimeError("AUTHORITATIVE_FINAL_R3_SPLIT_COUNTS_INVALID")
    if not isinstance(family_counts, Mapping) or set(family_counts) != set(FAMILIES):
        raise RuntimeError("AUTHORITATIVE_FINAL_R3_FAMILY_COUNTS_INVALID")
    if not isinstance(family_split, Mapping) or set(family_split) != set(FAMILIES):
        raise RuntimeError("AUTHORITATIVE_FINAL_R3_FAMILY_SPLIT_INVALID")
    if any(not isinstance(family_split[family], Mapping) or set(family_split[family]) != {"TRAIN", "VALIDATION"} for family in FAMILIES):
        raise RuntimeError("AUTHORITATIVE_FINAL_R3_FAMILY_SPLIT_INVALID")
    if not isinstance(components, Mapping) or set(components) != {"TRAIN", "VALIDATION"}:
        raise RuntimeError("AUTHORITATIVE_FINAL_R3_COMPONENT_INVENTORY_INVALID")
    train_components = components["TRAIN"]
    validation_components = components["VALIDATION"]
    if (
        not isinstance(train_components, list)
        or not isinstance(validation_components, list)
        or len(train_components) != len(set(train_components))
        or len(validation_components) != len(set(validation_components))
        or set(train_components) & set(validation_components)
        or value.get("component_overlap") != []
    ):
        raise RuntimeError("AUTHORITATIVE_FINAL_R3_COMPONENT_INVENTORY_INVALID")
    if int(value.get("strict_usable_groups", -1)) != int(value.get("group_count", -2)):
        raise RuntimeError("AUTHORITATIVE_FINAL_R3_GROUP_TOTAL_INVALID")
    if sum(int(split_counts[split]) for split in ("TRAIN", "VALIDATION")) != int(value["strict_usable_groups"]):
        raise RuntimeError("AUTHORITATIVE_FINAL_R3_SPLIT_TOTAL_INVALID")
    if sum(int(family_counts[family]) for family in FAMILIES) != int(value["strict_usable_groups"]):
        raise RuntimeError("AUTHORITATIVE_FINAL_R3_FAMILY_TOTAL_INVALID")


def _safe_repository_path(root: Path, relative: str) -> Path:
    candidate = (root / relative).resolve()
    if root.resolve() not in candidate.parents or not candidate.is_file():
        raise RuntimeError("TRUSTED_ACTION_EVIDENCE_PATH_INVALID")
    return candidate


def _load_trusted_store(root: Path) -> dict[str, Any]:
    store_path = Path(TRUSTED_STORE_PATH).resolve()
    if not store_path.is_file() or TRUSTED_STORE_SHA256 == "__TO_BE_PINNED__":
        raise RuntimeError("TRUSTED_ACTION_STORE_NOT_PINNED_OR_MISSING")
    if _file_sha256(store_path) != TRUSTED_STORE_SHA256:
        raise RuntimeError("TRUSTED_ACTION_STORE_HASH_INVALID")
    value = json.loads(store_path.read_text(encoding="utf-8"))
    required = {
        "schema_version", "claim_status", "issuer", "authorization_revision",
        "source_commit", "run_id", "decision_path", "decision_sha256",
        "decision_commitment_sha256", "dependency_graph_sha256",
        "evidence_bundle_sha256", "public_evidence_sha256",
        "private_evidence_commitments", "model_sha256", "feature_schema",
        "authorized_actions", "expected_r3_summary", "superseded",
        "independent_custody", "human_reviewer_count", "limitations",
        "authorization_commitment_sha256",
    }
    if not isinstance(value, Mapping) or set(value) != required or value.get("schema_version") != ACTION_SCHEMA:
        raise RuntimeError("TRUSTED_ACTION_STORE_SCHEMA_INVALID")
    body = dict(value)
    commitment = body.pop("authorization_commitment_sha256", None)
    if commitment != canonical_digest(body):
        raise RuntimeError("TRUSTED_ACTION_STORE_COMMITMENT_INVALID")
    if value.get("issuer") != TRUSTED_ISSUER or value.get("authorization_revision") != CURRENT_AUTHORIZATION_REVISION:
        raise RuntimeError("TRUSTED_ACTION_STORE_ISSUER_OR_REVISION_INVALID")
    if value.get("superseded") is not False:
        raise RuntimeError("TRUSTED_ACTION_STORE_STALE_OR_SUPERSEDED")
    if value.get("claim_status") != "MEASURED" or value.get("independent_custody") is not False:
        raise RuntimeError("TRUSTED_ACTION_STORE_SCOPE_INVALID")
    if value.get("human_reviewer_count") != 0:
        raise RuntimeError("TRUSTED_ACTION_STORE_REVIEWER_FIELD_INVALID")
    actions = value.get("authorized_actions")
    if not isinstance(actions, Mapping) or set(actions) != ACTION_FIELDS:
        raise RuntimeError("TRUSTED_ACTION_STORE_ACTION_SET_INVALID")
    evidence = value.get("public_evidence_sha256")
    if not isinstance(evidence, Mapping) or set(evidence) != REQUIRED_PUBLIC_EVIDENCE:
        raise RuntimeError("TRUSTED_ACTION_STORE_EVIDENCE_SET_INVALID")
    for relative, expected in evidence.items():
        path = _safe_repository_path(root, str(relative))
        if _file_sha256(path) != expected:
            raise RuntimeError("TRUSTED_ACTION_STORE_EVIDENCE_MISMATCH:" + str(relative))
    return dict(value)


def require_model_authorization(
    path: str | Path,
    *,
    action: str = "MODEL_FIT",
    repository_root: str | Path | None = None,
) -> dict[str, Any]:
    if action not in ACTION_FIELDS:
        raise RuntimeError("MODEL_ACTION_UNKNOWN")
    root = Path(repository_root).resolve() if repository_root is not None else REPOSITORY_ROOT
    decision_path = Path(path)
    if not decision_path.is_file():
        raise RuntimeError("AUTHORITATIVE_FINAL_R3_DECISION_MISSING")
    value = json.loads(decision_path.read_text(encoding="utf-8"))
    if not isinstance(value, Mapping):
        raise RuntimeError("AUTHORITATIVE_FINAL_R3_DECISION_INVALID")
    _validate_decision_structure(value)
    store = _load_trusted_store(root)
    try:
        relative_decision = decision_path.resolve().relative_to(root).as_posix()
    except ValueError as exc:
        raise RuntimeError("TRUSTED_ACTION_DECISION_PATH_MISMATCH") from exc
    if Path(store["decision_path"]).as_posix() != relative_decision:
        raise RuntimeError("TRUSTED_ACTION_DECISION_PATH_MISMATCH")
    if _file_sha256(decision_path) != store.get("decision_sha256"):
        raise RuntimeError("TRUSTED_ACTION_DECISION_HASH_MISMATCH")
    if value.get("decision_commitment_sha256") != store.get("decision_commitment_sha256"):
        raise RuntimeError("TRUSTED_ACTION_DECISION_COMMITMENT_MISMATCH")
    if value.get("dependency_graph_sha256") != store.get("dependency_graph_sha256"):
        raise RuntimeError("TRUSTED_ACTION_DEPENDENCY_GRAPH_MISMATCH")
    if value.get("evidence_bundle_sha256") != store.get("evidence_bundle_sha256"):
        raise RuntimeError("TRUSTED_ACTION_EVIDENCE_BUNDLE_MISMATCH")
    summary = store.get("expected_r3_summary")
    actual_summary = {
        "strict_usable_groups": value.get("strict_usable_groups"),
        "split_counts": value.get("split_counts"),
        "canonical_components": value.get("canonical_components"),
        "family_counts": value.get("family_counts"),
    }
    if summary != actual_summary:
        raise RuntimeError("TRUSTED_ACTION_R3_SUMMARY_MISMATCH")
    actions = store["authorized_actions"]
    if actions.get(action) is not True:
        raise RuntimeError("MODEL_ACTION_NOT_AUTHORIZED:" + action)
    return {**dict(value), "authorized_action": action, "trusted_action_store": store}
