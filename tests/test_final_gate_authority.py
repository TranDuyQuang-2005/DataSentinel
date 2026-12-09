from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

import research.gate_authority_v1 as gate
from research.gate_authority_v1 import (
    _validate_decision_structure,
    canonical_digest,
    compute_authoritative_r3_decision,
    require_model_authorization,
)


def _groups() -> list[dict]:
    rows = []
    for split, count in (("TRAIN", 30), ("VALIDATION", 15)):
        for index in range(count):
            rows.append({
                "group_id": f"{split}-{index:02d}",
                "split": split,
                "family": f"F{index % 5 + 1:02d}",
                "strict_usable": True,
                "causal_positive_valid": True,
                "causal_negative_valid": True,
                "unknown_treated_as_negative": False,
                "rights_valid": True,
                "reference_valid": True,
                "leakage_audit_pass": True,
            })
    return rows


def _components(rows: list[dict]) -> dict[str, str]:
    values = {}
    for row in rows:
        index = int(row["group_id"].rsplit("-", 1)[1])
        count = 3 if row["split"] == "TRAIN" else 2
        values[row["group_id"]] = f"{row['split']}-COMP-{index % count}"
    return values


def test_final_pass_has_exact_mandatory_structure() -> None:
    rows = _groups()
    decision = compute_authoritative_r3_decision(
        rows,
        canonical_components=_components(rows),
        dependency_graph_sha256="a" * 64,
        evidence_bundle_sha256="b" * 64,
        historical_preliminary_decisions=[{"status": "PASS", "model_fit_authorized": True}],
    )
    assert decision["decision"] == "PASS_R3"
    _validate_decision_structure(decision)


def test_pinned_store_separates_evaluation_activation_fit_and_verdict() -> None:
    path = gate.REPOSITORY_ROOT / "runs/20261206_structural_diversity_r3_recovery_01/FINAL_GATE_DECISION.json"
    evaluation = require_model_authorization(path, action="MODEL_EVALUATION")
    activation = require_model_authorization(path, action="PRODUCT_RANKING_ACTIVATION")
    assert evaluation["authorized_action"] == "MODEL_EVALUATION"
    assert activation["authorized_action"] == "PRODUCT_RANKING_ACTIVATION"
    with pytest.raises(RuntimeError, match="MODEL_ACTION_NOT_AUTHORIZED:MODEL_FIT"):
        require_model_authorization(path, action="MODEL_FIT")
    with pytest.raises(RuntimeError, match="MODEL_ACTION_NOT_AUTHORIZED:PRODUCT_VERDICT"):
        require_model_authorization(path, action="PRODUCT_VERDICT")


def test_preliminary_pass_cannot_override_final_component_failure() -> None:
    rows = _groups()
    components = {
        row["group_id"]: ("TRAIN-ONE" if row["split"] == "TRAIN" else "VALIDATION-ONE")
        for row in rows
    }
    decision = compute_authoritative_r3_decision(
        rows,
        canonical_components=components,
        dependency_graph_sha256="a" * 64,
        evidence_bundle_sha256="b" * 64,
        historical_preliminary_decisions=[{"status": "PASS", "model_fit_authorized": True}],
    )
    assert decision["decision"] == "FAIL_R3"
    assert decision["model_fit_authorized"] is False
    with pytest.raises(RuntimeError, match="AUTHORITATIVE_R3_NOT_PASS"):
        _validate_decision_structure(decision)


@pytest.mark.parametrize(
    "field,value",
    [
        ("strict_usable", False),
        ("causal_positive_valid", False),
        ("causal_negative_valid", False),
        ("unknown_treated_as_negative", True),
        ("rights_valid", False),
        ("reference_valid", False),
        ("leakage_audit_pass", False),
    ],
)
def test_each_strict_admission_failure_fails_closed(field: str, value: object) -> None:
    rows = _groups()
    rows[0][field] = value
    decision = compute_authoritative_r3_decision(
        rows,
        canonical_components=_components(rows),
        dependency_graph_sha256="a" * 64,
        evidence_bundle_sha256="b" * 64,
    )
    assert decision["decision"] == "FAIL_R3"
    assert decision["model_fit_authorized"] is False


def test_missing_or_arbitrary_mandatory_checks_fail_even_with_fresh_commitment() -> None:
    original = json.loads((
        gate.REPOSITORY_ROOT / "runs/20261206_structural_diversity_r3_recovery_01/FINAL_GATE_DECISION.json"
    ).read_text(encoding="utf-8"))
    for mutation in ("missing", "extra"):
        value = json.loads(json.dumps(original))
        if mutation == "missing":
            value["checks"].pop("unknown_not_negative")
        else:
            value["checks"]["caller_supplied_pass"] = True
        body = dict(value)
        body.pop("decision_commitment_sha256")
        value["decision_commitment_sha256"] = canonical_digest(body)
        with pytest.raises(RuntimeError, match="MANDATORY_CHECK_SET_INVALID"):
            _validate_decision_structure(value)


def _mutated_store(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mutate,
) -> Path:
    value = json.loads(Path(gate.TRUSTED_STORE_PATH).read_text(encoding="utf-8"))
    mutate(value)
    body = dict(value)
    body.pop("authorization_commitment_sha256", None)
    value["authorization_commitment_sha256"] = canonical_digest(body)
    path = tmp_path / "MODEL_ACTION_AUTHORIZATION.json"
    path.write_text(json.dumps(value, sort_keys=True), encoding="utf-8")
    monkeypatch.setattr(gate, "TRUSTED_STORE_PATH", path)
    monkeypatch.setattr(gate, "TRUSTED_STORE_SHA256", hashlib.sha256(path.read_bytes()).hexdigest())
    return path


def test_stale_authorization_revision_fails_closed(tmp_path, monkeypatch) -> None:
    _mutated_store(
        tmp_path, monkeypatch,
        lambda value: value.__setitem__("authorization_revision", "STALE-REVISION"),
    )
    decision = gate.REPOSITORY_ROOT / "runs/20261206_structural_diversity_r3_recovery_01/FINAL_GATE_DECISION.json"
    with pytest.raises(RuntimeError, match="ISSUER_OR_REVISION_INVALID"):
        require_model_authorization(decision, action="MODEL_EVALUATION")


def test_bound_evidence_mismatch_fails_closed(tmp_path, monkeypatch) -> None:
    def mutate(value: dict) -> None:
        key = "runs/20261206_structural_diversity_r3_recovery_01/ACTUAL_DEPENDENCY_GRAPH.json"
        value["public_evidence_sha256"][key] = "0" * 64

    _mutated_store(tmp_path, monkeypatch, mutate)
    decision = gate.REPOSITORY_ROOT / "runs/20261206_structural_diversity_r3_recovery_01/FINAL_GATE_DECISION.json"
    with pytest.raises(RuntimeError, match="EVIDENCE_MISMATCH"):
        require_model_authorization(decision, action="MODEL_EVALUATION")


def test_self_contained_forged_decision_outside_trusted_path_is_rejected(tmp_path) -> None:
    original = json.loads((
        gate.REPOSITORY_ROOT / "runs/20261206_structural_diversity_r3_recovery_01/FINAL_GATE_DECISION.json"
    ).read_text(encoding="utf-8"))
    original["preliminary_decisions_preserved_not_authoritative"].append({"caller": "forged"})
    body = dict(original)
    body.pop("decision_commitment_sha256")
    original["decision_commitment_sha256"] = canonical_digest(body)
    path = tmp_path / "FORGED_PASS_R3.json"
    path.write_text(json.dumps(original), encoding="utf-8")
    with pytest.raises(RuntimeError, match="DECISION_PATH_MISMATCH"):
        require_model_authorization(path, action="MODEL_EVALUATION")
