from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256
import hmac
import json
from pathlib import Path
import shutil

import pytest

from research.remaining_workstreams_v1.metrics import MetricGridError, aggregate_method
from research.remaining_workstreams_v1.cohort import (
    MODEL_HASHES, canonical_bytes, digest, file_digest, validate_and_admit,
)
from research.canonical_reference_v1 import engineering_reference_spec
from research.independent_engine_v1.engineering import engineering_cases
from scripts.run_canonical_evaluation import _target_only_research_assessment


def references() -> dict[str, dict[str, object]]:
    return {
        "A": {"identifiable": True, "supported": True},
        "B": {"identifiable": True, "supported": False},
        "C": {"identifiable": False, "supported": False, "control_class": "CLEAN"},
    }


def row(case_id: str, **extra: object) -> dict[str, object]:
    return {"case_id": case_id, "method": "P0", "verdict": "DIAGNOSED_UNVERIFIED", **extra}


def test_candidate_generation_is_not_recall_at_three() -> None:
    result = aggregate_method([
        row("A", candidate_generation_recall=1, exact_identity_position=4, recall_at_1=0, recall_at_3=0),
        row("B", candidate_generation_recall=0, exact_identity_position=None, recall_at_1=0, recall_at_3=0),
        row("C", candidate_generation_recall=0),
    ], references(), method="P0")
    assert result["identifiable_denominator"] == 2
    assert result["candidate_generation_recall_numerator"] == 1
    assert result["recall_at_3_numerator"] == 0
    assert result["clean_control_denominator"] == 1


def test_reference_is_only_identifiability_authority() -> None:
    result = aggregate_method([
        row("A", identifiable=False), row("B"), row("C", identifiable=True),
    ], references(), method="P0")
    assert result["identifiable_denominator"] == 2


@pytest.mark.parametrize("rows", [
    [row("A"), row("B")],
    [row("A"), row("A"), row("B"), row("C")],
    [row("A"), row("B"), row("C"), row("D")],
])
def test_grid_rejects_missing_duplicate_and_extra(rows: list[dict[str, object]]) -> None:
    with pytest.raises(MetricGridError):
        aggregate_method(rows, references(), method="P0")


def test_clean_and_unsupported_are_retained() -> None:
    result = aggregate_method([
        row("A", verdict="VERIFIED_IN_SCOPE", exact_verified=1),
        row("B"), row("C"),
    ], references(), method="P0")
    assert result["registered_incident_denominator"] == 3
    assert result["supported_identifiable_denominator"] == 1
    assert result["correct_abstention_numerator"] == 2
    assert result["false_verification_numerator"] == 0


def test_all_registered_clean_controls_are_non_identifiable() -> None:
    cases = {
        case.case_id: case for case in engineering_cases()
        if case.case_id in {"ENG-EVENT-CLEAN", "ENG-F03-LEGITIMATE-MANY", "ENG-DOCUMENT-CLEAN"}
    }
    for case in cases.values():
        incident = {
            "incident_id": case.case_id,
            "source": {
                "connector_id": "IE1-ENGINEERING", "snapshot_id": "S",
                "snapshot_digest": "1" * 64, "catalog_digest": "2" * 64,
                "source_type": "SYNTHETIC_LOCAL",
            },
            "observed_sql": case.observed_sql,
            "contract": case.contract,
            "symptom": {
                "target_metric": case.contract["metrics"][0]["metric_id"],
                "state": "NO_OBSERVED_DISCREPANCY_IN_SCOPE",
                "observed_result_digest": "3" * 64,
                "authorized_expected_result": None,
            },
            "authorized_evidence": case.authorized_evidence,
            "registration": {
                "plan_id": "PLAN-" + case.case_id,
                "contract_version": case.contract["contract_id"],
                "registered_at_utc": "2026-12-09T00:00:00+00:00",
                "allowed_families": ["F01", "F02", "F03", "F04", "F05"],
            },
        }
        reference = engineering_reference_spec(case, incident)
        assert reference["identifiable"] is False
        assert reference["control_class"] == "CLEAN"


def _authority_documents(tmp_path: Path) -> tuple[Path, Path, bytes]:
    protocol = tmp_path / "protocol.json"
    protocol.write_text("{}\n", encoding="utf-8")
    source = tmp_path / "source.py"
    source.write_text("SOURCE = 'fixture'\n", encoding="utf-8")
    reference = tmp_path / "reference.py"
    reference.write_text("REFERENCE = 'fixture'\n", encoding="utf-8")
    model_dir = tmp_path / "runs/20261206_structural_diversity_r3_recovery_01/models"
    model_dir.mkdir(parents=True)
    project_root = Path(__file__).resolve().parents[1]
    for name in ("p1_logistic.joblib", "p2_lightgbm_ranker.joblib"):
        shutil.copy2(
            project_root / "runs/20261206_structural_diversity_r3_recovery_01/models" / name,
            model_dir / name,
        )
    body = {
        "schema_version": "datasentinel-cohort-manifest-1.0.0",
        "cohort_id": "DEV-01", "mode": "development",
        "classification": "EXPOSED_DEVELOPMENT_NOT_HOLDOUT",
        "schema": "dev_schema", "incident_inventory": ["A"],
        "source_provider": "research.independent_engine_v1.engineering.engineering_cases",
        "method_inventory": ["D0", "B1", "B2", "B3", "B4", "P0", "P1", "P2", "N1_CHALLENGER"],
        "dependency_components": ["COMP-1"], "sql_budget": 100,
        "retry_policy": "DEVELOPMENT_FIX_AND_RETEST",
        "runtime_sha256": "a" * 64, "model_hashes": MODEL_HASHES,
        "protocol_path": "protocol.json", "protocol_commitment_sha256": file_digest(protocol),
        "source_commitments": [{
            "id": "SOURCE-1", "path": "source.py", "sha256": file_digest(source),
        }],
        "reference_authority": {
            "independent_from_runtime": True, "constructor_path": "reference.py",
            "constructor_sha256": file_digest(reference),
        },
        "exposure_status": "EXPOSED_DEVELOPMENT", "evidence_publication": "AGGREGATE_ONLY",
    }
    manifest = {**body, "manifest_commitment_sha256": digest(body)}
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    key = b"development-authority-key"
    authority_body = {
        "authority_id": "AUTH-01", "authorized": True, "mode": "development",
        "manifest_commitment_sha256": manifest["manifest_commitment_sha256"],
        "maximum_sql_units": 100, "attempt_status": "UNCONSUMED",
        "expires_at_utc": "2026-12-31T00:00:00+00:00",
    }
    authority = {
        **authority_body,
        "authority_hmac_sha256": hmac.new(key, canonical_bytes(authority_body), sha256).hexdigest(),
    }
    authority_path = tmp_path / "authority.json"
    authority_path.write_text(json.dumps(authority), encoding="utf-8")
    return manifest_path, authority_path, key


def test_registered_development_authority_passes(tmp_path: Path) -> None:
    manifest, authority, key = _authority_documents(tmp_path)
    admitted, evidence = validate_and_admit(
        manifest, authority, requested_mode="development", authority_key=key,
        repository_root=tmp_path, current_runtime_sha256="a" * 64,
        now=datetime(2026, 12, 9, tzinfo=timezone.utc),
    )
    assert admitted.cohort_id == "DEV-01"
    assert admitted.source_provider == "research.independent_engine_v1.engineering.engineering_cases"
    assert evidence["status"] == "PASS"


def test_unallowlisted_provider_is_rejected(tmp_path: Path) -> None:
    manifest, authority, key = _authority_documents(tmp_path)
    value = json.loads(manifest.read_text(encoding="utf-8"))
    body = {key: item for key, item in value.items() if key != "manifest_commitment_sha256"}
    body["source_provider"] = "untrusted.module.callable"
    value = {**body, "manifest_commitment_sha256": digest(body)}
    manifest.write_text(json.dumps(value), encoding="utf-8")
    authority_value = json.loads(authority.read_text(encoding="utf-8"))
    authority_body = {
        name: item for name, item in authority_value.items() if name != "authority_hmac_sha256"
    }
    authority_body["manifest_commitment_sha256"] = value["manifest_commitment_sha256"]
    authority.write_text(json.dumps({
        **authority_body,
        "authority_hmac_sha256": hmac.new(key, canonical_bytes(authority_body), sha256).hexdigest(),
    }), encoding="utf-8")
    with pytest.raises(RuntimeError, match="COHORT_SOURCE_PROVIDER_NOT_ALLOWLISTED"):
        validate_and_admit(
            manifest, authority, requested_mode="development", authority_key=key,
            repository_root=tmp_path, current_runtime_sha256="a" * 64,
            now=datetime(2026, 12, 9, tzinfo=timezone.utc),
        )


def test_tampered_manifest_is_rejected(tmp_path: Path) -> None:
    manifest, authority, key = _authority_documents(tmp_path)
    value = json.loads(manifest.read_text(encoding="utf-8"))
    value["sql_budget"] = 99
    manifest.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(RuntimeError, match="COHORT_ADMISSION_REJECTED"):
        validate_and_admit(
            manifest, authority, requested_mode="development", authority_key=key,
            repository_root=tmp_path, current_runtime_sha256="a" * 64,
            now=datetime(2026, 12, 9, tzinfo=timezone.utc),
        )


def test_text_commitment_is_portable_across_git_newlines(tmp_path: Path) -> None:
    lf = tmp_path / "lf.py"
    crlf = tmp_path / "crlf.py"
    lf.write_bytes(b"x = 1\ny = 2\n")
    crlf.write_bytes(b"x = 1\r\ny = 2\r\n")
    assert file_digest(lf) == file_digest(crlf)


def test_binary_commitment_remains_raw_byte_sensitive(tmp_path: Path) -> None:
    first = tmp_path / "first.joblib"
    second = tmp_path / "second.joblib"
    first.write_bytes(b"binary\r\nbytes")
    second.write_bytes(b"binary\nbytes")
    assert file_digest(first) != file_digest(second)


def test_dockerfile_variant_is_portable_text(tmp_path: Path) -> None:
    first = tmp_path / "Dockerfile.runtime"
    first.write_bytes(b"FROM scratch\r\n")
    # Dockerfile variants use role suffixes instead of conventional text
    # extensions, but remain executable text and therefore portable.
    assert file_digest(first) == sha256(b"FROM scratch\n").hexdigest()


def test_target_only_accepts_recovery_but_exposes_harm() -> None:
    result = _target_only_research_assessment({
        "receipt_graph": {"valid": True},
        "proofs": [{
            "candidate_id": "C1", "receipt_ids": ["R1"],
            "target_was_discrepant": True, "intervention_changed": True,
            "independent_reference": True, "target_recovered": True,
            "protected_controls_passed": False,
        }],
    }, "C1")
    assert result["target_only_accepted"] is True
    assert result["harmful_target_restoring_acceptance"] is True
    assert result["trusted_product_verdict_issued"] is False


def test_target_only_rejects_invalid_receipt_graph() -> None:
    result = _target_only_research_assessment({
        "receipt_graph": {"valid": False},
        "proofs": [{
            "candidate_id": "C1", "receipt_ids": ["R1"],
            "target_was_discrepant": True, "intervention_changed": True,
            "independent_reference": True, "target_recovered": True,
            "protected_controls_passed": True,
        }],
    }, "C1")
    assert result["target_only_accepted"] is False


def test_n3_harmful_controls_are_registered_without_runtime_gold() -> None:
    cases = {
        case.case_id: case for case in engineering_cases()
        if case.case_id.startswith("ENG-N3-HARMFUL-")
    }
    assert len(cases) == 3
    assert all(case.family_class.startswith("F03_POSITIVE") for case in cases.values())
    assert all(case.expected_verdict == "DIAGNOSED_UNVERIFIED" for case in cases.values())
    assert all(case.contract["protected_metrics"] for case in cases.values())
