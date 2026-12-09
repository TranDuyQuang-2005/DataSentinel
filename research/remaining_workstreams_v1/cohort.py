"""Versioned cohort admission for the general-purpose evaluation runner."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import hmac
import json
from pathlib import Path
import re
from typing import Any, Mapping


ALLOWED_MODES = {
    "engineering-rehearsal",
    "development",
    "authorized-scientific-evaluation",
}
MODEL_HASHES = {
    "P1": "8c92deba157d423f6fbab2c7c3483a5b0ece535602b14fa7af6755a3017e626f",
    "P2": "de98bcd614ad387a47057d28d60db0c7a173c7d3a82b5f2ee79ad6fb9eef864b",
}
MODEL_PATHS = {
    "P1": "runs/20261206_structural_diversity_r3_recovery_01/models/p1_logistic.joblib",
    "P2": "runs/20261206_structural_diversity_r3_recovery_01/models/p2_lightgbm_ranker.joblib",
}
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")


def canonical_bytes(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str,
    ).encode("ascii")


def digest(value: Any) -> str:
    return sha256(canonical_bytes(value)).hexdigest()


_PORTABLE_TEXT_SUFFIXES = {
    ".css", ".csv", ".html", ".js", ".json", ".lock", ".md", ".py",
    ".sql", ".toml", ".txt", ".yaml", ".yml",
}


def file_digest(path: Path) -> str:
    """Hash executable text portably and binary evidence byte-for-byte.

    Git may materialize an identical text blob with CRLF on Windows. Source,
    protocol and configuration commitments therefore canonicalize newlines;
    models, archives and every other binary format retain raw-byte hashing.
    """

    raw = path.read_bytes()
    if path.suffix.lower() in _PORTABLE_TEXT_SUFFIXES or path.name.startswith("Dockerfile"):
        raw = raw.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    return sha256(raw).hexdigest()


def manifest_body(value: Mapping[str, Any]) -> dict[str, Any]:
    return {
        str(key): item for key, item in value.items()
        if key not in {"manifest_commitment_sha256", "authority_hmac_sha256"}
    }


@dataclass(frozen=True)
class AdmittedCohort:
    cohort_id: str
    mode: str
    classification: str
    schema: str
    case_ids: tuple[str, ...]
    methods: tuple[str, ...]
    sql_budget: int
    retry_policy: str
    manifest_commitment: str
    authority_id: str
    dependency_components: tuple[str, ...]
    publication: str
    source_provider: str


def _required_string(value: Mapping[str, Any], key: str) -> str:
    result = value.get(key)
    if not isinstance(result, str) or not result or not _ID.fullmatch(result):
        raise ValueError(f"COHORT_{key.upper()}_INVALID")
    return result


def _string_list(value: Mapping[str, Any], key: str, *, minimum: int = 1) -> tuple[str, ...]:
    raw = value.get(key)
    if not isinstance(raw, list) or len(raw) < minimum:
        raise ValueError(f"COHORT_{key.upper()}_INVALID")
    result = tuple(str(item) for item in raw)
    if len(result) != len(set(result)) or any(not _ID.fullmatch(item) for item in result):
        raise ValueError(f"COHORT_{key.upper()}_INVALID")
    return result


def validate_and_admit(
    manifest_path: Path,
    authority_path: Path,
    *,
    requested_mode: str,
    authority_key: bytes,
    repository_root: Path,
    current_runtime_sha256: str,
    now: datetime | None = None,
) -> tuple[AdmittedCohort, dict[str, Any]]:
    """Fail-closed admission of a registered cohort.

    Development authority is project-local and does not represent independent
    custody. Scientific mode additionally requires an explicit unconsumed
    one-shot authorization and independent-reference authority declaration.
    """

    if requested_mode not in ALLOWED_MODES:
        raise ValueError("COHORT_REQUESTED_MODE_INVALID")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    authority = json.loads(authority_path.read_text(encoding="utf-8"))
    if not isinstance(manifest, dict) or not isinstance(authority, dict):
        raise ValueError("COHORT_AUTHORITY_DOCUMENT_INVALID")
    body = manifest_body(manifest)
    commitment = digest(body)
    checks: dict[str, bool] = {
        "manifest_commitment_valid": hmac.compare_digest(
            str(manifest.get("manifest_commitment_sha256", "")), commitment,
        ),
        "authority_manifest_binding_valid": hmac.compare_digest(
            str(authority.get("manifest_commitment_sha256", "")), commitment,
        ),
        "authority_signature_valid": hmac.compare_digest(
            str(authority.get("authority_hmac_sha256", "")),
            hmac.new(authority_key, canonical_bytes({
                key: value for key, value in authority.items()
                if key != "authority_hmac_sha256"
            }), sha256).hexdigest(),
        ),
        "authorized": authority.get("authorized") is True,
        "mode_matches": manifest.get("mode") == requested_mode == authority.get("mode"),
        "runtime_version_matches": manifest.get("runtime_sha256") == current_runtime_sha256,
        "p1_hash_matches": manifest.get("model_hashes", {}).get("P1") == MODEL_HASHES["P1"],
        "p2_hash_matches": manifest.get("model_hashes", {}).get("P2") == MODEL_HASHES["P2"],
        "protocol_binding_present": isinstance(manifest.get("protocol_commitment_sha256"), str)
        and len(str(manifest.get("protocol_commitment_sha256"))) == 64,
        "source_commitments_present": isinstance(manifest.get("source_commitments"), list)
        and bool(manifest.get("source_commitments")),
        "reference_authority_declared": isinstance(manifest.get("reference_authority"), dict),
        "resource_projection_within_authority": int(manifest.get("sql_budget", -1)) > 0
        and int(manifest.get("sql_budget", -1)) <= int(authority.get("maximum_sql_units", -1)),
        "attempt_unconsumed": authority.get("attempt_status") == "UNCONSUMED",
        "exposure_status_valid": manifest.get("exposure_status") in {
            "EXPOSED_DEVELOPMENT", "REGISTERED_PRIVATE_UNOPENED",
        },
    }
    timestamp = now or datetime.now(timezone.utc)
    try:
        expires = datetime.fromisoformat(str(authority["expires_at_utc"]))
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        checks["authority_not_expired"] = timestamp <= expires
    except (KeyError, TypeError, ValueError):
        checks["authority_not_expired"] = False
    protocol_path = repository_root / str(manifest.get("protocol_path", ""))
    checks["protocol_file_hash_matches"] = bool(
        protocol_path.is_file()
        and file_digest(protocol_path) == manifest.get("protocol_commitment_sha256")
    )
    source_rows = manifest.get("source_commitments")
    checks["source_file_hashes_match"] = bool(
        isinstance(source_rows, list) and source_rows
        and all(
            isinstance(row, dict)
            and isinstance(row.get("path"), str)
            and (repository_root / row["path"]).is_file()
            and file_digest(repository_root / row["path"]) == row.get("sha256")
            for row in source_rows
        )
    )
    reference = manifest.get("reference_authority", {})
    reference_path = repository_root / str(reference.get("constructor_path", ""))
    checks["reference_constructor_hash_matches"] = bool(
        reference_path.is_file()
        and file_digest(reference_path) == reference.get("constructor_sha256")
    )
    checks["frozen_model_files_match"] = all(
        (repository_root / path).is_file()
        and file_digest(repository_root / path) == MODEL_HASHES[name]
        for name, path in MODEL_PATHS.items()
    )
    if requested_mode == "authorized-scientific-evaluation":
        checks.update({
            "scientific_one_shot_explicit": authority.get("one_shot_authorized") is True,
            "independent_reference_authority": manifest.get("reference_authority", {}).get(
                "independent_from_runtime"
            ) is True,
            "private_unopened_cohort": manifest.get("exposure_status") == "REGISTERED_PRIVATE_UNOPENED",
            "retry_policy_no_retry": manifest.get("retry_policy") == "ONE_SHOT_NO_RETRY",
        })
    if not all(checks.values()):
        failed = ",".join(sorted(key for key, passed in checks.items() if not passed))
        raise RuntimeError("COHORT_ADMISSION_REJECTED:" + failed)
    cases = _string_list(manifest, "incident_inventory")
    methods = _string_list(manifest, "method_inventory")
    components = _string_list(manifest, "dependency_components")
    source_provider = _required_string(manifest, "source_provider")
    from research.remaining_workstreams_v1.providers import allowed_provider_ids
    if source_provider not in allowed_provider_ids():
        raise RuntimeError("COHORT_SOURCE_PROVIDER_NOT_ALLOWLISTED")
    admitted = AdmittedCohort(
        cohort_id=_required_string(manifest, "cohort_id"),
        mode=requested_mode,
        classification=str(manifest["classification"]),
        schema=_required_string(manifest, "schema"),
        case_ids=cases,
        methods=methods,
        sql_budget=int(manifest["sql_budget"]),
        retry_policy=str(manifest["retry_policy"]),
        manifest_commitment=commitment,
        authority_id=_required_string(authority, "authority_id"),
        dependency_components=components,
        publication=str(manifest.get("evidence_publication", "AGGREGATE_ONLY")),
        source_provider=source_provider,
    )
    return admitted, {
        "schema_version": "datasentinel-cohort-authority-validation-1.0.0",
        "claim_status": "MEASURED",
        "cohort_id": admitted.cohort_id,
        "requested_mode": requested_mode,
        "authority_id": admitted.authority_id,
        "checks": checks,
        "status": "PASS",
        "independent_custody_claimed": False,
    }
