"""Pure policy core for the locked six-world common-pool evaluation.

This module does not connect to PostgreSQL, load a model, or write an
experimental artefact.  It defines the method boundaries, validates one
outcome-blind candidate pool per world, materializes the exact 6 x 8 grid, and
keeps task-specific denominators separate.  Database execution, model loading,
and evaluator-only references must be supplied by an outer runner.

The six current configurable worlds do not have admitted causal references.
An empty candidate pool is therefore a valid input and produces honest
``UNSUPPORTED`` rows for causal methods instead of inventing a candidate.
"""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
from hashlib import sha256
import json
from math import isfinite
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence


METHODS = ("D0", "B1", "B2", "B3", "B4", "P0", "P1", "P2")
ROW_STATUSES = (
    "ACTUAL_EXECUTION",
    "TERMINAL_DECISION",
    "UNSUPPORTED",
    "NOT_APPLICABLE",
    "NOT_RUN",
    "ERROR",
)

WORLD_STATES = {
    "PRC2-CONFIG-COMPOSITE-DISCREPANT": "TARGET_DISCREPANT",
    "PRC2-CONFIG-COMPOSITE-CLEAN": "CLEAN",
    "PRC2-CONFIG-COMPOSITE-PROTECTED-ONLY": "PROTECTED_ONLY_DISCREPANCY",
    "PRC2-CONFIG-EVENT-DISCREPANT": "TARGET_DISCREPANT",
    "PRC2-CONFIG-EVENT-CLEAN-EXCEPTION": "VALID_EXCEPTION",
    "PRC2-CONFIG-EVENT-INSUFFICIENT": "UNKNOWN_STALE",
}

TERMINAL_OUTCOMES = {
    "CLEAN": "NO_OBSERVED_DISCREPANCY_IN_SCOPE",
    "PROTECTED_ONLY_DISCREPANCY": "TARGET_CLEAN_OTHER_DISCREPANCY",
    "VALID_EXCEPTION": "VALID_EXCEPTION",
    "UNKNOWN_STALE": "UNKNOWN_STALE_REFERENCE",
}

HISTORICAL_GRID_SOURCE = (
    "runs/20261207_prerelease_research_product_ssiic_closure_v2_01/"
    "CORE_48_ROW_GRID_ACCOUNTING.json"
)

_ALLOWED_FAMILIES = {"F01", "F02", "F03", "F04", "F05"}
_IDENTITY_FIELDS = (
    "incident_public_digest",
    "family",
    "mechanism",
    "operator_path",
    "resolved_objects",
    "relation_roles",
    "details",
)
_FORBIDDEN_RUNTIME_KEYS = {
    "answer",
    "correct_sql",
    "expected_verdict",
    "fault_family",
    "gold",
    "gold_label",
    "hidden_answer",
    "label",
    "private_label",
    "reference_sql",
    "repair_sql",
    "selected_candidate",
}


class CommonPoolError(ValueError):
    """The locked common-pool input or output is invalid."""


class GridValidationError(CommonPoolError):
    """The result is not the exact locked 48-row grid."""


@dataclass(frozen=True)
class TrustedReferenceStore:
    """Protocol-pinned evaluator-only causal-reference authority.

    A caller-supplied reference mapping is never authoritative.  The store is
    loaded only after its complete commitment has been matched to the locked
    protocol, and every pointer must resolve to one exact content-addressed
    admission record.  The store is evaluator custody and must not be mounted
    into the runtime candidate generator or verifier.
    """

    run_id: str
    protocol_id: str
    authority_issuer: str
    store_commitment_sha256: str
    records: Mapping[str, Mapping[str, Any]]


@dataclass(frozen=True)
class VerificationRequest:
    """Public, outcome-blind request passed to a research verifier.

    ``requested_method`` records the experimental arm.  ``verifier_policy``
    records the actual decision rule.  P1 and P2 therefore use their own order
    while still receiving ``P0_BCRV`` as the verifier policy.
    """

    world_id: str
    incident_id: str
    requested_method: str
    verifier_policy: str
    ordered_candidate_ids: tuple[str, ...]
    candidates: tuple[Mapping[str, Any], ...]
    candidate_pool_commitment_sha256: str
    max_candidates: int
    product_verdict_authority: bool


Verifier = Callable[[VerificationRequest], Mapping[str, Any]]
FrozenRanker = Callable[[Sequence[Mapping[str, Any]]], Mapping[str, Any] | Sequence[str]]


def _canonical_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        default=str,
    ).encode("ascii")


def _digest(value: Any) -> str:
    return sha256(_canonical_bytes(value)).hexdigest()


def _is_sha256(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(
        character in "0123456789abcdef" for character in value.lower()
    )


def load_trusted_reference_store(
    path: Path,
    *,
    expected_run_id: str,
    expected_protocol_id: str,
    expected_store_commitment_sha256: str,
) -> TrustedReferenceStore:
    """Load a private store only when its exact protocol commitment matches."""

    try:
        value = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise CommonPoolError("TRUSTED_REFERENCE_STORE_UNREADABLE") from exc
    if not isinstance(value, Mapping):
        raise CommonPoolError("TRUSTED_REFERENCE_STORE_NOT_A_MAPPING")
    required = {
        "schema_version", "claim_status", "run_id", "protocol_id",
        "authority_issuer", "records", "store_commitment_sha256",
    }
    if set(value) != required:
        raise CommonPoolError("TRUSTED_REFERENCE_STORE_SCHEMA_INVALID")
    if value.get("schema_version") != "datasentinel-trusted-causal-reference-store-1.0.0":
        raise CommonPoolError("TRUSTED_REFERENCE_STORE_VERSION_INVALID")
    if value.get("claim_status") != "MEASURED":
        raise CommonPoolError("TRUSTED_REFERENCE_STORE_STATUS_INVALID")
    if value.get("run_id") != expected_run_id or value.get("protocol_id") != expected_protocol_id:
        raise CommonPoolError("TRUSTED_REFERENCE_STORE_PROTOCOL_BINDING_INVALID")
    if not _is_sha256(expected_store_commitment_sha256):
        raise CommonPoolError("TRUSTED_REFERENCE_STORE_EXPECTED_COMMITMENT_INVALID")
    body = {key: deepcopy(item) for key, item in value.items() if key != "store_commitment_sha256"}
    actual_commitment = _digest(body)
    if (
        value.get("store_commitment_sha256") != actual_commitment
        or actual_commitment != expected_store_commitment_sha256
    ):
        raise CommonPoolError("TRUSTED_REFERENCE_STORE_COMMITMENT_MISMATCH")
    issuer = value.get("authority_issuer")
    if not isinstance(issuer, str) or not issuer:
        raise CommonPoolError("TRUSTED_REFERENCE_STORE_ISSUER_INVALID")
    rows = value.get("records")
    if not isinstance(rows, list) or not rows:
        raise CommonPoolError("TRUSTED_REFERENCE_STORE_RECORDS_INVALID")
    by_id: dict[str, dict[str, Any]] = {}
    for raw in rows:
        if not isinstance(raw, Mapping):
            raise CommonPoolError("TRUSTED_REFERENCE_RECORD_NOT_A_MAPPING")
        record = deepcopy(dict(raw))
        record_id = str(record.get("authority_record_id", ""))
        if not record_id or record_id in by_id:
            raise CommonPoolError("TRUSTED_REFERENCE_RECORD_ID_MISSING_OR_DUPLICATE")
        declared = record.get("authority_record_sha256")
        record_body = {key: item for key, item in record.items() if key != "authority_record_sha256"}
        if not _is_sha256(declared) or declared != _digest(record_body):
            raise CommonPoolError("TRUSTED_REFERENCE_RECORD_COMMITMENT_INVALID:" + record_id)
        by_id[record_id] = record
    return TrustedReferenceStore(
        run_id=str(value["run_id"]),
        protocol_id=str(value["protocol_id"]),
        authority_issuer=str(issuer),
        store_commitment_sha256=actual_commitment,
        records=by_id,
    )


def _walk_keys(value: Any) -> set[str]:
    found: set[str] = set()
    if isinstance(value, Mapping):
        for key, item in value.items():
            found.add(str(key).lower())
            found.update(_walk_keys(item))
    elif isinstance(value, (list, tuple)):
        for item in value:
            found.update(_walk_keys(item))
    return found


def candidate_id_for_identity(candidate: Mapping[str, Any]) -> tuple[str, str]:
    """Return the independent-engine candidate ID and full identity digest."""

    if not isinstance(candidate, Mapping):
        raise CommonPoolError("CANDIDATE_NOT_A_MAPPING")
    strings = ("incident_public_digest", "family", "mechanism", "operator_path")
    if any(not isinstance(candidate.get(field), str) or not candidate.get(field) for field in strings):
        raise CommonPoolError("CANDIDATE_IDENTITY_STRING_INVALID")
    if not _is_sha256(candidate["incident_public_digest"]):
        raise CommonPoolError("CANDIDATE_PUBLIC_DIGEST_INVALID")
    if str(candidate["family"]) not in _ALLOWED_FAMILIES:
        raise CommonPoolError("CANDIDATE_FAMILY_INVALID")
    objects = candidate.get("resolved_objects")
    roles = candidate.get("relation_roles")
    details = candidate.get("details")
    if (
        not isinstance(objects, list)
        or not all(isinstance(item, str) and item for item in objects)
        or not isinstance(roles, list)
        or not all(isinstance(item, str) and item for item in roles)
        or not isinstance(details, Mapping)
    ):
        raise CommonPoolError("CANDIDATE_OBJECT_ROLE_OR_DETAILS_INVALID")
    if objects != sorted(set(objects)) or roles != sorted(set(roles)):
        raise CommonPoolError("CANDIDATE_OBJECT_OR_ROLE_INVENTORY_NOT_CANONICAL")
    identity = {
        "incident_public_digest": str(candidate["incident_public_digest"]),
        "family": str(candidate["family"]),
        "mechanism": str(candidate["mechanism"]),
        "operator_path": str(candidate["operator_path"]),
        "resolved_objects": list(objects),
        "relation_roles": list(roles),
        "details": deepcopy(dict(details)),
    }
    commitment = _digest(identity)
    return "IE1-C-" + commitment[:32].upper(), commitment


def canonical_candidate(candidate: Mapping[str, Any]) -> dict[str, Any]:
    """Validate and copy a public, pre-replay candidate."""

    forbidden = sorted(_walk_keys(candidate).intersection(_FORBIDDEN_RUNTIME_KEYS))
    if forbidden:
        raise CommonPoolError("CANDIDATE_FORBIDDEN_ANSWER_FIELDS:" + ",".join(forbidden))
    candidate_id, commitment = candidate_id_for_identity(candidate)
    if candidate.get("candidate_id") != candidate_id:
        raise CommonPoolError("CANDIDATE_IDENTITY_COMMITMENT_MISMATCH")
    declared = candidate.get("candidate_commitment_sha256")
    if declared is not None and declared != commitment:
        raise CommonPoolError("CANDIDATE_DECLARED_COMMITMENT_MISMATCH")
    score = candidate.get("technical_score")
    if isinstance(score, bool):
        raise CommonPoolError("CANDIDATE_TECHNICAL_SCORE_INVALID")
    try:
        numeric_score = float(score)
    except (TypeError, ValueError) as exc:
        raise CommonPoolError("CANDIDATE_TECHNICAL_SCORE_INVALID") from exc
    if not isfinite(numeric_score):
        raise CommonPoolError("CANDIDATE_TECHNICAL_SCORE_INVALID")
    result = deepcopy(dict(candidate))
    result["technical_score"] = numeric_score
    result["candidate_commitment_sha256"] = commitment
    return result


def candidate_pool_commitment(candidates: Sequence[Mapping[str, Any]]) -> tuple[str, tuple[dict[str, Any], ...]]:
    """Validate a candidate set and return its order-independent commitment."""

    canonical = tuple(canonical_candidate(candidate) for candidate in candidates)
    ids = [str(candidate["candidate_id"]) for candidate in canonical]
    if len(ids) != len(set(ids)):
        raise CommonPoolError("DUPLICATE_CANDIDATE_ID")
    identities = [
        {
            field: deepcopy(candidate[field])
            for field in (*_IDENTITY_FIELDS, "candidate_id", "candidate_commitment_sha256")
        }
        for candidate in sorted(canonical, key=lambda row: str(row["candidate_id"]))
    ]
    return _digest(identities), canonical


def _world_state(world: Mapping[str, Any]) -> str:
    value = world.get("detection_state")
    if value is None and isinstance(world.get("detection"), Mapping):
        value = world["detection"].get("state")
    return str(value or "")


def _world_identity_commitment(world: Mapping[str, Any]) -> str:
    identity = world.get("world_identity")
    required = {
        "world_id", "incident_id", "source_snapshot_id",
        "public_incident_sha256", "contract_digest", "catalog_digest",
    }
    if not isinstance(identity, Mapping) or set(identity) != required:
        raise CommonPoolError("WORLD_IDENTITY_SCHEMA_INVALID")
    if identity.get("world_id") != world.get("world_id") or identity.get("incident_id") != world.get("incident_id"):
        raise CommonPoolError("WORLD_IDENTITY_PRIMARY_BINDING_INVALID")
    if any(not isinstance(identity.get(name), str) or not identity.get(name) for name in required):
        raise CommonPoolError("WORLD_IDENTITY_VALUE_INVALID")
    for name in ("public_incident_sha256", "contract_digest", "catalog_digest"):
        if not _is_sha256(identity.get(name)):
            raise CommonPoolError("WORLD_IDENTITY_DIGEST_INVALID:" + name)
    return _digest(dict(identity))


def _validate_worlds(
    worlds: Sequence[Mapping[str, Any]],
    trusted_reference_store: TrustedReferenceStore | None = None,
) -> list[dict[str, Any]]:
    if len(worlds) != len(WORLD_STATES):
        raise CommonPoolError("COMMON_POOL_REQUIRES_EXACTLY_SIX_WORLDS")
    by_id: dict[str, dict[str, Any]] = {}
    incidents: set[str] = set()
    for raw in worlds:
        if not isinstance(raw, Mapping):
            raise CommonPoolError("WORLD_NOT_A_MAPPING")
        world_id = str(raw.get("world_id", ""))
        if world_id not in WORLD_STATES or world_id in by_id:
            raise CommonPoolError("WORLD_ID_MISSING_DUPLICATE_OR_UNEXPECTED")
        incident_id = str(raw.get("incident_id", ""))
        if not incident_id or incident_id in incidents:
            raise CommonPoolError("INCIDENT_ID_MISSING_OR_DUPLICATE")
        state = _world_state(raw)
        if state != WORLD_STATES[world_id]:
            raise CommonPoolError("WORLD_DETECTION_STATE_MISMATCH:" + world_id)
        pool_commitment, candidates = candidate_pool_commitment(raw.get("candidates", ()))
        reference = _validate_admitted_reference(
            raw.get("causal_reference"),
            candidates,
            world=raw,
            trusted_reference_store=trusted_reference_store,
        )
        business_scores = raw.get("business_scores")
        if business_scores is not None and not isinstance(business_scores, Mapping):
            raise CommonPoolError("BUSINESS_SCORES_NOT_A_MAPPING")
        value = deepcopy(dict(raw))
        value.update({
            "world_id": world_id,
            "incident_id": incident_id,
            "detection_state": state,
            "candidates": [deepcopy(candidate) for candidate in candidates],
            "candidate_pool_commitment_sha256": pool_commitment,
            "causal_reference": reference,
            "business_scores": None if business_scores is None else dict(business_scores),
        })
        by_id[world_id] = value
        incidents.add(incident_id)
    if set(by_id) != set(WORLD_STATES):
        raise CommonPoolError("LOCKED_WORLD_INVENTORY_INCOMPLETE")
    return [by_id[world_id] for world_id in WORLD_STATES]


def _validate_admitted_reference(
    reference: Any,
    candidates: Sequence[Mapping[str, Any]],
    *,
    world: Mapping[str, Any],
    trusted_reference_store: TrustedReferenceStore | None,
) -> dict[str, Any] | None:
    if reference is None:
        return None
    if not isinstance(reference, Mapping):
        raise CommonPoolError("CAUSAL_REFERENCE_NOT_A_MAPPING")
    required_pointer = {"status", "authority_record_id", "authority_record_sha256"}
    if set(reference) != required_pointer or reference.get("status") != "TRUSTED_ADMISSION_POINTER":
        raise CommonPoolError("CAUSAL_REFERENCE_POINTER_SCHEMA_INVALID")
    if trusted_reference_store is None:
        raise CommonPoolError("TRUSTED_REFERENCE_STORE_REQUIRED")
    record_id = str(reference.get("authority_record_id", ""))
    record = trusted_reference_store.records.get(record_id)
    if record is None:
        raise CommonPoolError("CAUSAL_REFERENCE_AUTHORITY_RECORD_MISSING")
    if reference.get("authority_record_sha256") != record.get("authority_record_sha256"):
        raise CommonPoolError("CAUSAL_REFERENCE_AUTHORITY_RECORD_MISMATCH")
    required_record = {
        "schema_version", "claim_status", "status", "authority_record_id",
        "authority_record_sha256", "authority_issuer", "authority_scope",
        "source_run_id", "source_group_id", "source_snapshot_id", "world_id",
        "incident_id", "world_identity_sha256", "exact_candidate_id",
        "candidate_identity_sha256", "admission_id", "admission_record_sha256",
        "causal_proof_id", "causal_proof_commitment_sha256",
        "evidence_commitment_sha256", "reference_result_commitment_sha256",
        "anchor_id", "anchor_commitment_sha256", "anchor_classification",
    }
    if set(record) != required_record:
        raise CommonPoolError("CAUSAL_REFERENCE_AUTHORITY_SCHEMA_INVALID")
    if (
        record.get("schema_version") != "datasentinel-trusted-causal-reference-record-1.0.0"
        or record.get("claim_status") != "MEASURED"
        or record.get("status") != "ADMITTED_CAUSAL_REFERENCE_V2"
        or record.get("authority_issuer") != trusted_reference_store.authority_issuer
        or record.get("authority_scope") != "R3_VALIDATION_DEVELOPMENT_EVALUATION_ONLY"
    ):
        raise CommonPoolError("CAUSAL_REFERENCE_AUTHORITY_NOT_ADMITTED")
    if record.get("authority_record_id") != record_id:
        raise CommonPoolError("CAUSAL_REFERENCE_AUTHORITY_ID_INVALID")
    if record.get("world_id") != world.get("world_id") or record.get("incident_id") != world.get("incident_id"):
        raise CommonPoolError("CAUSAL_REFERENCE_WORLD_IDENTITY_MISMATCH")
    if record.get("source_snapshot_id") != world.get("world_identity", {}).get("source_snapshot_id"):
        raise CommonPoolError("CAUSAL_REFERENCE_SNAPSHOT_MISMATCH")
    if record.get("world_identity_sha256") != _world_identity_commitment(world):
        raise CommonPoolError("CAUSAL_REFERENCE_WORLD_COMMITMENT_MISMATCH")
    digest_fields = {
        "candidate_identity_sha256", "admission_record_sha256",
        "causal_proof_commitment_sha256", "evidence_commitment_sha256",
        "reference_result_commitment_sha256", "anchor_commitment_sha256",
    }
    if any(not _is_sha256(record.get(name)) for name in digest_fields):
        raise CommonPoolError("CAUSAL_REFERENCE_EVIDENCE_DIGEST_INVALID")
    for name in ("exact_candidate_id", "admission_id", "causal_proof_id", "anchor_id"):
        if not isinstance(record.get(name), str) or not record.get(name):
            raise CommonPoolError("CAUSAL_REFERENCE_EVIDENCE_ID_INVALID:" + name)
    by_id = {str(candidate["candidate_id"]): candidate for candidate in candidates}
    candidate_id = str(record.get("exact_candidate_id", ""))
    candidate = by_id.get(candidate_id)
    if candidate is not None and record.get("candidate_identity_sha256") != candidate["candidate_commitment_sha256"]:
        raise CommonPoolError("CAUSAL_REFERENCE_IDENTITY_COMMITMENT_MISMATCH")
    return {
        "status": "ADMITTED_CAUSAL_REFERENCE_V2",
        "authority_record_id": record_id,
        "authority_record_sha256": str(record["authority_record_sha256"]),
        "exact_candidate_id": candidate_id,
        "candidate_identity_sha256": str(record["candidate_identity_sha256"]),
        "candidate_present_in_generated_pool": candidate is not None,
        "admission_id": str(record["admission_id"]),
        "causal_proof_id": str(record["causal_proof_id"]),
        "anchor_id": str(record["anchor_id"]),
    }


def _technical_order(candidates: Sequence[Mapping[str, Any]]) -> list[str]:
    return [
        str(candidate["candidate_id"])
        for candidate in sorted(
            candidates,
            key=lambda candidate: (
                -float(candidate["technical_score"]),
                str(candidate["operator_path"]),
                str(candidate["candidate_id"]),
            ),
        )
    ]


def _fixed_multi_constraint_order(candidates: Sequence[Mapping[str, Any]]) -> list[str]:
    family_order = {family: index for index, family in enumerate(("F01", "F02", "F03", "F04", "F05"))}
    return [
        str(candidate["candidate_id"])
        for candidate in sorted(
            candidates,
            key=lambda candidate: (
                family_order[str(candidate["family"])],
                str(candidate["operator_path"]),
                str(candidate["candidate_id"]),
            ),
        )
    ]


def _business_order(
    candidates: Sequence[Mapping[str, Any]],
    scores: Mapping[str, Any] | None,
) -> list[str]:
    if scores is None:
        raise CommonPoolError("BUSINESS_CONTEXT_SCORE_UNAVAILABLE")
    ids = {str(candidate["candidate_id"]) for candidate in candidates}
    if set(map(str, scores)) != ids:
        raise CommonPoolError("BUSINESS_SCORE_CANDIDATE_SET_MISMATCH")
    numeric: dict[str, float] = {}
    for candidate_id, raw in scores.items():
        if isinstance(raw, bool):
            raise CommonPoolError("BUSINESS_SCORE_INVALID")
        try:
            value = float(raw)
        except (TypeError, ValueError) as exc:
            raise CommonPoolError("BUSINESS_SCORE_INVALID") from exc
        if not isfinite(value):
            raise CommonPoolError("BUSINESS_SCORE_INVALID")
        numeric[str(candidate_id)] = value
    technical = {str(candidate["candidate_id"]): float(candidate["technical_score"]) for candidate in candidates}
    return sorted(ids, key=lambda candidate_id: (-numeric[candidate_id], -technical[candidate_id], candidate_id))


def _ranker_order(
    method: str,
    candidates: Sequence[Mapping[str, Any]],
    ranker: FrozenRanker | None,
) -> tuple[list[str], str, bool, str | None, str | None]:
    p0_order = _technical_order(candidates)
    if ranker is None:
        return p0_order, "P0", False, "FROZEN_RANKER_UNAVAILABLE", None
    try:
        response = ranker(deepcopy(list(candidates)))
        if isinstance(response, Mapping):
            compatible = response.get("compatible") is True
            order_value = response.get("ordered_candidate_ids", response.get("ranked_candidate_ids", ()))
            reason = str(response.get("reason", "RANKER_DECLARED_INCOMPATIBLE"))
            model_sha256 = response.get("model_sha256")
        else:
            compatible = True
            order_value = response
            reason = ""
            model_sha256 = None
        if not isinstance(order_value, (list, tuple)):
            raise CommonPoolError("RANKER_ORDER_NOT_A_SEQUENCE")
        order = [str(value) for value in order_value]
        ids = {str(candidate["candidate_id"]) for candidate in candidates}
        if not compatible or len(order) != len(set(order)) or set(order) != ids:
            return p0_order, "P0", False, reason or "RANKER_CANDIDATE_SET_MISMATCH", (
                str(model_sha256) if model_sha256 else None
            )
        return order, method, True, None, str(model_sha256) if model_sha256 else None
    except Exception as exc:
        return (
            p0_order,
            "P0",
            False,
            "RANKER_ERROR:" + type(exc).__name__ + ":" + str(exc),
            None,
        )


def _base_row(world: Mapping[str, Any], method: str) -> dict[str, Any]:
    return {
        "world_id": world["world_id"],
        "incident_id": world["incident_id"],
        "method": method,
        "detection_state": world["detection_state"],
        "candidate_count": len(world["candidates"]),
        "candidate_pool_commitment_sha256": world["candidate_pool_commitment_sha256"],
        "ranked_candidate_ids": [],
        "selected_candidate_id": None,
        "final_verdict": None,
        "effective_method": method,
        "fallback_to_p0": False,
        "fallback_reason": None,
        "ranking_counted_as_requested_method": False,
        "model_sha256": None,
        "verifier_policy": None,
        "product_verdict_authority": method in {"P0", "P1", "P2"},
        "historical_source": HISTORICAL_GRID_SOURCE,
        "historical_status": "MEASURED" if method == "D0" else "NOT_RUN",
        "historical_measurement_changed": False,
    }


def _invoke_verifier(
    row: dict[str, Any],
    world: Mapping[str, Any],
    verifier: Verifier | None,
    *,
    policy: str,
    order: Sequence[str],
    max_candidates: int,
    product_authority: bool,
) -> dict[str, Any]:
    row.update({
        "ranked_candidate_ids": list(order),
        "verifier_policy": policy,
        "product_verdict_authority": product_authority,
    })
    if verifier is None:
        row.update({"status": "NOT_RUN", "reason": "VERIFIER_NOT_PROVIDED"})
        return row
    request = VerificationRequest(
        world_id=str(world["world_id"]),
        incident_id=str(world["incident_id"]),
        requested_method=str(row["method"]),
        verifier_policy=policy,
        ordered_candidate_ids=tuple(order),
        candidates=tuple(deepcopy(world["candidates"])),
        candidate_pool_commitment_sha256=str(world["candidate_pool_commitment_sha256"]),
        max_candidates=max_candidates,
        product_verdict_authority=product_authority,
    )
    try:
        response = verifier(request)
        if not isinstance(response, Mapping):
            raise CommonPoolError("VERIFIER_RESPONSE_NOT_A_MAPPING")
        status = str(response.get("status", "ACTUAL_EXECUTION"))
        if status not in ROW_STATUSES or status == "TERMINAL_DECISION":
            raise CommonPoolError("VERIFIER_ROW_STATUS_INVALID")
        selected = response.get("selected_candidate_id")
        if selected is not None and str(selected) not in set(order):
            raise CommonPoolError("VERIFIER_SELECTED_CANDIDATE_OUTSIDE_POOL")
        verdict = response.get("verdict")
        if status == "ACTUAL_EXECUTION" and (not isinstance(verdict, str) or not verdict):
            raise CommonPoolError("ACTUAL_VERIFIER_EXECUTION_REQUIRES_VERDICT")
        receipt_ids = response.get("receipt_ids", [])
        if not isinstance(receipt_ids, list) or not all(isinstance(value, str) for value in receipt_ids):
            raise CommonPoolError("VERIFIER_RECEIPT_IDS_INVALID")
        row.update({
            "status": status,
            "final_verdict": verdict if isinstance(verdict, str) else None,
            "selected_candidate_id": None if selected is None else str(selected),
            "receipt_ids": list(receipt_ids),
            "reason": str(response.get("reason", "")),
        })
    except Exception as exc:
        row.update({
            "status": "ERROR",
            "reason": "VERIFIER_ERROR:" + type(exc).__name__ + ":" + str(exc),
        })
    return row


def _run_method(
    world: Mapping[str, Any],
    method: str,
    verifiers: Mapping[str, Verifier],
    rankers: Mapping[str, FrozenRanker],
) -> dict[str, Any]:
    row = _base_row(world, method)
    state = str(world["detection_state"])
    if method == "D0":
        row.update({
            "status": "ACTUAL_EXECUTION",
            "reason": "DETECTION_ONLY_NO_RCA_OR_REPLAY",
            "detection_outcome": state,
            "effective_method": "D0",
        })
        return row
    if state in TERMINAL_OUTCOMES:
        row.update({
            "status": "TERMINAL_DECISION",
            "reason": "LOCKED_TERMINAL_WORLD_RULE",
            "final_verdict": TERMINAL_OUTCOMES[state],
            "effective_method": method,
        })
        return row
    if not world["candidates"]:
        row.update({
            "status": "UNSUPPORTED",
            "reason": "NO_ADMITTED_CAUSAL_CANDIDATE_POOL",
            "effective_method": method,
        })
        return row

    candidates = world["candidates"]
    technical_order = _technical_order(candidates)
    if method == "B1":
        row.update({
            "status": "ACTUAL_EXECUTION",
            "reason": "STRONG_TYPED_TECHNICAL_ONLY_RANKING",
            "ranked_candidate_ids": technical_order,
            "final_verdict": "RANKED_HYPOTHESES_ONLY",
            "ranking_counted_as_requested_method": True,
        })
        return row
    if method == "B2":
        try:
            order = _business_order(candidates, world.get("business_scores"))
            row.update({
                "status": "ACTUAL_EXECUTION",
                "reason": "BUSINESS_AWARE_DETERMINISTIC_PRE_REPLAY_RANKING",
                "ranked_candidate_ids": order,
                "final_verdict": "RANKED_HYPOTHESES_ONLY",
                "ranking_counted_as_requested_method": True,
            })
        except CommonPoolError as exc:
            row.update({"status": "UNSUPPORTED", "reason": str(exc)})
        return row
    if method == "B3":
        return _invoke_verifier(
            row,
            world,
            verifiers.get("B3_TARGET_ONLY"),
            policy="B3_TARGET_ONLY",
            order=technical_order,
            max_candidates=1,
            product_authority=False,
        )
    if method == "B4":
        order = _fixed_multi_constraint_order(candidates)
        return _invoke_verifier(
            row,
            world,
            verifiers.get("B4_FIXED_MULTI_CONSTRAINT"),
            policy="B4_FIXED_MULTI_CONSTRAINT",
            order=order,
            max_candidates=len(order),
            product_authority=False,
        )

    order = technical_order
    if method in {"P1", "P2"}:
        order, effective, counted, fallback, model_sha256 = _ranker_order(
            method, candidates, rankers.get(method)
        )
        row.update({
            "effective_method": effective,
            "fallback_to_p0": effective == "P0",
            "fallback_reason": fallback,
            "ranking_counted_as_requested_method": counted,
            "model_sha256": model_sha256,
        })
    else:
        row["ranking_counted_as_requested_method"] = True
    return _invoke_verifier(
        row,
        world,
        verifiers.get("P0_BCRV"),
        policy="P0_BCRV",
        order=order,
        max_candidates=len(order),
        product_authority=True,
    )


def validate_exact_grid(rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Require exactly one allowed-status row for each locked world/method pair."""

    expected = {(world_id, method) for world_id in WORLD_STATES for method in METHODS}
    counts: dict[tuple[str, str], int] = {}
    unexpected: list[tuple[str, str]] = []
    for row in rows:
        if not isinstance(row, Mapping):
            raise GridValidationError("GRID_ROW_NOT_A_MAPPING")
        key = (str(row.get("world_id", "")), str(row.get("method", "")))
        counts[key] = counts.get(key, 0) + 1
        if key not in expected:
            unexpected.append(key)
        if str(row.get("status", "")) not in ROW_STATUSES:
            raise GridValidationError("GRID_ROW_STATUS_INVALID:" + repr(key))
    duplicates = sorted(key for key, count in counts.items() if count > 1)
    missing = sorted(expected - set(counts))
    if unexpected or duplicates or missing or len(rows) != len(expected):
        raise GridValidationError(
            "GRID_NOT_EXACT_48:"
            + json.dumps(
                {"duplicates": duplicates, "missing": missing, "unexpected": sorted(unexpected)},
                sort_keys=True,
            )
        )
    for world_id in WORLD_STATES:
        world_rows = [row for row in rows if row["world_id"] == world_id]
        commitments = {str(row.get("candidate_pool_commitment_sha256", "")) for row in world_rows}
        counts_for_world = {int(row.get("candidate_count", -1)) for row in world_rows}
        if len(commitments) != 1 or not all(_is_sha256(value) for value in commitments):
            raise GridValidationError("CANDIDATE_POOL_COMMITMENT_DRIFT:" + world_id)
        if len(counts_for_world) != 1:
            raise GridValidationError("CANDIDATE_POOL_COUNT_DRIFT:" + world_id)
    return {
        "expected_rows": len(expected),
        "actual_rows": len(rows),
        "exact_grid": True,
        "status_counts": {
            status: sum(str(row["status"]) == status for row in rows)
            for status in ROW_STATUSES
        },
    }


def validate_complete_grid(
    rows: Sequence[Mapping[str, Any]],
    *,
    expected_world_ids: Sequence[str],
    methods: Sequence[str] = METHODS,
) -> dict[str, Any]:
    """Validate an arbitrary protocol-locked world x method grid.

    Unlike :func:`validate_exact_grid`, this function does not alter the
    historical six-world invariant.  It is used by a separately locked
    development evaluation whose complete world inventory is committed before
    execution.
    """

    world_ids = tuple(map(str, expected_world_ids))
    method_ids = tuple(map(str, methods))
    if not world_ids or len(world_ids) != len(set(world_ids)):
        raise GridValidationError("DEVELOPMENT_WORLD_INVENTORY_INVALID")
    if not method_ids or len(method_ids) != len(set(method_ids)):
        raise GridValidationError("DEVELOPMENT_METHOD_INVENTORY_INVALID")
    expected = {(world_id, method) for world_id in world_ids for method in method_ids}
    counts: dict[tuple[str, str], int] = {}
    unexpected: list[tuple[str, str]] = []
    for row in rows:
        if not isinstance(row, Mapping):
            raise GridValidationError("GRID_ROW_NOT_A_MAPPING")
        key = (str(row.get("world_id", "")), str(row.get("method", "")))
        counts[key] = counts.get(key, 0) + 1
        if key not in expected:
            unexpected.append(key)
        if str(row.get("status", "")) not in ROW_STATUSES:
            raise GridValidationError("GRID_ROW_STATUS_INVALID:" + repr(key))
    duplicates = sorted(key for key, count in counts.items() if count > 1)
    missing = sorted(expected - set(counts))
    if unexpected or duplicates or missing or len(rows) != len(expected):
        raise GridValidationError(
            "DEVELOPMENT_GRID_NOT_COMPLETE:"
            + json.dumps(
                {"duplicates": duplicates, "missing": missing, "unexpected": sorted(unexpected)},
                sort_keys=True,
            )
        )
    for world_id in world_ids:
        world_rows = [row for row in rows if str(row.get("world_id")) == world_id]
        commitments = {str(row.get("candidate_pool_commitment_sha256", "")) for row in world_rows}
        candidate_counts = {int(row.get("candidate_count", -1)) for row in world_rows}
        if len(commitments) != 1 or not all(_is_sha256(value) for value in commitments):
            raise GridValidationError("CANDIDATE_POOL_COMMITMENT_DRIFT:" + world_id)
        if len(candidate_counts) != 1:
            raise GridValidationError("CANDIDATE_POOL_COUNT_DRIFT:" + world_id)
    return {
        "expected_rows": len(expected),
        "actual_rows": len(rows),
        "complete_grid": True,
        "world_count": len(world_ids),
        "method_count": len(method_ids),
        "status_counts": {
            status: sum(str(row["status"]) == status for row in rows)
            for status in ROW_STATUSES
        },
    }


def build_append_only_crosswalk(rows: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Map each new row to its immutable historical grid row."""

    validate_exact_grid(rows)
    return [
        {
            "world_id": str(row["world_id"]),
            "incident_id": str(row["incident_id"]),
            "method": str(row["method"]),
            "historical_source": HISTORICAL_GRID_SOURCE,
            "historical_status": "MEASURED" if row["method"] == "D0" else "NOT_RUN",
            "current_status": str(row["status"]),
            "historical_measurement_changed": False,
            "crosswalk_semantics": "APPEND_ONLY_NEW_EVALUATION_ROW",
        }
        for row in rows
    ]


def denominator_accounting(
    rows: Sequence[Mapping[str, Any]],
    worlds: Sequence[Mapping[str, Any]],
    *,
    trusted_reference_store: TrustedReferenceStore | None = None,
) -> dict[str, Any]:
    """Report task-specific denominators without collapsing unlike tasks."""

    validate_exact_grid(rows)
    validated_worlds = _validate_worlds(worlds, trusted_reference_store)
    row_by = {(str(row["world_id"]), str(row["method"])): row for row in rows}
    reference_by_world = {
        str(world["world_id"]): (
            None
            if world["causal_reference"] is None
            else str(world["causal_reference"]["exact_candidate_id"])
        )
        for world in validated_worlds
    }
    target_worlds = [world for world in validated_worlds if world["detection_state"] == "TARGET_DISCREPANT"]
    admitted_worlds = [world for world in target_worlds if reference_by_world[world["world_id"]] is not None]
    candidate_present = sum(
        reference_by_world[world["world_id"]]
        in {str(candidate["candidate_id"]) for candidate in world["candidates"]}
        for world in admitted_worlds
    )

    ranking: dict[str, Any] = {}
    for method in ("B1", "B2", "P0", "P1", "P2"):
        ranks: list[int] = []
        fallback = 0
        for world in admitted_worlds:
            row = row_by[(world["world_id"], method)]
            if method in {"P1", "P2"} and row.get("fallback_to_p0") is True:
                fallback += 1
                continue
            order = row.get("ranked_candidate_ids")
            exact = reference_by_world[world["world_id"]]
            if (
                row.get("status") == "ACTUAL_EXECUTION"
                and row.get("ranking_counted_as_requested_method") is True
                and isinstance(order, list)
                and exact in order
            ):
                ranks.append(order.index(exact) + 1)
        ranking[method] = {
            "eligible_exact_reference_denominator": len(admitted_worlds),
            "scored_denominator": len(ranks),
            "fallback_to_p0_not_counted": fallback,
            "unscored_or_failed": len(admitted_worlds) - len(ranks) - fallback,
            "recall_at_1_numerator": sum(rank == 1 for rank in ranks),
            "recall_at_3_numerator": sum(rank <= 3 for rank in ranks),
            "mrr_sum": sum(1.0 / rank for rank in ranks),
        }

    verification: dict[str, Any] = {}
    for method in ("B3", "B4", "P0", "P1", "P2"):
        method_rows = [row_by[(world["world_id"], method)] for world in admitted_worlds]
        exact_verified = sum(
            row.get("status") == "ACTUAL_EXECUTION"
            and row.get("final_verdict") == "VERIFIED_IN_SCOPE"
            and row.get("selected_candidate_id") == reference_by_world[row["world_id"]]
            for row in method_rows
        )
        verification[method] = {
            "eligible_exact_reference_denominator": len(admitted_worlds),
            "actual_execution_numerator": sum(row.get("status") == "ACTUAL_EXECUTION" for row in method_rows),
            "exact_verified_numerator": exact_verified,
            "unsupported_not_run_or_error_numerator": sum(
                row.get("status") in {"UNSUPPORTED", "NOT_RUN", "ERROR"}
                for row in method_rows
            ),
        }

    return {
        "detection": {
            "world_denominator": len(validated_worlds),
            "actual_execution_numerator": sum(
                row_by[(world["world_id"], "D0")]["status"] == "ACTUAL_EXECUTION"
                for world in validated_worlds
            ),
            "state_denominators": {
                state: sum(world["detection_state"] == state for world in validated_worlds)
                for state in sorted(set(WORLD_STATES.values()))
            },
        },
        "candidate_generation": {
            "target_discrepant_worlds": len(target_worlds),
            "admitted_exact_reference_denominator": len(admitted_worlds),
            "candidate_present_numerator": candidate_present,
            "candidate_generation_failure_numerator": len(admitted_worlds) - candidate_present,
            "target_worlds_without_admitted_reference": len(target_worlds) - len(admitted_worlds),
        },
        "ranking": ranking,
        "verification": verification,
        "terminal_decisions": {
            "terminal_world_denominator": len(validated_worlds) - len(target_worlds),
            "rows_per_non_d0_method": len(validated_worlds) - len(target_worlds),
        },
    }


def build_common_pool_grid(
    worlds: Sequence[Mapping[str, Any]],
    *,
    verifiers: Mapping[str, Verifier] | None = None,
    frozen_rankers: Mapping[str, FrozenRanker] | None = None,
    trusted_reference_store: TrustedReferenceStore | None = None,
) -> dict[str, Any]:
    """Materialize the pure append-only 48-row policy grid."""

    validated_worlds = _validate_worlds(worlds, trusted_reference_store)
    active_verifiers = dict(verifiers or {})
    active_rankers = dict(frozen_rankers or {})
    unexpected_verifiers = set(active_verifiers) - {
        "B3_TARGET_ONLY", "B4_FIXED_MULTI_CONSTRAINT", "P0_BCRV"
    }
    if unexpected_verifiers:
        raise CommonPoolError("UNEXPECTED_VERIFIER_POLICY:" + repr(sorted(unexpected_verifiers)))
    if set(active_rankers) - {"P1", "P2"}:
        raise CommonPoolError("UNEXPECTED_FROZEN_RANKER:" + repr(sorted(set(active_rankers) - {"P1", "P2"})))

    rows = [
        _run_method(world, method, active_verifiers, active_rankers)
        for world in validated_worlds
        for method in METHODS
    ]
    validation = validate_exact_grid(rows)
    crosswalk = build_append_only_crosswalk(rows)
    denominators = denominator_accounting(
        rows, worlds, trusted_reference_store=trusted_reference_store,
    )
    return {
        "schema_version": "datasentinel-unified-common-pool-core-1.0.0",
        "claim_status": "PROJECT_DESIGN",
        "claim_scope": "SOFTWARE_POLICY_OUTPUT_NOT_A_NEW_RESEARCH_RESULT",
        "methods": list(METHODS),
        "worlds": list(WORLD_STATES),
        "rows": rows,
        "grid_validation": validation,
        "historical_crosswalk": crosswalk,
        "denominators": denominators,
        "model_fit_retrain_update_count": 0,
        "postgresql_executions": 0,
    }


def _validate_development_worlds(
    worlds: Sequence[Mapping[str, Any]],
    *,
    expected_world_ids: Sequence[str],
    trusted_reference_store: TrustedReferenceStore,
) -> list[dict[str, Any]]:
    expected = tuple(map(str, expected_world_ids))
    if not expected or len(expected) > 24 or len(expected) != len(set(expected)):
        raise CommonPoolError("DEVELOPMENT_WORLD_INVENTORY_INVALID")
    if len(worlds) != len(expected):
        raise CommonPoolError("DEVELOPMENT_WORLD_COUNT_MISMATCH")
    by_id: dict[str, dict[str, Any]] = {}
    incidents: set[str] = set()
    for raw in worlds:
        if not isinstance(raw, Mapping):
            raise CommonPoolError("WORLD_NOT_A_MAPPING")
        world_id = str(raw.get("world_id", ""))
        incident_id = str(raw.get("incident_id", ""))
        if world_id not in expected or world_id in by_id:
            raise CommonPoolError("DEVELOPMENT_WORLD_ID_MISSING_DUPLICATE_OR_UNEXPECTED")
        if not incident_id or incident_id in incidents:
            raise CommonPoolError("INCIDENT_ID_MISSING_OR_DUPLICATE")
        state = _world_state(raw)
        if state != "TARGET_DISCREPANT":
            raise CommonPoolError("DEVELOPMENT_WORLD_MUST_BE_TARGET_DISCREPANT")
        pool_commitment, candidates = candidate_pool_commitment(raw.get("candidates", ()))
        reference = _validate_admitted_reference(
            raw.get("causal_reference"), candidates,
            world=raw, trusted_reference_store=trusted_reference_store,
        )
        if reference is None:
            raise CommonPoolError("DEVELOPMENT_CAUSAL_REFERENCE_REQUIRED")
        business_scores = raw.get("business_scores")
        if business_scores is not None and not isinstance(business_scores, Mapping):
            raise CommonPoolError("BUSINESS_SCORES_NOT_A_MAPPING")
        value = deepcopy(dict(raw))
        value.update({
            "world_id": world_id,
            "incident_id": incident_id,
            "detection_state": state,
            "candidates": [deepcopy(candidate) for candidate in candidates],
            "candidate_pool_commitment_sha256": pool_commitment,
            "causal_reference": reference,
            "business_scores": None if business_scores is None else dict(business_scores),
        })
        by_id[world_id] = value
        incidents.add(incident_id)
    if set(by_id) != set(expected):
        raise CommonPoolError("DEVELOPMENT_WORLD_INVENTORY_INCOMPLETE")
    return [by_id[world_id] for world_id in expected]


def _development_denominator_accounting(
    rows: Sequence[Mapping[str, Any]],
    worlds: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    row_by = {(str(row["world_id"]), str(row["method"])): row for row in rows}
    reference_by_world = {
        str(world["world_id"]): str(world["causal_reference"]["exact_candidate_id"])
        for world in worlds
    }
    candidate_present = {
        str(world["world_id"]): reference_by_world[str(world["world_id"])] in {
            str(candidate["candidate_id"]) for candidate in world["candidates"]
        }
        for world in worlds
    }
    ranking: dict[str, Any] = {}
    for method in ("B1", "B2", "P0", "P1", "P2"):
        unconditional_ranks: list[int | None] = []
        conditional_ranks: list[int] = []
        fallback = 0
        for world in worlds:
            world_id = str(world["world_id"])
            row = row_by[(world_id, method)]
            exact = reference_by_world[world_id]
            if method in {"P1", "P2"} and row.get("fallback_to_p0") is True:
                fallback += 1
            order = row.get("ranked_candidate_ids")
            rank = None
            if (
                row.get("status") == "ACTUAL_EXECUTION"
                and row.get("ranking_counted_as_requested_method") is True
                and isinstance(order, list)
                and exact in order
            ):
                rank = order.index(exact) + 1
                conditional_ranks.append(rank)
            unconditional_ranks.append(rank)
        ranking[method] = {
            "eligible_reference_denominator": len(worlds),
            "candidate_present_denominator": sum(candidate_present.values()),
            "scored_denominator": len(conditional_ranks),
            "fallback_to_p0_numerator": fallback,
            "unconditional_recall_at_1_numerator": sum(rank == 1 for rank in unconditional_ranks),
            "unconditional_recall_at_3_numerator": sum(
                rank is not None and rank <= 3 for rank in unconditional_ranks
            ),
            "conditional_recall_at_1_numerator": sum(rank == 1 for rank in conditional_ranks),
            "conditional_recall_at_3_numerator": sum(rank <= 3 for rank in conditional_ranks),
            "conditional_mrr_sum": sum(1.0 / rank for rank in conditional_ranks),
        }
    verification: dict[str, Any] = {}
    for method in ("B3", "B4", "P0", "P1", "P2"):
        method_rows = [row_by[(str(world["world_id"]), method)] for world in worlds]
        exact_verified = sum(
            row.get("status") == "ACTUAL_EXECUTION"
            and row.get("final_verdict") == "VERIFIED_IN_SCOPE"
            and row.get("selected_candidate_id") == reference_by_world[str(row["world_id"])]
            for row in method_rows
        )
        false_verified = sum(
            row.get("status") == "ACTUAL_EXECUTION"
            and row.get("final_verdict") == "VERIFIED_IN_SCOPE"
            and row.get("selected_candidate_id") != reference_by_world[str(row["world_id"])]
            for row in method_rows
        )
        verification[method] = {
            "eligible_reference_denominator": len(worlds),
            "actual_execution_numerator": sum(row.get("status") == "ACTUAL_EXECUTION" for row in method_rows),
            "exact_verified_numerator": exact_verified,
            "false_verification_numerator": false_verified,
            "unsupported_not_run_or_error_numerator": sum(
                row.get("status") in {"UNSUPPORTED", "NOT_RUN", "ERROR"}
                for row in method_rows
            ),
            "abstention_numerator": sum(
                str(row.get("final_verdict", "")).startswith(("SUPPORTED_NOT_UNIQUE", "UNKNOWN", "ABSTAIN"))
                for row in method_rows
            ),
        }
    return {
        "detection": {"world_denominator": len(worlds), "actual_execution_numerator": len(worlds)},
        "candidate_generation": {
            "eligible_reference_denominator": len(worlds),
            "candidate_present_numerator": sum(candidate_present.values()),
            "candidate_generation_failure_numerator": len(worlds) - sum(candidate_present.values()),
        },
        "ranking": ranking,
        "verification": verification,
    }


def build_development_common_pool_grid(
    worlds: Sequence[Mapping[str, Any]],
    *,
    expected_world_ids: Sequence[str],
    trusted_reference_store: TrustedReferenceStore,
    verifiers: Mapping[str, Verifier] | None = None,
    frozen_rankers: Mapping[str, FrozenRanker] | None = None,
) -> dict[str, Any]:
    """Build one locked <=24-world development grid without changing history."""

    validated_worlds = _validate_development_worlds(
        worlds,
        expected_world_ids=expected_world_ids,
        trusted_reference_store=trusted_reference_store,
    )
    active_verifiers = dict(verifiers or {})
    active_rankers = dict(frozen_rankers or {})
    if set(active_verifiers) - {"B3_TARGET_ONLY", "B4_FIXED_MULTI_CONSTRAINT", "P0_BCRV"}:
        raise CommonPoolError("UNEXPECTED_VERIFIER_POLICY")
    if set(active_rankers) - {"P1", "P2"}:
        raise CommonPoolError("UNEXPECTED_FROZEN_RANKER")
    rows = [
        _run_method(world, method, active_verifiers, active_rankers)
        for world in validated_worlds for method in METHODS
    ]
    validation = validate_complete_grid(
        rows, expected_world_ids=expected_world_ids, methods=METHODS,
    )
    return {
        "schema_version": "datasentinel-r3-validation-common-pool-core-1.0.0",
        "claim_status": "MEASURED",
        "claim_scope": "EXPOSED_R3_VALIDATION_DEVELOPMENT_EVALUATION_ONLY",
        "methods": list(METHODS),
        "worlds": list(map(str, expected_world_ids)),
        "rows": rows,
        "grid_validation": validation,
        "denominators": _development_denominator_accounting(rows, validated_worlds),
        "model_fit_retrain_update_count": 0,
    }


def _validate_runtime_development_worlds(
    worlds: Sequence[Mapping[str, Any]],
    *,
    expected_world_ids: Sequence[str],
) -> list[dict[str, Any]]:
    expected = tuple(map(str, expected_world_ids))
    if not expected or len(expected) > 24 or len(expected) != len(set(expected)):
        raise CommonPoolError("DEVELOPMENT_WORLD_INVENTORY_INVALID")
    if len(worlds) != len(expected):
        raise CommonPoolError("DEVELOPMENT_WORLD_COUNT_MISMATCH")
    by_id: dict[str, dict[str, Any]] = {}
    incidents: set[str] = set()
    for raw in worlds:
        if not isinstance(raw, Mapping):
            raise CommonPoolError("WORLD_NOT_A_MAPPING")
        if raw.get("causal_reference") is not None:
            raise CommonPoolError("RUNTIME_WORLD_CONTAINS_CAUSAL_REFERENCE")
        world_id = str(raw.get("world_id", ""))
        incident_id = str(raw.get("incident_id", ""))
        if world_id not in expected or world_id in by_id:
            raise CommonPoolError("DEVELOPMENT_WORLD_ID_MISSING_DUPLICATE_OR_UNEXPECTED")
        if not incident_id or incident_id in incidents:
            raise CommonPoolError("INCIDENT_ID_MISSING_OR_DUPLICATE")
        if _world_state(raw) != "TARGET_DISCREPANT":
            raise CommonPoolError("DEVELOPMENT_WORLD_MUST_BE_TARGET_DISCREPANT")
        _world_identity_commitment(raw)
        pool_commitment, candidates = candidate_pool_commitment(raw.get("candidates", ()))
        business_scores = raw.get("business_scores")
        if business_scores is not None and not isinstance(business_scores, Mapping):
            raise CommonPoolError("BUSINESS_SCORES_NOT_A_MAPPING")
        value = deepcopy(dict(raw))
        value.update({
            "world_id": world_id,
            "incident_id": incident_id,
            "detection_state": "TARGET_DISCREPANT",
            "candidates": [deepcopy(candidate) for candidate in candidates],
            "candidate_pool_commitment_sha256": pool_commitment,
            "causal_reference": None,
            "business_scores": None if business_scores is None else dict(business_scores),
        })
        by_id[world_id] = value
        incidents.add(incident_id)
    if set(by_id) != set(expected):
        raise CommonPoolError("DEVELOPMENT_WORLD_INVENTORY_INCOMPLETE")
    return [by_id[world_id] for world_id in expected]


def build_development_runtime_grid(
    worlds: Sequence[Mapping[str, Any]],
    *,
    expected_world_ids: Sequence[str],
    verifiers: Mapping[str, Verifier] | None = None,
    frozen_rankers: Mapping[str, FrozenRanker] | None = None,
) -> dict[str, Any]:
    """Execute methods without loading an evaluator reference or gold label."""

    validated_worlds = _validate_runtime_development_worlds(
        worlds, expected_world_ids=expected_world_ids,
    )
    active_verifiers = dict(verifiers or {})
    active_rankers = dict(frozen_rankers or {})
    if set(active_verifiers) - {"B3_TARGET_ONLY", "B4_FIXED_MULTI_CONSTRAINT", "P0_BCRV"}:
        raise CommonPoolError("UNEXPECTED_VERIFIER_POLICY")
    if set(active_rankers) - {"P1", "P2"}:
        raise CommonPoolError("UNEXPECTED_FROZEN_RANKER")
    rows = [
        _run_method(world, method, active_verifiers, active_rankers)
        for world in validated_worlds for method in METHODS
    ]
    validation = validate_complete_grid(
        rows, expected_world_ids=expected_world_ids, methods=METHODS,
    )
    return {
        "schema_version": "datasentinel-r3-validation-runtime-grid-1.0.0",
        "claim_status": "MEASURED",
        "claim_scope": "RUNTIME_OUTPUT_LOCK_BEFORE_PRIVATE_REFERENCE_SCORING",
        "methods": list(METHODS),
        "worlds": list(map(str, expected_world_ids)),
        "rows": rows,
        "grid_validation": validation,
        "private_reference_loaded": False,
        "runtime_created_causal_proof": False,
        "model_fit_retrain_update_count": 0,
    }


def score_locked_development_grid(
    runtime_grid: Mapping[str, Any],
    scoring_worlds: Sequence[Mapping[str, Any]],
    *,
    expected_world_ids: Sequence[str],
    trusted_reference_store: TrustedReferenceStore,
) -> dict[str, Any]:
    """Score immutable runtime rows; never create or change a verdict/proof."""

    if runtime_grid.get("schema_version") != "datasentinel-r3-validation-runtime-grid-1.0.0":
        raise CommonPoolError("RUNTIME_GRID_SCHEMA_INVALID")
    if runtime_grid.get("private_reference_loaded") is not False:
        raise CommonPoolError("RUNTIME_GRID_REFERENCE_BOUNDARY_INVALID")
    rows = runtime_grid.get("rows")
    if not isinstance(rows, list):
        raise CommonPoolError("RUNTIME_GRID_ROWS_INVALID")
    validation = validate_complete_grid(
        rows, expected_world_ids=expected_world_ids, methods=METHODS,
    )
    worlds = _validate_development_worlds(
        scoring_worlds,
        expected_world_ids=expected_world_ids,
        trusted_reference_store=trusted_reference_store,
    )
    for world in worlds:
        world_rows = [row for row in rows if str(row.get("world_id")) == str(world["world_id"])]
        if any(
            row.get("candidate_pool_commitment_sha256") != world["candidate_pool_commitment_sha256"]
            or int(row.get("candidate_count", -1)) != len(world["candidates"])
            for row in world_rows
        ):
            raise CommonPoolError("SCORER_CANDIDATE_POOL_BINDING_MISMATCH")
    return {
        "schema_version": "datasentinel-r3-validation-common-pool-score-1.0.0",
        "claim_status": "MEASURED",
        "claim_scope": "EXPOSED_R3_VALIDATION_DEVELOPMENT_EVALUATION_ONLY",
        "runtime_grid_validation": validation,
        "denominators": _development_denominator_accounting(rows, worlds),
        "evaluator_created_or_changed_verdict_count": 0,
        "evaluator_created_causal_proof_count": 0,
        "model_fit_retrain_update_count": 0,
    }
