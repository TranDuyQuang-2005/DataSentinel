from __future__ import annotations

from copy import deepcopy
from hashlib import sha256
import json

import pytest

from research.unified_common_pool_v1 import (
    CommonPoolError,
    GridValidationError,
    METHODS,
    ROW_STATUSES,
    TERMINAL_OUTCOMES,
    TrustedReferenceStore,
    WORLD_STATES,
    build_common_pool_grid,
    build_development_common_pool_grid,
    build_development_runtime_grid,
    candidate_id_for_identity,
    score_locked_development_grid,
    validate_exact_grid,
)


def _digest(value: object) -> str:
    payload = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        default=str,
    ).encode("ascii")
    return sha256(payload).hexdigest()


def _candidate(tag: str, *, technical_score: float, family: str = "F03") -> dict:
    identity = {
        "incident_public_digest": sha256(tag.encode("utf-8")).hexdigest(),
        "family": family,
        "mechanism": "typed-test-mechanism-" + tag,
        "operator_path": "metric/join/" + tag,
        "resolved_objects": ["public." + tag],
        "relation_roles": ["fact"],
        "details": {"software_test_token": tag},
    }
    candidate_id, commitment = candidate_id_for_identity(identity)
    return {
        **identity,
        "candidate_id": candidate_id,
        "candidate_commitment_sha256": commitment,
        "technical_score": technical_score,
    }


def _authority_record(world: dict, candidate: dict, tag: str) -> dict:
    body = {
        "schema_version": "datasentinel-trusted-causal-reference-record-1.0.0",
        "claim_status": "MEASURED",
        "status": "ADMITTED_CAUSAL_REFERENCE_V2",
        "authority_record_id": "AUTH-" + tag,
        "authority_issuer": "SOFTWARE_TEST_TRUSTED_AUTHORITY",
        "authority_scope": "R3_VALIDATION_DEVELOPMENT_EVALUATION_ONLY",
        "source_run_id": "SOFTWARE-TEST-SOURCE",
        "source_group_id": world["world_id"],
        "source_snapshot_id": world["world_identity"]["source_snapshot_id"],
        "world_id": world["world_id"],
        "incident_id": world["incident_id"],
        "world_identity_sha256": _digest(world["world_identity"]),
        "exact_candidate_id": candidate["candidate_id"],
        "candidate_identity_sha256": candidate["candidate_commitment_sha256"],
        "admission_id": "IE1-LABEL-" + tag,
        "admission_record_sha256": "1" * 64,
        "causal_proof_id": "IE1-PROOF-" + tag,
        "causal_proof_commitment_sha256": "2" * 64,
        "evidence_commitment_sha256": "3" * 64,
        "reference_result_commitment_sha256": "4" * 64,
        "anchor_id": "ANCHOR-" + tag,
        "anchor_commitment_sha256": "5" * 64,
        "anchor_classification": "INTERNAL_SOFTWARE_CUSTODY_NOT_INDEPENDENT_TIMESTAMP",
    }
    return {**body, "authority_record_sha256": _digest(body)}


def _store(records: list[dict]) -> TrustedReferenceStore:
    return TrustedReferenceStore(
        run_id="SOFTWARE-TEST-RUN",
        protocol_id="SOFTWARE-TEST-PROTOCOL",
        authority_issuer="SOFTWARE_TEST_TRUSTED_AUTHORITY",
        store_commitment_sha256="6" * 64,
        records={row["authority_record_id"]: row for row in records},
    )


def _worlds(*, with_candidates: bool = False) -> list[dict]:
    worlds = []
    for index, (world_id, state) in enumerate(WORLD_STATES.items()):
        world = {
            "world_id": world_id,
            "incident_id": f"SOFTWARE-TEST-{index + 1:02d}",
            "detection_state": state,
            "candidates": [],
        }
        if with_candidates and state == "TARGET_DISCREPANT":
            first = _candidate(f"{index}-technical", technical_score=0.9, family="F03")
            second = _candidate(f"{index}-business", technical_score=0.4, family="F02")
            world["world_identity"] = {
                "world_id": world_id,
                "incident_id": world["incident_id"],
                "source_snapshot_id": "SOFTWARE-TEST-SNAPSHOT",
                "public_incident_sha256": _digest([world_id, "public"]),
                "contract_digest": _digest([world_id, "contract"]),
                "catalog_digest": _digest([world_id, "catalog"]),
            }
            world.update(
                {
                    "candidates": [first, second],
                    "business_scores": {
                        first["candidate_id"]: 0.1,
                        second["candidate_id"]: 0.8,
                    },
                }
            )
        worlds.append(world)
    return worlds


def _worlds_and_store(*, absent_exact_candidate: bool = False) -> tuple[list[dict], TrustedReferenceStore]:
    worlds = _worlds(with_candidates=True)
    records: list[dict] = []
    for index, world in enumerate(worlds):
        if world["detection_state"] != "TARGET_DISCREPANT":
            continue
        exact = world["candidates"][1]
        record = _authority_record(world, exact, f"{index:02d}")
        records.append(record)
        world["causal_reference"] = {
            "status": "TRUSTED_ADMISSION_POINTER",
            "authority_record_id": record["authority_record_id"],
            "authority_record_sha256": record["authority_record_sha256"],
        }
        if absent_exact_candidate:
            world["candidates"] = [world["candidates"][0]]
            world["business_scores"] = {
                world["candidates"][0]["candidate_id"]: 0.1,
            }
    return worlds, _store(records)


def _row(result: dict, world_id: str, method: str) -> dict:
    return next(
        row
        for row in result["rows"]
        if row["world_id"] == world_id and row["method"] == method
    )


def test_empty_actual_world_inputs_are_exact_and_honestly_unsupported() -> None:
    result = build_common_pool_grid(_worlds())

    assert result["grid_validation"]["exact_grid"] is True
    assert result["grid_validation"]["actual_rows"] == 48
    assert result["grid_validation"]["status_counts"] == {
        "ACTUAL_EXECUTION": 6,
        "TERMINAL_DECISION": 28,
        "UNSUPPORTED": 14,
        "NOT_APPLICABLE": 0,
        "NOT_RUN": 0,
        "ERROR": 0,
    }
    assert len(result["historical_crosswalk"]) == 48
    assert sum(row["historical_status"] == "MEASURED" for row in result["historical_crosswalk"]) == 6
    assert sum(row["historical_status"] == "NOT_RUN" for row in result["historical_crosswalk"]) == 42
    assert all(row["historical_measurement_changed"] is False for row in result["historical_crosswalk"])

    accounting = result["denominators"]
    assert accounting["detection"]["world_denominator"] == 6
    assert accounting["candidate_generation"] == {
        "target_discrepant_worlds": 2,
        "admitted_exact_reference_denominator": 0,
        "candidate_present_numerator": 0,
        "candidate_generation_failure_numerator": 0,
        "target_worlds_without_admitted_reference": 2,
    }
    assert all(
        row["status"] == "UNSUPPORTED"
        and row["reason"] == "NO_ADMITTED_CAUSAL_CANDIDATE_POOL"
        for row in result["rows"]
        if row["detection_state"] == "TARGET_DISCREPANT" and row["method"] != "D0"
    )


def test_terminal_rules_are_locked_before_any_causal_method() -> None:
    result = build_common_pool_grid(_worlds())
    for world_id, state in WORLD_STATES.items():
        if state not in TERMINAL_OUTCOMES:
            continue
        for method in METHODS[1:]:
            row = _row(result, world_id, method)
            assert row["status"] == "TERMINAL_DECISION"
            assert row["final_verdict"] == TERMINAL_OUTCOMES[state]


def test_candidate_identity_rejects_changed_object_under_same_id() -> None:
    worlds, store = _worlds_and_store()
    target = next(world for world in worlds if world["detection_state"] == "TARGET_DISCREPANT")
    target["candidates"][0]["resolved_objects"] = ["public.altered_object"]

    with pytest.raises(CommonPoolError, match="CANDIDATE_IDENTITY_COMMITMENT_MISMATCH"):
        build_common_pool_grid(worlds, trusted_reference_store=store)


def test_reference_pointer_must_match_protocol_pinned_authority_record() -> None:
    worlds, store = _worlds_and_store()
    target = next(world for world in worlds if world["detection_state"] == "TARGET_DISCREPANT")
    target["causal_reference"]["authority_record_sha256"] = "0" * 64

    with pytest.raises(CommonPoolError, match="CAUSAL_REFERENCE_AUTHORITY_RECORD_MISMATCH"):
        build_common_pool_grid(worlds, trusted_reference_store=store)


def test_self_contained_reference_is_never_accepted_without_authority_store() -> None:
    worlds = _worlds(with_candidates=True)
    target = next(world for world in worlds if world["detection_state"] == "TARGET_DISCREPANT")
    target["causal_reference"] = {
        "status": "ADMITTED_CAUSAL_REFERENCE",
        "exact_candidate_id": target["candidates"][1]["candidate_id"],
        "candidate_commitment_sha256": target["candidates"][1]["candidate_commitment_sha256"],
        "reference_commitment_sha256": "0" * 64,
    }
    with pytest.raises(CommonPoolError, match="CAUSAL_REFERENCE_POINTER_SCHEMA_INVALID"):
        build_common_pool_grid(worlds)


def test_candidate_absent_remains_in_unconditional_denominator() -> None:
    worlds, store = _worlds_and_store(absent_exact_candidate=True)
    result = build_common_pool_grid(worlds, trusted_reference_store=store)
    accounting = result["denominators"]["candidate_generation"]
    assert accounting["admitted_exact_reference_denominator"] == 2
    assert accounting["candidate_present_numerator"] == 0
    assert accounting["candidate_generation_failure_numerator"] == 2


def test_reference_world_identity_and_evidence_digest_fail_closed() -> None:
    worlds, store = _worlds_and_store()
    target = next(world for world in worlds if world["detection_state"] == "TARGET_DISCREPANT")
    target["world_identity"]["source_snapshot_id"] = "MISMATCH"
    with pytest.raises(CommonPoolError, match="CAUSAL_REFERENCE_SNAPSHOT_MISMATCH"):
        build_common_pool_grid(worlds, trusted_reference_store=store)

    worlds, store = _worlds_and_store()
    first = next(iter(store.records.values()))
    first["evidence_commitment_sha256"] = "not-a-digest"
    with pytest.raises(CommonPoolError, match="CAUSAL_REFERENCE_EVIDENCE_DIGEST_INVALID"):
        build_common_pool_grid(worlds, trusted_reference_store=store)


def test_method_boundaries_ranker_fallback_and_separate_denominators() -> None:
    requests = []

    def verifier(request):
        requests.append(request)
        return {
            "status": "ACTUAL_EXECUTION",
            "verdict": "VERIFIED_IN_SCOPE",
            "selected_candidate_id": request.ordered_candidate_ids[0],
            "receipt_ids": ["SOFTWARE-TEST-RECEIPT"],
        }

    def p1_ranker(candidates):
        return {
            "compatible": True,
            "ordered_candidate_ids": [
                candidate["candidate_id"]
                for candidate in sorted(candidates, key=lambda candidate: candidate["technical_score"])
            ],
            "model_sha256": "1" * 64,
        }

    def incompatible_p2(_candidates):
        return {"compatible": False, "reason": "FEATURE_SCHEMA_INCOMPATIBLE"}

    worlds, store = _worlds_and_store()
    result = build_common_pool_grid(
        worlds,
        verifiers={
            "B3_TARGET_ONLY": verifier,
            "B4_FIXED_MULTI_CONSTRAINT": verifier,
            "P0_BCRV": verifier,
        },
        frozen_rankers={"P1": p1_ranker, "P2": incompatible_p2},
        trusted_reference_store=store,
    )
    target_id = next(
        world_id for world_id, state in WORLD_STATES.items() if state == "TARGET_DISCREPANT"
    )
    b1 = _row(result, target_id, "B1")
    b2 = _row(result, target_id, "B2")
    p0 = _row(result, target_id, "P0")
    p1 = _row(result, target_id, "P1")
    p2 = _row(result, target_id, "P2")

    assert b1["ranked_candidate_ids"] != b2["ranked_candidate_ids"]
    assert p0["ranked_candidate_ids"] == b1["ranked_candidate_ids"]
    assert p1["ranked_candidate_ids"] == b2["ranked_candidate_ids"]
    assert p1["effective_method"] == "P1"
    assert p1["ranking_counted_as_requested_method"] is True
    assert p2["effective_method"] == "P0"
    assert p2["fallback_to_p0"] is True
    assert p2["fallback_reason"] == "FEATURE_SCHEMA_INCOMPATIBLE"
    assert p2["ranking_counted_as_requested_method"] is False
    assert p2["ranked_candidate_ids"] == p0["ranked_candidate_ids"]

    for method in METHODS:
        assert _row(result, target_id, method)["candidate_pool_commitment_sha256"] == p0[
            "candidate_pool_commitment_sha256"
        ]
    b3_request = next(request for request in requests if request.requested_method == "B3")
    b4_request = next(request for request in requests if request.requested_method == "B4")
    p1_request = next(request for request in requests if request.requested_method == "P1")
    p2_request = next(request for request in requests if request.requested_method == "P2")
    assert b3_request.verifier_policy == "B3_TARGET_ONLY"
    assert b3_request.max_candidates == 1
    assert b3_request.product_verdict_authority is False
    assert b4_request.verifier_policy == "B4_FIXED_MULTI_CONSTRAINT"
    assert b4_request.product_verdict_authority is False
    assert p1_request.verifier_policy == "P0_BCRV"
    assert p2_request.verifier_policy == "P0_BCRV"

    denominators = result["denominators"]
    assert denominators["candidate_generation"]["admitted_exact_reference_denominator"] == 2
    assert denominators["ranking"]["P1"]["scored_denominator"] == 2
    assert denominators["ranking"]["P2"]["scored_denominator"] == 0
    assert denominators["ranking"]["P2"]["fallback_to_p0_not_counted"] == 2
    assert denominators["verification"]["P1"]["eligible_exact_reference_denominator"] == 2


@pytest.mark.parametrize("mutation", ["duplicate", "missing", "unexpected"])
def test_exact_grid_rejects_duplicate_missing_and_unexpected(mutation: str) -> None:
    rows = deepcopy(build_common_pool_grid(_worlds())["rows"])
    if mutation == "duplicate":
        rows.append(deepcopy(rows[0]))
    elif mutation == "missing":
        rows.pop()
    else:
        rows[-1]["world_id"] = "UNEXPECTED-WORLD"

    with pytest.raises(GridValidationError, match="GRID_NOT_EXACT_48"):
        validate_exact_grid(rows)


def test_verifier_cannot_select_outside_committed_pool() -> None:
    def forged_verifier(_request):
        return {
            "status": "ACTUAL_EXECUTION",
            "verdict": "VERIFIED_IN_SCOPE",
            "selected_candidate_id": "IE1-C-OUTSIDE",
            "receipt_ids": [],
        }

    worlds, store = _worlds_and_store()
    result = build_common_pool_grid(
        worlds,
        verifiers={"P0_BCRV": forged_verifier},
        trusted_reference_store=store,
    )
    target_id = next(
        world_id for world_id, state in WORLD_STATES.items() if state == "TARGET_DISCREPANT"
    )
    assert _row(result, target_id, "P0")["status"] == "ERROR"
    assert "VERIFIER_SELECTED_CANDIDATE_OUTSIDE_POOL" in _row(result, target_id, "P0")["reason"]
    assert set(ROW_STATUSES) == {
        "ACTUAL_EXECUTION",
        "TERMINAL_DECISION",
        "UNSUPPORTED",
        "NOT_APPLICABLE",
        "NOT_RUN",
        "ERROR",
    }


def test_development_grid_requires_all_locked_world_method_cells() -> None:
    worlds, store = _worlds_and_store()
    targets = [world for world in worlds if world["detection_state"] == "TARGET_DISCREPANT"]
    expected = [world["world_id"] for world in targets]
    result = build_development_common_pool_grid(
        targets, expected_world_ids=expected, trusted_reference_store=store,
    )
    assert result["grid_validation"]["actual_rows"] == 16
    assert result["denominators"]["candidate_generation"] == {
        "eligible_reference_denominator": 2,
        "candidate_present_numerator": 2,
        "candidate_generation_failure_numerator": 0,
    }


def test_runtime_locks_verdicts_before_reference_scoring() -> None:
    worlds, store = _worlds_and_store()
    targets = [world for world in worlds if world["detection_state"] == "TARGET_DISCREPANT"]
    expected = [world["world_id"] for world in targets]
    runtime_worlds = []
    for world in targets:
        value = deepcopy(world)
        value.pop("causal_reference")
        runtime_worlds.append(value)
    runtime = build_development_runtime_grid(
        runtime_worlds, expected_world_ids=expected,
    )
    locked_rows = deepcopy(runtime["rows"])
    score = score_locked_development_grid(
        runtime, targets, expected_world_ids=expected,
        trusted_reference_store=store,
    )
    assert runtime["private_reference_loaded"] is False
    assert runtime["rows"] == locked_rows
    assert score["evaluator_created_or_changed_verdict_count"] == 0
    assert score["evaluator_created_causal_proof_count"] == 0


def test_runtime_rejects_private_reference_mount() -> None:
    worlds, _store_value = _worlds_and_store()
    targets = [world for world in worlds if world["detection_state"] == "TARGET_DISCREPANT"]
    with pytest.raises(CommonPoolError, match="RUNTIME_WORLD_CONTAINS_CAUSAL_REFERENCE"):
        build_development_runtime_grid(
            targets, expected_world_ids=[world["world_id"] for world in targets],
        )
