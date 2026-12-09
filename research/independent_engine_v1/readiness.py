"""Append-only readiness assessments for N4, N6, impact and Stage-1 review.

This module deliberately consumes only exposed engineering artefacts and the
public reviewer packet.  It does not create benchmark groups, causal labels,
human responses, model inputs or an N6 policy.  The output is therefore a
readiness record, not evidence that a research gate passed.
"""

from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from .engineering import EngineeringCase


CLAIM_STATUSES = {
    "SOURCE_VERIFIED",
    "PROJECT_DESIGN",
    "HYPOTHESIS",
    "MEASURED",
    "NOT_VERIFIED",
    "BLOCKED",
    "OUT_OF_SCOPE",
}

ABSTENTION_VERDICTS = {
    "DIAGNOSED_UNVERIFIED",
    "ABSTAIN",
    "UNSUPPORTED_VERIFICATION",
    "INVALID_EVIDENCE",
}

_REVIEWER_FORBIDDEN_KEYS = {
    "family_class",
    "expected_verdict",
    "observed_verdict",
    "candidate_id",
    "candidate_rank",
    "rank",
    "patch",
    "reference_sql",
    "correct_sql",
    "private_label",
    "gold_label",
    "reviewer_mapping",
}


class ReadinessError(ValueError):
    """Raised when a source artefact cannot support a readiness claim."""


def canonical_digest(value: Any) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return sha256(raw.encode("ascii")).hexdigest()


def _case_map(gate_a: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
    rows = gate_a.get("cases")
    if not isinstance(rows, list) or not rows:
        raise ReadinessError("GATE_A_CASES_MISSING")
    mapped: dict[str, Mapping[str, Any]] = {}
    for row in rows:
        if not isinstance(row, Mapping) or not isinstance(row.get("case_id"), str):
            raise ReadinessError("GATE_A_CASE_INVALID")
        case_id = str(row["case_id"])
        if case_id in mapped:
            raise ReadinessError("GATE_A_CASE_ID_DUPLICATE")
        mapped[case_id] = row
    return mapped


def _profile_map(profiles: Sequence[EngineeringCase]) -> dict[str, EngineeringCase]:
    mapped = {row.case_id: row for row in profiles}
    if len(mapped) != len(profiles):
        raise ReadinessError("ENGINEERING_CASE_ID_DUPLICATE")
    return mapped


def _require_case(
    cases: Mapping[str, Mapping[str, Any]], case_id: str, allowed_verdicts: Iterable[str]
) -> Mapping[str, Any]:
    if case_id not in cases:
        raise ReadinessError(f"N4_CONTROL_CASE_MISSING:{case_id}")
    row = cases[case_id]
    if row.get("observed_verdict") not in set(allowed_verdicts):
        raise ReadinessError(f"N4_CONTROL_VERDICT_UNEXPECTED:{case_id}")
    return row


def build_n4_assessment(
    gate_a: Mapping[str, Any], profiles: Sequence[EngineeringCase]
) -> dict[str, Any]:
    """Exercise five N4 control classes without claiming universal equivalence.

    The ambiguous pair is an input-indistinguishability control.  Two distinct
    causal hypotheses are deliberately bound to the same public observation
    commitment, and the canonical runtime must abstain.  This does not prove
    the hypotheses are causally equivalent outside that registered probe set.
    """

    cases = _case_map(gate_a)
    profile_by_id = _profile_map(profiles)
    controls: list[dict[str, Any]] = []

    ordinary = (
        ("UNIQUE_SUPPORTED", ("ENG-F04-INEQUALITY",), {"VERIFIED_IN_SCOPE"}),
        (
            "DISTINGUISHABLE_NEAR_PAIR",
            ("ENG-F01-DUPLICATE", "ENG-F02-MISSING"),
            {"VERIFIED_IN_SCOPE"},
        ),
        (
            "CLEAN",
            ("ENG-EVENT-CLEAN", "ENG-DOCUMENT-CLEAN"),
            {"NO_OBSERVED_DISCREPANCY_IN_SCOPE"},
        ),
        (
            "INSUFFICIENT_OR_CONFLICT",
            ("ENG-MISSING-EVIDENCE", "ENG-CONFLICT-EVIDENCE"),
            ABSTENTION_VERDICTS,
        ),
    )
    for control_class, ids, verdicts in ordinary:
        rows = [_require_case(cases, case_id, verdicts) for case_id in ids]
        controls.append(
            {
                "claim_status": "MEASURED",
                "control_class": control_class,
                "case_ids": list(ids),
                "canonical_runtime_decisions": [row["observed_verdict"] for row in rows],
                "actually_exercised": True,
            }
        )

    ambiguous_id = "ENG-UNSUPPORTED-BRIDGE"
    ambiguous_row = _require_case(cases, ambiguous_id, ABSTENTION_VERDICTS)
    profile = profile_by_id.get(ambiguous_id)
    if profile is None:
        raise ReadinessError("N4_AMBIGUOUS_PROFILE_MISSING")
    public_observation = {
        "incident_id": profile.case_id,
        "structure": profile.structure,
        "observed_sql": profile.observed_sql,
        "contract": profile.contract,
        "authorized_evidence": profile.authorized_evidence,
        "expected_result_is_not_included": True,
    }
    observation_commitment = canonical_digest(public_observation)
    hypotheses = [
        {
            "hypothesis_id": "N4-BRIDGE-PATH-MULTIPLICITY",
            "mechanism": "BRIDGE_PATH_MULTIPLICITY",
            "public_observation_commitment_sha256": observation_commitment,
            "candidate_local_discriminator": None,
        },
        {
            "hypothesis_id": "N4-CHILD-PATH-MULTIPLICITY",
            "mechanism": "CHILD_PATH_MULTIPLICITY",
            "public_observation_commitment_sha256": observation_commitment,
            "candidate_local_discriminator": None,
        },
    ]
    controls.append(
        {
            "claim_status": "MEASURED",
            "control_class": "AMBIGUOUS_EQUIVALENT_PAIR",
            "case_ids": [ambiguous_id],
            "canonical_runtime_decisions": [ambiguous_row["observed_verdict"]],
            "actually_exercised": True,
            "equivalence_scope": "REGISTERED_PUBLIC_INPUT_AND_COMMON_OBSERVATION_ONLY",
            "common_public_observation_commitment_sha256": observation_commitment,
            "hypotheses": hypotheses,
            "distinct_hypotheses_share_commitment": len(
                {row["public_observation_commitment_sha256"] for row in hypotheses}
            )
            == 1,
            "runtime_failed_closed": ambiguous_row["observed_verdict"] in ABSTENTION_VERDICTS,
            "causal_equivalence_established": False,
        }
    )

    exercised = sum(bool(row["actually_exercised"]) for row in controls)
    return {
        "claim_status": "MEASURED",
        "scope": "EXPOSED_GATE_A_ENGINEERING_CONTROLS",
        "canonical_runtime": "research.independent_engine_v1.broker.IndependentEngineBroker",
        "control_classes_required": 5,
        "control_classes_exercised": exercised,
        "controls": controls,
        "development_control_matrix": "COMPLETE" if exercised == 5 else "INCOMPLETE",
        "status": "PARTIAL",
        "status_reason": "EXPOSED_ENGINEERING_CONTROL_ONLY_NO_INDEPENDENT_ADJUDICATION",
        "universal_causal_equivalence_established": False,
    }


def build_n6_readiness(
    gate_a: Mapping[str, Any], profiles: Sequence[EngineeringCase], gate_b_status: str
) -> dict[str, Any]:
    """Create a common-probe and cost-utility readiness table.

    Receipt counts are retained only as case-level proxies.  Missing per-probe
    cost and causal utility fields remain null and make every row ineligible
    for N6 fitting or product use.
    """

    cases = _case_map(gate_a)
    profile_by_id = _profile_map(profiles)
    inventory: list[dict[str, Any]] = []
    cost_utility_rows: list[dict[str, Any]] = []

    for case_id in sorted(cases):
        runtime_row = cases[case_id]
        profile = profile_by_id.get(case_id)
        if profile is None:
            raise ReadinessError(f"N6_PROFILE_MISSING:{case_id}")
        contract_id = str(profile.contract.get("contract_id", ""))
        candidate_ids = sorted(str(key) for key in (runtime_row.get("proof_assessments") or {}))
        probe_specs = [
            {
                "probe_role": "BASELINE_CONTRACT_KPI",
                "candidate_id": None,
                "action_binding_status": "REGISTERED_CASE_BASELINE",
            }
        ]
        probe_specs.extend(
            {
                "probe_role": "CANDIDATE_LOCAL_EVIDENCE",
                "candidate_id": candidate_id,
                "action_binding_status": "RUNTIME_CANDIDATE_ID_ONLY_ACTION_NOT_EXPORTED",
            }
            for candidate_id in candidate_ids
        )
        for index, spec in enumerate(probe_specs, start=1):
            probe_identity = {
                "incident_id": case_id,
                "contract_id": contract_id,
                "structure": profile.structure,
                **spec,
            }
            probe_id = "IE1-PROBE-" + canonical_digest(probe_identity)[:24].upper()
            inventory.append(
                {
                    "claim_status": "PROJECT_DESIGN",
                    "probe_id": probe_id,
                    **probe_identity,
                    "common_method_pool": ["P0", "P1", "P2"],
                    "method_pool_status": "REGISTERED_NOT_EXECUTED_AS_N6_COMPARISON",
                    "contains_sql": False,
                    "contains_reference_or_gold": False,
                }
            )
            cost_utility_rows.append(
                {
                    "claim_status": "NOT_VERIFIED",
                    "row_id": f"{case_id}:P{index:02d}",
                    "incident_id": case_id,
                    "probe_id": probe_id,
                    "dependency_group_id": case_id,
                    "structure": profile.structure,
                    "case_receipt_count_proxy": int(runtime_row.get("receipt_count", 0)),
                    "case_runtime_verdict_context": runtime_row.get("observed_verdict"),
                    "per_probe_physical_sql_executions": None,
                    "per_probe_wall_ms": None,
                    "per_probe_result_rows": None,
                    "cost_measurement_status": "NOT_MEASURED_PER_PROBE",
                    "causal_utility_target": None,
                    "causal_label_status": "UNKNOWN",
                    "eligible_for_n6_training": False,
                    "exclusion_reasons": [
                        "EXPOSED_ENGINEERING_NOT_R3",
                        "NO_ADMITTED_CAUSAL_UTILITY_LABEL",
                        "NO_PER_PROBE_PHYSICAL_COST_MEASUREMENT",
                    ],
                }
            )

    return {
        "claim_status": "BLOCKED",
        "scope": "INDEPENDENT_ENGINE_V1_READINESS_ONLY",
        "status": "READINESS_PREPARED_EXECUTION_BLOCKED",
        "gate_b_status": gate_b_status,
        "common_probe_inventory": {
            "claim_status": "PROJECT_DESIGN",
            "row_count": len(inventory),
            "incident_group_count": len(cases),
            "rows": inventory,
            "eligible_as_independent_benchmark": False,
        },
        "cost_utility_dataset": {
            "claim_status": "NOT_VERIFIED",
            "row_count": len(cost_utility_rows),
            "incident_group_count": len(cases),
            "rows": cost_utility_rows,
            "training_eligible_row_count": 0,
            "dataset_status": "EXPOSED_PROXY_ROWS_WITH_NULL_COST_AND_UTILITY_TARGETS",
        },
        "reasons": [
            "GATE_B_NOT_PASS" if gate_b_status != "PASS" else "GATE_B_PASS_NOT_SUFFICIENT_ALONE",
            "NO_ADMITTED_R3_COMMON_PROBE_EXECUTION",
            "NO_PER_PROBE_COST_UTILITY_OBSERVATIONS",
        ],
        "product_enabled": False,
        "policy_fit_count": 0,
        "n6_execution_count": 0,
    }


def _constraint_checks_passed(proof: Mapping[str, Any]) -> bool:
    checks = proof.get("constraint_checks")
    return (
        isinstance(checks, list)
        and bool(checks)
        and all(
            isinstance(row, Mapping)
            and isinstance(row.get("constraint_id"), str)
            and row.get("passed") is True
            for row in checks
        )
    )


def _causal_target(
    *,
    outcome: Mapping[str, Any],
    candidate: Mapping[str, Any],
    proof: Mapping[str, Any],
    receipt_binding_valid: bool,
) -> tuple[int | None, str]:
    """Return only causal targets justified by the registered actual proof."""

    if not receipt_binding_valid:
        return None, "INVALID_RECEIPT_BINDING"
    candidate_id = str(candidate.get("candidate_id", ""))
    required_positive = (
        "exact_identity",
        "candidate_local_edit",
        "unaffected_ast_paths_preserved",
        "target_was_discrepant",
        "target_recovered",
        "intervention_changed",
        "independent_reference",
        "protected_controls_passed",
        "upstream_evidence_complete",
        "all_alternatives_resolved",
    )
    if (
        proof.get("assessment") == "SUPPORTED"
        and outcome.get("verdict") == "VERIFIED_IN_SCOPE"
        and outcome.get("selected_candidate_id") == candidate_id
        and all(proof.get(field) is True for field in required_positive)
        and _constraint_checks_passed(proof)
    ):
        return 1, "VERIFIED_CAUSAL_SUPPORT_EXPOSED_SCOPE"

    if proof.get("assessment") != "EXCLUDED" or proof.get("exact_identity") is not True:
        return None, "UNKNOWN_NOT_COERCED_TO_NEGATIVE"
    family = str(candidate.get("family", ""))
    inventory = proof.get("inventory_comparison")
    inventory_exclusion = (
        family in {"F01", "F02"}
        and isinstance(inventory, Mapping)
        and inventory.get("status") == "MATCH"
        and int(inventory.get("extra_multiplicity", 0)) == 0
        and int(inventory.get("missing_multiplicity", 0)) == 0
    )
    structural_exclusion = (
        family in {"F04", "F05"}
        and proof.get("compile_reason")
        in {"REQUIRED_PREDICATE_ALREADY_PRESENT", "REQUIRED_GRAIN_ALREADY_PRESENT"}
    )
    if inventory_exclusion or structural_exclusion:
        return 0, "VERIFIED_PUBLIC_STRUCTURAL_EXCLUSION_EXPOSED_SCOPE"
    return None, "EXCLUSION_NOT_CAUSAL_NEGATIVE"


def build_actual_n6_observations(
    executions: Sequence[Mapping[str, Any]],
    profiles: Sequence[EngineeringCase],
    gate_b_status: str,
) -> dict[str, Any]:
    """Build actual exposed-development probe/cost observations.

    Measured PostgreSQL results remain separate from benchmark eligibility: no
    row becomes training data and no N6 policy is fitted.
    """

    profile_by_id = _profile_map(profiles)
    inventory: list[dict[str, Any]] = []
    rows: list[dict[str, Any]] = []
    seen_incidents: set[str] = set()
    valid_target_counts = {"positive": 0, "negative": 0, "unknown": 0}

    for execution in executions:
        incident_id = str(execution.get("incident_id", ""))
        outcome = execution.get("outcome")
        if not incident_id or incident_id in seen_incidents or not isinstance(outcome, Mapping):
            raise ReadinessError("ACTUAL_EXECUTION_INVENTORY_INVALID")
        seen_incidents.add(incident_id)
        profile = profile_by_id.get(incident_id)
        if profile is None:
            raise ReadinessError(f"ACTUAL_EXECUTION_PROFILE_MISSING:{incident_id}")
        if outcome.get("incident_id") != incident_id:
            raise ReadinessError(f"ACTUAL_EXECUTION_INCIDENT_BINDING_INVALID:{incident_id}")
        receipts_value = outcome.get("receipts")
        candidates_value = outcome.get("candidates")
        proofs_value = outcome.get("proofs")
        graph = outcome.get("receipt_graph")
        if not isinstance(receipts_value, list) or not isinstance(graph, Mapping):
            raise ReadinessError(f"ACTUAL_EXECUTION_EVIDENCE_MISSING:{incident_id}")
        candidates = {
            str(row.get("candidate_id")): row
            for row in candidates_value or []
            if isinstance(row, Mapping) and row.get("candidate_id")
        }
        proofs = {
            str(row.get("candidate_id")): row
            for row in proofs_value or []
            if isinstance(row, Mapping) and row.get("candidate_id")
        }
        if set(candidates) != set(proofs):
            raise ReadinessError(f"ACTUAL_CANDIDATE_PROOF_COVERAGE_INVALID:{incident_id}")
        receipts = {
            str(row.get("receipt_id")): row
            for row in receipts_value
            if isinstance(row, Mapping) and row.get("receipt_id")
        }
        if len(receipts) != len(receipts_value):
            raise ReadinessError(f"ACTUAL_RECEIPT_INVENTORY_INVALID:{incident_id}")
        graph_valid = graph.get("valid") is True
        verified_receipts = set(str(value) for value in graph.get("verified_receipt_ids", []))

        groups: list[tuple[str, Mapping[str, Any] | None, Mapping[str, Any] | None, list[str]]] = []
        baseline_ids = [
            receipt_id for receipt_id, receipt in receipts.items()
            if receipt.get("role") == "OBSERVED_BASELINE"
        ]
        groups.append(("BASELINE_CONTRACT_KPI", None, None, baseline_ids))
        groups.extend(
            (
                "CANDIDATE_LOCAL_EVIDENCE",
                candidates[candidate_id],
                proofs[candidate_id],
                [str(value) for value in proofs[candidate_id].get("receipt_ids", [])],
            )
            for candidate_id in sorted(candidates)
        )

        for index, (probe_role, candidate, proof, receipt_ids) in enumerate(groups, start=1):
            if any(receipt_id not in receipts for receipt_id in receipt_ids):
                raise ReadinessError(f"ACTUAL_PROOF_RECEIPT_MISSING:{incident_id}")
            bound = graph_valid and bool(receipt_ids) and set(receipt_ids).issubset(verified_receipts)
            query_observations = []
            for receipt_id in receipt_ids:
                receipt = receipts[receipt_id]
                query_observations.append({
                    "claim_status": "MEASURED",
                    "receipt_id": receipt_id,
                    "action_id": receipt.get("action_id"),
                    "role": receipt.get("role"),
                    "issuer": receipt.get("issuer"),
                    "execution_backend": receipt.get("execution_backend"),
                    "execution_status": receipt.get("execution_status"),
                    "transaction_read_only": receipt.get("transaction_read_only"),
                    "transaction_isolation": receipt.get("transaction_isolation"),
                    "transaction_snapshot_id": receipt.get("transaction_snapshot_id"),
                    "transaction_snapshot_digest": receipt.get("transaction_snapshot_digest"),
                    "query_digest": receipt.get("query_digest"),
                    "result_columns": receipt.get("result_columns"),
                    "result_rows": receipt.get("result_rows"),
                    "result_digest": receipt.get("result_digest"),
                    "result_row_count": receipt.get("result_row_count"),
                    "sql_executions": receipt.get("sql_executions"),
                    "wall_ms": receipt.get("wall_ms"),
                })
            candidate_id = None if candidate is None else str(candidate["candidate_id"])
            probe_identity = {
                "incident_id": incident_id,
                "contract_id": str(profile.contract.get("contract_id", "")),
                "structure": profile.structure,
                "probe_role": probe_role,
                "candidate_id": candidate_id,
            }
            probe_id = "IE1-ACTUAL-PROBE-" + canonical_digest(probe_identity)[:24].upper()
            inventory.append({
                "claim_status": "MEASURED",
                "probe_id": probe_id,
                **probe_identity,
                "common_method_pool": ["P0", "P1", "P2"],
                "actual_method_executed": "P0",
                "p1_p2_execution_status": "NOT_RUN_GATE_BLOCKED",
                "contains_reference_or_gold": False,
                "receipt_binding_valid": bound,
            })
            if candidate is None or proof is None:
                causal_target, target_status = None, "NOT_APPLICABLE_BASELINE"
            else:
                causal_target, target_status = _causal_target(
                    outcome=outcome,
                    candidate=candidate,
                    proof=proof,
                    receipt_binding_valid=bound,
                )
            if causal_target == 1:
                valid_target_counts["positive"] += 1
            elif causal_target == 0:
                valid_target_counts["negative"] += 1
            else:
                valid_target_counts["unknown"] += 1
            rows.append({
                "claim_status": "MEASURED" if query_observations else "NOT_VERIFIED",
                "row_id": f"{incident_id}:P{index:02d}",
                "incident_id": incident_id,
                "dependency_group_id": incident_id,
                "probe_id": probe_id,
                "candidate_id": candidate_id,
                "candidate_family": None if candidate is None else candidate.get("family"),
                "runtime_verdict_context": outcome.get("verdict"),
                "proof_assessment": None if proof is None else proof.get("assessment"),
                "receipt_graph_valid": graph_valid,
                "receipt_binding_valid": bound,
                "actual_query_observations": query_observations,
                "actual_physical_sql_executions": sum(
                    int(row.get("sql_executions") or 0) for row in query_observations
                ),
                "actual_wall_ms": sum(float(row.get("wall_ms") or 0.0) for row in query_observations),
                "actual_result_rows": sum(
                    int(row.get("result_row_count") or 0) for row in query_observations
                ),
                "causal_target": causal_target,
                "causal_target_status": target_status,
                "candidate_resolution_utility": 1 if causal_target in {0, 1} else None,
                "utility_definition": "VALID_CAUSAL_CANDIDATE_RESOLUTION_WITHIN_EXPOSED_SCOPE",
                "eligible_for_n6_training": False,
                "exclusion_reasons": [
                    "EXPOSED_ENGINEERING_NOT_R3",
                    "GATE_B_NOT_PASS" if gate_b_status != "PASS" else "NO_N6_GATE_APPROVAL",
                ],
            })

    return {
        "claim_status": "BLOCKED",
        "scope": "EXPOSED_ENGINEERING_ACTUAL_POSTGRESQL_DEVELOPMENT_ONLY",
        "status": "ACTUAL_DEVELOPMENT_OBSERVATIONS_COLLECTED_POLICY_BLOCKED",
        "gate_b_status": gate_b_status,
        "common_probe_inventory": {
            "claim_status": "MEASURED",
            "row_count": len(inventory),
            "incident_group_count": len(seen_incidents),
            "rows": inventory,
            "eligible_as_independent_benchmark": False,
        },
        "cost_utility_dataset": {
            "claim_status": "MEASURED",
            "row_count": len(rows),
            "incident_group_count": len(seen_incidents),
            "rows": rows,
            "actual_sql_executions": sum(row["actual_physical_sql_executions"] for row in rows),
            "actual_wall_ms": sum(row["actual_wall_ms"] for row in rows),
            "actual_result_rows": sum(row["actual_result_rows"] for row in rows),
            "valid_causal_target_counts": valid_target_counts,
            "training_eligible_row_count": 0,
            "dataset_status": "ACTUAL_COST_PARTIAL_CAUSAL_TARGETS_EXPOSED_NOT_TRAINING_DATA",
        },
        "reasons": [
            "EXPOSED_ENGINEERING_NOT_R3",
            "GATE_B_NOT_PASS" if gate_b_status != "PASS" else "NO_N6_GATE_APPROVAL",
            "P1_P2_COMMON_POOL_EXECUTION_NOT_RUN",
        ],
        "product_enabled": False,
        "policy_fit_count": 0,
        "n6_execution_count": 0,
    }


def build_impact_readiness(
    gate_a: Mapping[str, Any], profiles: Sequence[EngineeringCase]
) -> dict[str, Any]:
    """Bind potential report mappings without claiming downstream impact."""

    cases = _case_map(gate_a)
    profiles_by_id = {profile.case_id: profile for profile in profiles}
    missing_profiles = sorted(set(cases) - set(profiles_by_id))
    if missing_profiles:
        raise ReadinessError("IMPACT_PROFILE_MISSING_FOR_BOUND_RUNTIME:" + ",".join(missing_profiles))
    not_executed = sorted(set(profiles_by_id) - set(cases))
    rows: list[dict[str, Any]] = []
    for case_id in sorted(cases):
        profile = profiles_by_id[case_id]
        runtime_row = cases[case_id]
        mappings = profile.contract.get("report_mappings") or []
        rows.append(
            {
                "claim_status": "PROJECT_DESIGN",
                "incident_id": profile.case_id,
                "contract_id": profile.contract.get("contract_id"),
                "potential_report_mappings": list(mappings),
                "mapping_count": len(mappings),
                "runtime_verdict_context": runtime_row.get("observed_verdict"),
                "observed_downstream_change": None,
                "production_impact_measured": False,
                "required_next_evidence": [
                    "REPORT_OWNER_CONFIRMED_LINEAGE",
                    "BEFORE_AFTER_REPORT_QUERY_RECEIPTS_ON_AUTHORIZED_SANDBOX",
                    "PROTECTED_METRIC_CHECKS",
                ],
            }
        )
    return {
        "claim_status": "PROJECT_DESIGN",
        "scope": "EXPOSED_SYNTHETIC_ENGINEERING_REPORT_MAPPING",
        "status": "MAPPING_READY_DOWNSTREAM_EFFECT_NOT_MEASURED",
        "incident_count": len(rows),
        "profile_inventory_count": len(profiles_by_id),
        "not_executed_in_bound_run_profile_ids": not_executed,
        "rows": rows,
        "production_impact_claimed": False,
    }


def _forbidden_paths(value: Any, prefix: str = "") -> list[str]:
    found: list[str] = []
    if isinstance(value, Mapping):
        for key, item in value.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            if str(key).lower() in _REVIEWER_FORBIDDEN_KEYS:
                found.append(path)
            found.extend(_forbidden_paths(item, path))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            found.extend(_forbidden_paths(item, f"{prefix}[{index}]"))
    return found


def assess_stage1_packet(packet: Mapping[str, Any], blank_form_path: Path) -> dict[str, Any]:
    """Validate public evidence fields while preserving reviewer count zero."""

    forbidden = _forbidden_paths(packet)
    cases = packet.get("cases")
    if not isinstance(cases, list) or not cases:
        raise ReadinessError("STAGE1_CASES_MISSING")
    required = {
        "blind_case_id",
        "observed_sql",
        "contract",
        "observed_kpi",
        "authorized_contract_result",
        "authorized_evidence",
        "source_attestation",
        "review_questions",
    }
    incomplete = [
        str(row.get("blind_case_id", index))
        for index, row in enumerate(cases)
        if not isinstance(row, Mapping) or not required.issubset(row)
    ]
    reviewer_count = packet.get("human_reviewer_count")
    ready = not forbidden and not incomplete and reviewer_count == 0 and blank_form_path.is_file()
    return {
        "claim_status": "MEASURED",
        "status": "STAGE1_EVIDENCE_PACKET_READY_NO_HUMAN_RESPONSE" if ready else "INCOMPLETE",
        "blind_case_count": len(cases),
        "human_reviewer_count": reviewer_count,
        "response_recorded": False,
        "required_evidence_fields_present": not incomplete,
        "incomplete_case_ids": incomplete,
        "public_forbidden_key_hits": forbidden,
        "blank_response_form_present": blank_form_path.is_file(),
        "independent_review_complete": False,
    }


def browser_e2e_plan() -> dict[str, Any]:
    return {
        "claim_status": "PROJECT_DESIGN",
        "status": "READY_TO_EXECUTE_ON_LOOPBACK_NOT_YET_MEASURED",
        "latest_measured_attempt": "BLOCKED_BROWSER_ACCESS_HOST_UNAVAILABLE",
        "adverse_evidence_path": "runs/20261205_independent_engine_trust_custody_01/browser_e2e.json",
        "adverse_attempt_preserved": True,
        "external_service_required": False,
        "base_url": "http://127.0.0.1:18085",
        "checks": [
            {"step": "OPEN_ROOT", "assert": "Vietnamese onboarding shell renders"},
            {"step": "READ_HEALTH", "assert": "Gate and reviewer-zero status visible"},
            {"step": "SELECT_REGISTERED_INCIDENT", "assert": "No arbitrary SQL control exists"},
            {"step": "RUN_P0", "assert": "Evidence view contains verdict and receipt count"},
            {"step": "READ_IMPACT", "assert": "Potential mapping is not presented as measured impact"},
            {"step": "CONFIRM_N6_OFF", "assert": "P2/N6 disabled warning remains visible"},
        ],
        "measured_browser_run_count": 0,
    }


def build_readiness_bundle(
    gate_a: Mapping[str, Any],
    preflight: Mapping[str, Any],
    profiles: Sequence[EngineeringCase],
    stage1_packet: Mapping[str, Any],
    blank_form_path: Path,
    actual_executions: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    gate_b_status = str((preflight.get("gate_b") or {}).get("status", "NOT_VERIFIED"))
    n6 = (
        build_n6_readiness(gate_a, profiles, gate_b_status)
        if actual_executions is None
        else build_actual_n6_observations(actual_executions, profiles, gate_b_status)
    )
    bundle = {
        "schema_version": "independent-engine-v1-readiness-2.0.0",
        "claim_status": "MEASURED",
        "scope": "EXPOSED_ENGINEERING_AND_READINESS_ONLY",
        "source_run_id": gate_a.get("run_id"),
        "n4": build_n4_assessment(gate_a, profiles),
        "n6": n6,
        "impact_analysis": build_impact_readiness(gate_a, profiles),
        "reviewer_stage1": assess_stage1_packet(stage1_packet, blank_form_path),
        "browser_e2e": browser_e2e_plan(),
        "guardrails": {
            "claim_status": "MEASURED",
            "benchmark_groups_created": 0,
            "model_fit_count": 0,
            "sealed_pilot_opened": False,
            "r4_opened": False,
            "human_response_created": False,
            "n6_product_enabled": False,
        },
    }
    bundle["bundle_commitment_sha256"] = canonical_digest(bundle)
    return bundle
