from __future__ import annotations

from copy import deepcopy

import pytest

from research.independent_engine_v1.compiler import compile_candidate_action
from research.independent_engine_v1.engineering import engineering_cases
from research.independent_engine_v1.public import (
    PublicInputError,
    derive_public_candidates,
    digest,
    predicate_inventory,
    validate_public_incident,
)
from research.independent_engine_v1.trust import verify_engine_receipts
from research.independent_engine_v1.admission import admit_candidate_label
from research.independent_engine_v1.scoring import score_locked_outputs
from research.remediation_v2_trust.receipts import ReceiptExpectation, issue_receipt


def _incident(case_index: int = 0) -> dict:
    case = engineering_cases("unit_schema")[case_index]
    expected = {"columns": list(case.expected_columns), "rows": [list(row) for row in case.expected_rows]}
    return {
        "incident_id": case.case_id,
        "source": {
            "connector_id": "UNIT", "snapshot_id": "UNIT-SNAPSHOT",
            "snapshot_digest": "1" * 64, "catalog_digest": "2" * 64,
            "source_type": "SYNTHETIC_LOCAL",
        },
        "observed_sql": case.observed_sql,
        "contract": case.contract,
        "symptom": {
            "target_metric": case.expected_columns[-1], "state": "TARGET_DISCREPANT",
            "observed_result_digest": "3" * 64,
            "authorized_expected_result": {
                "reference_id": "UNIT-REF", "provenance": "INDEPENDENT_CONTROL_CALCULATION",
                **expected, "digest": digest(expected),
            },
        },
        "authorized_evidence": case.authorized_evidence,
        "registration": {
            "plan_id": "UNIT-PLAN", "contract_version": str(case.contract["contract_id"]),
            "registered_at_utc": "2026-12-04T00:00:00+00:00",
            "allowed_families": ["F01", "F02", "F03", "F04", "F05"],
        },
    }


@pytest.mark.parametrize("field", ["reference_sql", "gold_label", "private_label", "correct_sql"])
def test_public_boundary_rejects_answer_fields_recursively(field: str) -> None:
    incident = _incident()
    incident["authorized_evidence"][field] = "SELECT 1"
    with pytest.raises(PublicInputError, match="FORBIDDEN_ANSWER_FIELD"):
        validate_public_incident(incident)


def test_filter_semantics_distinguish_equality_inequality_and_compound_boolean() -> None:
    assert predicate_inventory("SELECT * FROM t WHERE status='APPROVED'") == ("status = 'APPROVED'",)
    assert predicate_inventory("SELECT * FROM t WHERE status<>'APPROVED'") == ("status <> 'APPROVED'",)
    assert predicate_inventory("SELECT * FROM t WHERE status='APPROVED' AND region='N'") == (
        "region = 'N'", "status = 'APPROVED'"
    )


def test_candidate_generation_uses_public_structure_not_case_family() -> None:
    incident = _incident(0)
    first = derive_public_candidates(incident)
    renamed = deepcopy(incident)
    renamed["incident_id"] = "RENAMED-WITHOUT-FAMILY-TOKEN"
    second = derive_public_candidates(renamed)
    assert [(row["family"], row["mechanism"]) for row in first] == [
        (row["family"], row["mechanism"]) for row in second
    ]
    assert {row["family"] for row in first} == {"F01", "F02", "F05"}


def test_f03_compiler_builds_contract_derived_preaggregation_without_reference_sql() -> None:
    incident = _incident(3)
    candidate = next(row for row in derive_public_candidates(incident) if row["family"] == "F03")
    compiled = compile_candidate_action(incident, candidate)
    assert compiled.status == "COMPILED"
    assert compiled.reason == "CONTRACT_DERIVED_CHILD_PREAGGREGATION"
    assert "SELECT sale_id, SUM(amount)" in compiled.actions[0].sql
    assert "SUM(l.line_total) AS line_total" in compiled.actions[0].sql
    assert "SUM(c.cash_total) AS cash_total" in compiled.actions[0].sql
    assert "GROUP BY" in compiled.actions[0].sql
    assert "reference" not in compiled.actions[0].sql.lower()
    assert "correct" not in compiled.actions[0].sql.lower()


def test_cte_f03_is_visible_and_fails_closed() -> None:
    case_index = next(index for index, case in enumerate(engineering_cases()) if case.case_id == "ENG-UNSUPPORTED-CTE")
    incident = _incident(case_index)
    candidate = next(row for row in derive_public_candidates(incident) if row["family"] == "F03")
    compiled = compile_candidate_action(incident, candidate)
    assert compiled.status == "UNSUPPORTED"
    assert compiled.reason == "F03_CTE_OR_SUBQUERY_REWRITE_NOT_SUPPORTED"


def test_f04_compiler_adds_missing_predicate_alongside_unrelated_where_clause() -> None:
    incident = _incident(8)
    # Keep an existing WHERE conjunct on a different column.  The required
    # contract predicate must still be added, not mistaken as already present.
    incident["observed_sql"] = incident["observed_sql"].replace(
        " GROUP BY ", " WHERE d.amount >= 0 GROUP BY ", 1,
    )
    candidate = next(
        row for row in derive_public_candidates(incident) if row["family"] == "F04"
    )
    compiled = compile_candidate_action(incident, candidate)
    assert compiled.status == "COMPILED"
    assert compiled.reason == "FILTER_AST_EDIT"
    assert "d.amount >= 0" in compiled.actions[0].sql
    assert "status = 'APPROVED'" in compiled.actions[0].sql


def _expectation(action_id: str) -> ReceiptExpectation:
    return ReceiptExpectation(
        action_id=action_id, plan_id="P", run_id="R", session_id="S", incident_id="I",
        candidate_id="C", contract_digest="1" * 64, schema_digest="2" * 64,
        cohort_digest="3" * 64, metric_digest="4" * 64, snapshot_digest="5" * 64,
        template_digest="6" * 64, query_digest="7" * 64, ast_edit_digest="8" * 64,
        role="PROBE", result_columns=("x",), max_result_rows=2,
    )


def _receipt(action_id: str, parents: list[str], key: bytes) -> dict:
    from datetime import datetime, timedelta, timezone
    now = datetime.now(timezone.utc)
    expectation = _expectation(action_id)
    payload = {
        "action_id": action_id, "plan_id": "P", "run_id": "R", "session_id": "S",
        "incident_id": "I", "candidate_id": "C", "contract_digest": "1" * 64,
        "schema_digest": "2" * 64, "cohort_digest": "3" * 64, "metric_digest": "4" * 64,
        "snapshot_digest": "5" * 64, "template_digest": "6" * 64,
        "query_digest": "7" * 64, "ast_edit_digest": "8" * 64, "role": "PROBE",
        "issuer": "DATASENTINEL_REMEDIATION_V2_BROKER", "execution_backend": "POSTGRESQL",
        "execution_status": "EXECUTED_SUCCESS", "transaction_read_only": True,
        "transaction_isolation": "repeatable read", "issued_at_utc": now.isoformat(),
        "expires_at_utc": (now + timedelta(minutes=5)).isoformat(), "result_columns": ["x"],
        "result_rows": [[1]], "result_row_count": 1,
        "result_digest": digest({"columns": ["x"], "rows": [[1]]}),
        "control_result_digests": [], "sql_executions": 1, "wall_ms": 1,
        "parent_action_ids": parents,
    }
    # The trust module's digest uses the same canonical JSON for this payload.
    from research.remediation_v2_trust.receipts import digest as trust_digest
    payload["result_digest"] = trust_digest({"columns": ["x"], "rows": [[1]]})
    return issue_receipt(payload, key)


def test_parent_graph_rejects_cycle_and_missing_parent() -> None:
    key = b"k" * 32
    rows = [_receipt("A", ["B"], key), _receipt("B", ["A"], key)]
    result = verify_engine_receipts(rows, [_expectation("A"), _expectation("B")], key)
    assert not result["valid"]
    assert "PARENT_GRAPH_CYCLE" in result["reasons"]
    missing = verify_engine_receipts([_receipt("A", ["Z"], key)], [_expectation("A")], key)
    assert not missing["valid"]
    assert any("PARENT_ACTION_MISSING" in reason for reason in missing["reasons"])


def test_engineering_registry_covers_positive_negative_and_blocking_controls() -> None:
    cases = engineering_cases()
    assert len(cases) <= 24
    classes = {case.family_class for case in cases}
    assert {"F01_POSITIVE", "F02_POSITIVE", "F03_POSITIVE", "F04_POSITIVE", "F05_POSITIVE"} <= classes
    assert {"F01_F02_HARD_NEGATIVE", "F03_HARD_NEGATIVE", "F04_F05_HARD_NEGATIVE"} <= classes
    assert {"UNSUPPORTED_CONTROL", "MISSING_EVIDENCE_CONTROL", "CONFLICT_CONTROL", "BUDGET_CONTROL"} <= classes
    assert {"DIRECT_TWO_CHILD", "DIRECT_THREE_CHILD", "COMPOSITE_KEY", "CTE_DERIVED_UNSUPPORTED", "BRIDGE_AMBIGUOUS", "CHAIN_UNRESOLVED"} <= {case.structure for case in cases}


def test_label_admission_keeps_unproved_positive_and_negative_unknown() -> None:
    base = {
        "incident_id": "I", "candidate_id": "C", "object_identity": "t",
        "operator_path": "query/root", "mechanism": "F04",
        "proof_ids": ["P"], "receipt_ids": ["R"], "receipt_graph_valid": True,
    }
    assert admit_candidate_label({**base, "requested_label": "VERIFIED_POSITIVE"})["label"] == "UNKNOWN"
    assert admit_candidate_label({**base, "requested_label": "VERIFIED_NEGATIVE"})["label"] == "UNKNOWN"
    positive = {
        **base, "requested_label": "VERIFIED_POSITIVE",
        "controlled_mutation_registered_before_prediction": True,
        "baseline_target_discrepant": True, "candidate_local_intervention": True,
        "intervention_changed": True, "target_recovered": True,
        "protected_controls_passed": True, "exact_identity_supported": True,
        "reference_crosscheck_agreed": True, "alternative_causes_excluded": True,
    }
    flags_only = admit_candidate_label(positive)
    assert flags_only["label"] == "UNKNOWN"
    assert flags_only["reason"] == "CAUSAL_PROOF_MISSING"


def test_scorer_never_promotes_rank_hit_to_runtime_verification() -> None:
    body = {
        "schema_version": "unit", "records": [{
            "incident_id": "I", "ranked_candidate_ids": ["C"],
            "runtime_verdict": None, "runtime_selected_candidate_id": None,
            "receipt_graph_valid": True, "protected_controls_passed": True,
        }]
    }
    bundle = {**body, "prediction_commitment_sha256": digest(body)}
    result = score_locked_outputs(bundle, [{
        "incident_id": "I", "exact_candidate_id": "C", "independently_identifiable": True,
        "l2_proof_complete": True, "gsdr_denominator_admitted_before_prediction": True,
    }])
    assert result["rc_at_1_numerator"] == 1
    assert result["gsdr_numerator"] == 0
    assert result["records"][0]["runtime_verdict"] == "MISSING_RUNTIME_VERDICT"
    assert result["scorer_created_or_replaced_verdict"] is False
