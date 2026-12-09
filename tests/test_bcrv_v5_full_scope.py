from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import sys

import pytest

from research.bcrv_v5.binding import (
    ActionBindingV5,
    BoundPlanV5,
    EvidenceBindingV5,
    PlanBindingError,
    seal_plan,
    validate_receipt_binding,
)
from research.bcrv_v5.capability import FaultFamily, analyze_capabilities
from research.bcrv_v5.identity import canonical_sql_identity
from research.bcrv_v5.taxonomy import FailureClass, FailureStage, classify_failure, summarize_failures


ROOT = Path(__file__).resolve().parents[1]


def contract() -> dict:
    return {
        "id": "FULL-SCOPE-DEV",
        "version": "5.0.0",
        "status_column": "status",
        "eligible_status": "settled",
        "cohort_date_column": "occurred_at",
        "cohort_period": "MONTH",
        "relations": [
            {
                "role": "HEADER",
                "kind": "PARENT",
                "table": "business_headers",
                "parent_key": "header_id",
                "event_key_columns": ["header_id"],
            },
            {
                "role": "LINE",
                "kind": "CHILD",
                "table": "business_lines",
                "parent_key": "header_id",
                "event_key_columns": ["header_id", "line_no"],
                "cardinality_to_parent": "MANY_TO_ONE",
            },
            {
                "role": "PAYMENT",
                "kind": "CHILD",
                "table": "business_payments",
                "parent_key": "header_id",
                "event_key_columns": ["payment_id"],
                "cardinality_to_parent": "MANY_TO_ONE",
            },
        ],
    }


def fanout_sql(*, status: str = "settled", period: str = "YYYY-MM") -> str:
    return f"""
SELECT to_char(h.occurred_at,'{period}') AS cohort,
       count(DISTINCT h.header_id)::bigint AS m01,
       coalesce(sum(ln.amount_cents),0)::bigint AS m02,
       coalesce(sum(pay.amount_cents),0)::bigint AS m03
FROM incident.business_headers h
LEFT JOIN incident.business_lines ln ON ln.header_id=h.header_id
LEFT JOIN incident.business_payments pay ON pay.header_id=h.header_id
WHERE h.status='{status}' AND h.header_id IS NOT NULL
GROUP BY to_char(h.occurred_at,'{period}')
ORDER BY cohort
"""


def family_map(report) -> dict:
    return {row.family: row for row in report.families}


def test_ast_identity_is_dialect_pinned_alias_independent_and_render_independent():
    first = fanout_sql()
    second = """
select TO_CHAR(header.occurred_at, 'YYYY-MM') cohort,
       count(distinct header.header_id)::BIGINT m01,
       coalesce(sum(detail.amount_cents), 0)::BIGINT m02,
       coalesce(sum(tender.amount_cents), 0)::BIGINT m03
from another_schema.business_headers AS header
left join another_schema.business_lines AS detail
  on detail.header_id = header.header_id
left join another_schema.business_payments AS tender
  on tender.header_id = header.header_id
where header.status = 'settled' and not header.header_id is null
group by to_char(header.occurred_at, 'YYYY-MM') order by cohort
"""
    expected = canonical_sql_identity(first, contract())
    assert expected == canonical_sql_identity(second, contract())
    assert expected == canonical_sql_identity(first, contract())

    # A fresh interpreter is the actual broker-process boundary.  The digest
    # must not depend on SQL rendered by another in-process test.
    program = (
        "import json,sys; "
        "from research.bcrv_v5.identity import canonical_sql_identity; "
        "v=json.load(sys.stdin); print(canonical_sql_identity(v['sql'],v['contract']))"
    )
    completed = subprocess.run(
        [sys.executable, "-c", program], cwd=ROOT, input=json.dumps({"sql": second, "contract": contract()}),
        text=True, capture_output=True, check=False,
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.strip() == expected


@pytest.mark.parametrize(
    "changed",
    [
        fanout_sql(status="cancelled"),
        fanout_sql(period="YYYY"),
        fanout_sql().replace("h.header_id IS NOT NULL", "h.header_id IS NULL"),
        fanout_sql().replace(
            "ON ln.header_id=h.header_id",
            "ON ln.header_id=h.header_id AND h.status='settled'",
        ).replace("WHERE h.status='settled' AND ", "WHERE "),
        fanout_sql().replace("LEFT JOIN incident.business_lines", "INNER JOIN incident.business_lines"),
    ],
)
def test_ast_identity_retains_verdict_relevant_semantic_distinctions(changed: str):
    assert canonical_sql_identity(fanout_sql(), contract()) != canonical_sql_identity(changed, contract())


def make_plan() -> BoundPlanV5:
    action = ActionBindingV5("OBSERVE", "OBSERVED", "5" * 64, True)
    evidence = EvidenceBindingV5(
        artifact_identity_sha256="1" * 64,
        contract_identity_sha256="2" * 64,
        source_snapshot_sha256="3" * 64,
        ledger_registry_provenance_sha256="4" * 64,
        operator_paths=("query/join/000", "query/join/001"),
        relation_roles=("LINE", "PAYMENT"),
        schema_names=("fs_dev_01",),
        cohorts=("2026-01",),
        metric_ids=("m01", "m02", "m03"),
        action_ids=("OBSERVE",),
        session_id="SESSION-01",
        issued_at_utc="2026-12-04T11:59:00Z",
        expires_at_utc="2026-12-04T12:05:00Z",
    )
    return seal_plan(BoundPlanV5(
        "", "5.0.0", "INCIDENT-OPAQUE", "C5-OPAQUE", "FULL_RELATIONAL",
        evidence, (action,), 12, 6000, 500,
    ))


def receipt_for(plan: BoundPlanV5) -> dict:
    evidence = plan.evidence
    return {
        "schema_version": "5.0.0",
        "plan_id": plan.plan_id,
        "incident_handle": plan.incident_handle,
        "candidate_id": plan.candidate_id,
        "session_id": evidence.session_id,
        "artifact_identity_sha256": evidence.artifact_identity_sha256,
        "contract_identity_sha256": evidence.contract_identity_sha256,
        "source_snapshot_sha256": evidence.source_snapshot_sha256,
        "ledger_registry_provenance_sha256": evidence.ledger_registry_provenance_sha256,
        "operator_paths": list(evidence.operator_paths),
        "relation_roles": list(evidence.relation_roles),
        "schema_names": list(evidence.schema_names),
        "cohorts": list(evidence.cohorts),
        "metric_ids": list(evidence.metric_ids),
        "action_ids": list(evidence.action_ids),
        "action_id": "OBSERVE",
        "role": "OBSERVED",
        "template_identity_sha256": "5" * 64,
        "patch_identity_sha256": None,
        "transaction_read_only": True,
        "started_at_utc": "2026-12-04T12:00:00Z",
    }


def test_plan_binding_is_repeatable_and_exact_receipt_passes():
    first = make_plan()
    second = make_plan()
    assert first.plan_id == second.plan_id
    validate_receipt_binding(first, receipt_for(first), now=datetime(2026, 12, 4, 12, 1, tzinfo=timezone.utc))


@pytest.mark.parametrize(
    ("field", "replacement"),
    [
        ("incident_handle", "INCIDENT-SWAP"),
        ("candidate_id", "C5-SWAP"),
        ("session_id", "SESSION-SWAP"),
        ("artifact_identity_sha256", "a" * 64),
        ("contract_identity_sha256", "b" * 64),
        ("source_snapshot_sha256", "c" * 64),
        ("ledger_registry_provenance_sha256", "d" * 64),
        ("operator_paths", ["query/join/999"]),
        ("relation_roles", ["HEADER"]),
        ("schema_names", ["wrong_schema"]),
        ("cohorts", ["2099-01"]),
        ("metric_ids", ["m01"]),
        ("action_ids", ["UNREGISTERED"]),
    ],
)
def test_changed_semantic_artifact_snapshot_plan_or_cross_incident_receipt_fails_closed(field, replacement):
    plan = make_plan()
    receipt = receipt_for(plan)
    receipt[field] = replacement
    with pytest.raises(PlanBindingError, match="RECEIPT_BINDING_MISMATCH"):
        validate_receipt_binding(plan, receipt, now=datetime(2026, 12, 4, 12, 1, tzinfo=timezone.utc))


def test_stale_future_and_tampered_plan_fail_closed():
    plan = make_plan()
    receipt = receipt_for(plan)
    with pytest.raises(PlanBindingError, match="PLAN_EVIDENCE_EXPIRED"):
        validate_receipt_binding(plan, receipt, now=datetime(2026, 12, 4, 12, 6, tzinfo=timezone.utc))
    with pytest.raises(PlanBindingError, match="PLAN_NOT_YET_VALID"):
        validate_receipt_binding(plan, receipt, now=datetime(2026, 12, 4, 11, 58, tzinfo=timezone.utc))
    with pytest.raises(PlanBindingError, match="RECEIPT_OUTSIDE_PLAN_TTL"):
        validate_receipt_binding(
            plan,
            {**receipt, "started_at_utc": "2026-12-04T12:06:00Z"},
            now=datetime(2026, 12, 4, 12, 1, tzinfo=timezone.utc),
        )
    with pytest.raises(PlanBindingError, match="PLAN_IDENTITY_MISMATCH"):
        validate_receipt_binding(
            replace(plan, max_result_rows=501), receipt,
            now=datetime(2026, 12, 4, 12, 1, tzinfo=timezone.utc),
        )


def test_typed_capability_map_covers_f01_to_f05_without_authorising_repairs():
    event_evidence = {
        "authorized": True,
        "ledger_available": True,
        "observed_inventory_available": True,
        "complete": True,
        "provenance_bound": True,
        "snapshot_bound": True,
        "duplicate_count": 2,
        "missing_count": 1,
    }
    report = analyze_capabilities(fanout_sql(), contract(), event_evidence=event_evidence)
    mapped = family_map(report)
    assert set(mapped) == set(FaultFamily)
    assert mapped[FaultFamily.F01_DUPLICATE_EVENTS].diagnosis_supported is True
    assert mapped[FaultFamily.F02_MISSING_EVENTS].diagnosis_supported is True
    assert mapped[FaultFamily.F03_JOIN_FANOUT].diagnosis_supported is True
    assert mapped[FaultFamily.F04_FILTER].status == "SUPPORTED_CLEAN_CONTROL"
    assert mapped[FaultFamily.F05_GRAIN_AGGREGATION].status == "SUPPORTED_CLEAN_CONTROL"
    assert {row.family for row in report.hypotheses} == {
        FaultFamily.F01_DUPLICATE_EVENTS,
        FaultFamily.F02_MISSING_EVENTS,
        FaultFamily.F03_JOIN_FANOUT,
    }
    assert all(row.repair_authorized is False for row in report.hypotheses)


def test_filter_and_grain_are_exactly_localized_but_remain_unverified():
    changed_filter = analyze_capabilities(fanout_sql(status="cancelled"), contract())
    filter_candidate = next(row for row in changed_filter.hypotheses if row.family is FaultFamily.F04_FILTER)
    assert filter_candidate.operator_paths == ("query/where/000",)
    assert filter_candidate.status == "DIAGNOSED_UNVERIFIED"
    assert filter_candidate.repair_authorized is False

    changed_grain = analyze_capabilities(fanout_sql(period="YYYY"), contract())
    grain_candidate = next(row for row in changed_grain.hypotheses if row.family is FaultFamily.F05_GRAIN_AGGREGATION)
    assert grain_candidate.operator_paths == ("query/group/000",)
    assert grain_candidate.status == "DIAGNOSED_UNVERIFIED"


def test_missing_ledger_and_unsupported_function_abstain_honestly():
    no_ledger = analyze_capabilities(fanout_sql(), contract())
    mapped = family_map(no_ledger)
    assert mapped[FaultFamily.F01_DUPLICATE_EVENTS].status == "DIAGNOSED_UNVERIFIED"
    assert mapped[FaultFamily.F02_MISSING_EVENTS].status == "DIAGNOSED_UNVERIFIED"
    assert not any(row.family in {FaultFamily.F01_DUPLICATE_EVENTS, FaultFamily.F02_MISSING_EVENTS}
                   for row in no_ledger.hypotheses)

    unsupported = fanout_sql().replace("ORDER BY cohort", "ORDER BY md5(cohort::text)")
    report = analyze_capabilities(unsupported, contract())
    assert "FUNCTION_OUTSIDE_ALLOWLIST" in report.abstention_reasons
    mapped = family_map(report)
    assert mapped[FaultFamily.F03_JOIN_FANOUT].diagnosis_supported is False
    assert mapped[FaultFamily.F04_FILTER].diagnosis_supported is False
    assert mapped[FaultFamily.F05_GRAIN_AGGREGATION].diagnosis_supported is False


def test_failure_taxonomy_separates_parse_observe_diagnose_replay_and_verify():
    traces = [
        {"error_code": "UNSUPPORTED_FUNCTION"},
        {"reason_code": "COHORT_MAPPING_INCOMPLETE"},
        {"reasons": ["SEALED_EVENT_EVIDENCE_NOT_BOUND_TO_CURRENT_PLAN"]},
        {"error_code": "STALE_SNAPSHOT"},
        {"execution_status": "TIMEOUT"},
        {"verdict": "NO_EXACT_CANDIDATE"},
        {"verdict": "UNSAFE_INTERVENTION_PROTECTED_KPI_CHANGED"},
        {"verdict": "INSUFFICIENT_EVIDENCE"},
    ]
    records = [classify_failure(row) for row in traces]
    assert [row.failure_class for row in records] == [
        FailureClass.UNSUPPORTED_FUNCTION_OR_GRAMMAR,
        FailureClass.INCOMPLETE_PLAN_COHORT_METRIC_MAPPING,
        FailureClass.RECEIPT_BINDING,
        FailureClass.STALE_SNAPSHOT,
        FailureClass.PERMISSION_OR_TIMEOUT,
        FailureClass.CANDIDATE_GENERATION_MISS,
        FailureClass.UNSAFE_INTERVENTION,
        FailureClass.INSUFFICIENT_EVIDENCE,
    ]
    assert {row.stage for row in records} == set(FailureStage)
    summary = summarize_failures(traces)
    assert summary["status"] == "MEASURED_FROM_EXPLICIT_TRACES"
    assert summary["count"] == 8
    assert summary["by_failure_class"][FailureClass.RECEIPT_BINDING.value] == 1


def test_failure_classifier_rejects_success_and_never_uses_case_identity():
    with pytest.raises(ValueError, match="SUCCESS_IS_NOT_A_FAILURE"):
        classify_failure({"verdict": "PASS", "case_id": "FAMILIAR_CASE"})
    first = classify_failure({"case_id": "A", "error_code": "TIMEOUT"})
    second = classify_failure({"case_id": "B", "error_code": "TIMEOUT"})
    assert first == second
