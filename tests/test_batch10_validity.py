"""Batch 10 regressions for A25-A27 plan and evidence integrity."""
from __future__ import annotations

import json
import runpy
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from research.bcrv_v4.models import CandidateAssessment
from research.bcrv_v4.policy import PolicyInputError
from research.bcrv_v4.registry import broker_plan


ROOT = Path(__file__).resolve().parents[1]
HISTORICAL_HELPERS = runpy.run_path(str(ROOT / "tests" / "test_batch09_policy.py"))
plan = HISTORICAL_HELPERS["plan"]
receipts = HISTORICAL_HELPERS["receipts"]
evaluate = HISTORICAL_HELPERS["evaluate"]


def test_a26_empty_assessment_cannot_hide_inventory_alternative():
    with pytest.raises(PolicyInputError, match="INVALID_CANDIDATE_ASSESSMENTS"):
        evaluate(plan(assessments=()), receipts())


def test_a26_invented_evidence_id_is_not_accepted():
    assessments = (
        CandidateAssessment("ALT", "LOGICALLY_EXCLUDED", ("NOT-ISSUED",), "caller assertion"),
    )
    tampered = replace(plan(), candidate_assessments=assessments)
    with pytest.raises(PolicyInputError, match="ASSESSMENT_EVIDENCE_NOT_BOUND"):
        evaluate(tampered, receipts())


def test_a27_aggregate_scope_is_not_supported_by_relational_receipts():
    with pytest.raises(PolicyInputError, match="INVALID_SCOPE"):
        evaluate(plan(scope="AGGREGATES_ONLY"), receipts())


def test_a27_changed_noop_invalidates_main_verdict():
    rows = list(receipts())
    rows[3] = replace(rows[3], result_rows=rows[1].result_rows)
    decision = evaluate(plan(), tuple(rows))
    assert decision.verdict == "INSUFFICIENT_EVIDENCE"
    assert decision.noop_control_verdict == "UNEXPECTED_CHANGE"
    assert "NOOP_CONTROL_INTEGRITY_VIOLATION" in decision.reasons


def test_plan_content_change_requires_new_identity():
    with pytest.raises(PolicyInputError, match="PLAN_CONTENT_IDENTITY_MISMATCH"):
        evaluate(replace(plan(), max_wall_ms=4000), receipts())


def test_a25_registry_policy_perturbation_cannot_change_plan():
    public_doc = json.loads((
        ROOT / "data" / "derived" / "ds_rca_v4_engineering" / "public_incidents.json"
    ).read_text(encoding="utf-8"))
    registry_doc = json.loads((
        ROOT / "data" / "derived" / "ds_rca_v4_engineering" / "broker_registry.json"
    ).read_text(encoding="utf-8"))
    public = public_doc["incidents"][0]
    binding = next(row for row in registry_doc["bindings"] if row["incident_handle"] == public["incident_handle"])
    from research.bcrv_v4.candidates import derive_candidates
    selected = next(row for row in derive_candidates(public) if row.patch_plan_id)
    first = broker_plan(public, selected.candidate_id, {public["incident_handle"]: {
        **binding, "alternative_policy": "STRUCTURAL_COMPOSITE_EXCLUSION",
    }})
    second = broker_plan(public, selected.candidate_id, {public["incident_handle"]: {
        **binding, "alternative_policy": "UNRESOLVED_ALTERNATIVES",
    }})
    assert first.plan.public_dict() == second.plan.public_dict()




def test_a28_unsupported_candidate_still_executes_observation_lane():
    public_doc = json.loads((
        ROOT / "data" / "derived" / "ds_rca_v4_engineering" / "public_incidents.json"
    ).read_text(encoding="utf-8"))
    public = dict(public_doc["incidents"][0])
    public["observed_sql"] = public["observed_sql"].replace(
        "GROUP BY", "AND o.order_id IS NOT NULL GROUP BY"
    )
    from research.bcrv_v4.candidates import structural_artifact_sha256
    from research.bcrv_v4.diagnose import diagnose
    from research.bcrv_v4.detection import _digest
    registered = broker_plan(public, "DETECTION_ONLY", {
        public["incident_handle"]: {
            "schema": "b10_test",
            "db_role": "ds_diag_b09_test",
            "public_artifact_sha256": structural_artifact_sha256(
                public["observed_sql"], public["contract"]
            ),
        }
    })
    source = {row.action_id: row for row in receipts()}
    rows = []
    finished = datetime.now(timezone.utc)
    for action in registered.plan.actions:
        row = source[action.action_id]
        rows.append(replace(
            row, plan_id=registered.plan.plan_id,
            incident_handle=public["incident_handle"], candidate_id="DETECTION_ONLY",
            role=action.role, template_sha256=action.template_sha256,
            patch_sha256=action.patch_sha256,
            result_digest_sha256=_digest(row.result_columns, row.result_rows),
            started_at_utc=(finished - timedelta(milliseconds=1)).isoformat(),
            finished_at_utc=finished.isoformat(),
        ).public_dict())

    class FakeBroker:
        executed_patch = False

        def observe(self, incident_handle):
            assert incident_handle == public["incident_handle"]
            return {
                "plan": registered.plan.public_dict(),
                "receipts": rows,
                "cost": {"attempted_sql_executions": 16},
            }

        def verify(self, values):
            return {row["receipt_id"] for row in values}

        def execute_plan(self, incident_handle, candidate_id):
            self.executed_patch = True
            raise AssertionError("unsupported incident must not replay a patch")

    fake = FakeBroker()
    result = diagnose(public, fake)
    assert result["detection"]["status"] == "DISCREPANCY_OBSERVED"
    assert result["verdict"] == "DIAGNOSED_UNVERIFIED"
    assert result["reasons"] == ["NO_SUPPORTED_SCOPED_PATCH"]
    assert len(result["observation"]["receipts"]) == 4
    assert not fake.executed_patch




def test_a31_versioned_batch10_role_is_allowed_but_arbitrary_role_fails():
    valid = tuple(replace(row, db_role="ds_diag_b10_00") for row in receipts())
    assert evaluate(plan(), valid).verdict == "VERIFIED_IN_SCOPE"
    batch11 = tuple(replace(row, db_role="ds_diag_b11_00") for row in receipts())
    assert evaluate(plan(), batch11).verdict == "VERIFIED_IN_SCOPE"
    invalid = tuple(replace(row, db_role="postgres") for row in receipts())
    decision = evaluate(plan(), invalid)
    assert decision.verdict == "INSUFFICIENT_EVIDENCE"
    assert "INVALID_DATABASE_ROLE_OR_MODE" in decision.reasons
