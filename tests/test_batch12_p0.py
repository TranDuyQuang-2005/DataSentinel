"""Focused P0 discriminator regressions over public-only controls."""
from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path

from research.bcrv_v4.candidates import derive_candidates
from research.bcrv_v4.event_evidence import content_sha256, evaluate_event_evidence
from research.bcrv_v4.policy import VerificationPolicyV4
from research.bcrv_v4.registry import broker_plan

ROOT = Path(__file__).resolve().parents[1]


def assets():
    public = json.loads((
        ROOT / "data/derived/ds_rca_v6_focused/public_incidents.json"
    ).read_text(encoding="utf-8"))["incidents"]
    bindings = json.loads((
        ROOT / "data/derived/ds_rca_v6_focused/broker_registry.json"
    ).read_text(encoding="utf-8"))["bindings"]
    return public, {row["incident_handle"]: row for row in bindings}


def selected(case):
    return next(row for row in derive_candidates(case) if row.patch_plan_id)


def test_historical_b12_caller_bundles_cannot_discard_data_alternatives():
    public, registry = assets()
    checked = 0
    for case in public:
        if "authorized_event_evidence" in case:
            assert evaluate_event_evidence(case)["status"] == "INSUFFICIENT_EVIDENCE"
        candidates = derive_candidates(case)
        if not any(row.patch_plan_id for row in candidates):
            continue
        plan = broker_plan(case, selected(case).candidate_id, registry).plan
        VerificationPolicyV4._validate_plan(plan)
        mechanisms = {row.candidate_id: row.mechanism for row in candidates}
        data = [row for row in plan.candidate_assessments if mechanisms[row.candidate_id] in {"DATA_MISSING", "DATA_DUPLICATE_OR_EXTRA"}]
        assert len(data) == 2
        assert {row.status for row in data} == {"UNTESTED"}
        assert all(not row.evidence_ids for row in data)
        checked += 1
    assert checked == 6
