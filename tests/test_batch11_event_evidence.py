"""A36 regressions for independent business-event evidence boundaries."""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone

from research.bcrv_v4.candidates import derive_candidates
from research.bcrv_v4.event_evidence import content_sha256, evaluate_event_evidence

NOW = datetime(2026, 12, 3, 16, 30, tzinfo=timezone.utc)


def public_incident():
    contract = {
        "id": "O2C-B11", "version": "1", "metrics": ["m01", "m02", "m03", "m04", "m05"],
        "target_metrics": ["m02"], "status_column": "status", "eligible_status": "delivered",
        "cohort_date_column": "purchase_date", "metric_specs": [],
        "authorized_event_sources": [{"source_id": "SRC-LEDGER-ITEM", "source_kind": "SYNTHETIC_UPSTREAM_EVENT_MANIFEST", "authorization_id": "AUTH-TEST", "role": "ITEM", "object": "order_items", "key_columns": ["order_id", "item_id"], "snapshot_id": "SNAP-TEST", "cohort_scope": ["2026-01"]}],
        "relations": [
            {"role": "ORDER", "kind": "PARENT", "table": "orders", "parent_key": "order_id"},
            {"role": "ITEM", "kind": "CHILD", "table": "order_items", "parent_key": "order_id", "event_key_columns": ["order_id", "item_id"], "cardinality_to_parent": "MANY_TO_ONE", "metrics": {"m02": {}, "m03": {}}},
            {"role": "PAYMENT", "kind": "CHILD", "table": "payments", "parent_key": "order_id", "cardinality_to_parent": "MANY_TO_ONE", "metrics": {"m04": {}, "m05": {}}},
        ],
    }
    evidence = {
        "source_id": "SRC-LEDGER-ITEM", "source_kind": "SYNTHETIC_UPSTREAM_EVENT_MANIFEST", "authorization_id": "AUTH-TEST",
        "role": "ITEM", "object": "order_items", "key_columns": ["order_id", "item_id"],
        "snapshot_id": "SNAP-TEST", "cohort_scope": ["2026-01"],
        "expected_events": [{"order_id": "o1", "item_id": "i1"}, {"order_id": "o1", "item_id": "i2"}],
        "observed_events": [{"order_id": "o1", "item_id": "i1"}],
        "completeness": "COMPLETE", "issued_at_utc": "2026-12-03T16:00:00+00:00",
        "valid_until_utc": "2026-12-04T16:00:00+00:00", "content_sha256": "",
    }
    evidence["content_sha256"] = content_sha256(evidence)
    return {
        "incident_handle": "INC-EVENT-EVIDENCE", "contract": contract,
        "snapshot_id": "SNAP-TEST", "authorized_cohorts": ["2026-01"],
        "authorized_event_evidence": evidence,
        "observed_sql": "SELECT to_char(o.purchase_date,'YYYY-MM') AS cohort,count(DISTINCT o.order_id) AS m01,sum(i.price_cents) AS m02,sum(i.price_cents+i.freight_cents) AS m03,sum(p.payment_cents) AS m04,count(p.*) AS m05 FROM incident.orders o LEFT JOIN incident.order_items i ON i.order_id=o.order_id LEFT JOIN incident.payments p ON p.order_id=o.order_id WHERE o.status='delivered' GROUP BY to_char(o.purchase_date,'YYYY-MM')",
    }


def resign(value):
    value["authorized_event_evidence"]["content_sha256"] = content_sha256(value["authorized_event_evidence"])
    return value


def test_all_caller_manifests_are_rejected_even_when_hashes_match():
    for mode in ("complete", "empty", "extra", "incomplete", "stale", "unauthorized", "duplicate_key"):
        public = public_incident()
        manifest = public["authorized_event_evidence"]
        if mode == "empty": manifest.update(expected_events=[], observed_events=[])
        if mode == "extra": manifest["observed_events"].append({"order_id":"o9","item_id":"i9"})
        if mode == "incomplete": manifest["completeness"] = "INCOMPLETE"
        if mode == "stale": manifest["valid_until_utc"] = "2026-01-01T00:00:00+00:00"
        if mode == "unauthorized": public["contract"]["authorized_event_sources"] = []
        if mode == "duplicate_key": manifest["key_columns"] = ["bogus", "bogus"]
        resign(public)
        result = evaluate_event_evidence(public, now=NOW)
        assert result["status"] == "INSUFFICIENT_EVIDENCE"
        assert result["reason"] == "CALLER_SUPPLIED_EVENT_INVENTORY_NOT_TRUSTED"
        assert not result["business_event_integrity_established"]
        assert not [row for row in derive_candidates(public) if "AUTHORIZED_COMPLETE_EVENT_MANIFEST_DELTA" in row.reasons]


def test_absent_manifest_is_unavailable_not_clean():
    public = public_incident()
    public.pop("authorized_event_evidence")
    result = evaluate_event_evidence(public, now=NOW)
    assert result["status"] == "UNAVAILABLE"
    assert result["business_event_integrity_established"] is False
