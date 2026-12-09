"""Broker-private schema bindings and approved SQL plans."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .candidates import derive_candidates
from .models import ActionSpec, ReceiptPlan
from .patches import validate_scoped_join_patch


SAFE_SQL = """
WITH eligible AS (
  SELECT order_id, to_char(purchase_date,'YYYY-MM') AS cohort
  FROM {schema}.orders WHERE status='delivered'
), item_agg AS (
  SELECT order_id,sum(price_cents)::bigint AS m02,
         sum(price_cents+freight_cents)::bigint AS m03
  FROM {schema}.order_items GROUP BY order_id
), pay_agg AS (
  SELECT order_id,sum(payment_cents)::bigint AS m04,count(*)::bigint AS m05
  FROM {schema}.order_payments GROUP BY order_id
)
SELECT e.cohort,count(*)::bigint AS m01,
       coalesce(sum(i.m02),0)::bigint AS m02,
       coalesce(sum(i.m03),0)::bigint AS m03,
       coalesce(sum(p.m04),0)::bigint AS m04,
       coalesce(sum(p.m05),0)::bigint AS m05
FROM eligible e LEFT JOIN item_agg i USING(order_id)
LEFT JOIN pay_agg p USING(order_id)
GROUP BY e.cohort ORDER BY e.cohort
"""

FANOUT_SQL = """
SELECT to_char(o.purchase_date,'YYYY-MM') AS cohort,
       count(DISTINCT o.order_id)::bigint AS m01,
       coalesce(sum(i.price_cents),0)::bigint AS m02,
       coalesce(sum(i.price_cents+i.freight_cents),0)::bigint AS m03,
       coalesce(sum(p.payment_cents),0)::bigint AS m04,
       count(p.*)::bigint AS m05
FROM {schema}.orders o
LEFT JOIN {schema}.order_items i ON i.order_id=o.order_id
LEFT JOIN {schema}.order_payments p ON p.order_id=o.order_id
WHERE o.status='delivered'
GROUP BY to_char(o.purchase_date,'YYYY-MM') ORDER BY cohort
"""

FANOUT_RANK_SQL = FANOUT_SQL.replace("WHERE o.status='delivered'", "WHERE o.status='delivered' AND o.order_id IS NOT NULL")
HARMFUL_SQL = FANOUT_SQL.replace("sum(i.price_cents)", "sum(DISTINCT i.price_cents)")
SAFE_RANK_SQL = SAFE_SQL.replace(
    "FROM {schema}.orders WHERE status='delivered'",
    "FROM {schema}.orders WHERE status='delivered' AND order_id IS NOT NULL",
)
HARMFUL_RANK_SQL = FANOUT_RANK_SQL.replace("sum(i.price_cents)", "sum(DISTINCT i.price_cents)")
ORDER_CHECK = "SELECT to_char(purchase_date,'YYYY-MM') AS cohort,count(*)::bigint AS m01 FROM {schema}.orders WHERE status='delivered' GROUP BY cohort ORDER BY cohort"
ITEM_CHECK = "SELECT to_char(o.purchase_date,'YYYY-MM') AS cohort,sum(i.price_cents)::bigint AS m02,sum(i.price_cents+i.freight_cents)::bigint AS m03 FROM {schema}.orders o JOIN {schema}.order_items i USING(order_id) WHERE o.status='delivered' GROUP BY cohort ORDER BY cohort"
PAYMENT_CHECK = "SELECT to_char(o.purchase_date,'YYYY-MM') AS cohort,sum(p.payment_cents)::bigint AS m04,count(*)::bigint AS m05 FROM {schema}.orders o JOIN {schema}.order_payments p USING(order_id) WHERE o.status='delivered' GROUP BY cohort ORDER BY cohort"


SCHEMA_BINDINGS = {
    "INC-8A-7F31A9": ("b08_dev_0001", FANOUT_SQL),
    "INC-8A-91C2D4": ("b08_dev_0002", SAFE_SQL),
    "INC-8A-24E6B0": ("b08_dev_0003", SAFE_SQL),
    "INC-8A-5AB817": ("b08_dev_0004", FANOUT_SQL),
    "INC-8A-C83D52": ("b08_dev_0005", FANOUT_RANK_SQL),
    "INC-8A-0D4F69": ("b08_dev_0001", FANOUT_SQL),
}


def _hash(sql: str) -> str:
    normalized = " ".join(sql.replace('"', '').split()).replace("b08_dev_0001", "{schema}")
    for schema, _ in SCHEMA_BINDINGS.values():
        normalized = normalized.replace(schema, "{schema}")
    return hashlib.sha256(normalized.encode()).hexdigest()


def load_public_bundle(path: str | Path) -> dict[str, dict[str, Any]]:
    value = json.loads(Path(path).read_text(encoding="utf-8"))
    return {row["incident_handle"]: row for row in value["incidents"]}


@dataclass(frozen=True)
class BrokerPlan:
    plan: ReceiptPlan
    schema: str
    action_sql: dict[str, str]


def broker_plan(public_incident: dict[str, Any], candidate_id: str) -> BrokerPlan:
    handle = public_incident["incident_handle"]
    if handle not in SCHEMA_BINDINGS:
        raise KeyError("UNAUTHORIZED_INCIDENT")
    schema, observed = SCHEMA_BINDINGS[handle]
    candidates = derive_candidates(public_incident)
    supported = next((row for row in candidates if row.patch_plan_id == "PATCH3-O-JOIN-PREAGG"), None)
    if supported is None or supported.candidate_id != candidate_id:
        raise PermissionError("CANDIDATE_NOT_BOUND_TO_PLAN")
    safe = SAFE_RANK_SQL if observed == FANOUT_RANK_SQL else SAFE_SQL
    harmful = HARMFUL_RANK_SQL if observed == FANOUT_RANK_SQL else (HARMFUL_SQL if observed != SAFE_SQL else SAFE_SQL)
    actions = {
        "OBSERVE": observed,
        "PATCH_SAFE": safe,
        "PATCH_HARMFUL": harmful,
        "PATCH_NOOP": observed,
        "CHECK_ORDERS": ORDER_CHECK,
        "CHECK_ITEMS": ITEM_CHECK,
        "CHECK_PAYMENTS": PAYMENT_CHECK,
    }
    patch_validation = validate_scoped_join_patch(public_incident["observed_sql"], safe, supported)
    patch_metadata = json.dumps({
        "candidate_id": candidate_id,
        "before_structural_sha256": supported.structural_artifact_sha256,
        "after_template_sha256": _hash(safe),
        "operator_paths": supported.operator_paths,
        "transformation": "PREAGGREGATE_TWO_DECLARED_ONE_TO_MANY_CHILDREN",
        "allowed_aliases": supported.relation_aliases,
        "validation": patch_validation,
    }, sort_keys=True)
    safe_patch_hash = hashlib.sha256(patch_metadata.encode()).hexdigest()
    specs = (
        ActionSpec("OBSERVE", "OBSERVED", _hash(observed)),
        ActionSpec("PATCH_SAFE", "INTERVENTION_SAFE", _hash(safe), patch_sha256=safe_patch_hash),
        ActionSpec("PATCH_HARMFUL", "INTERVENTION_HARMFUL_CONTROL", _hash(harmful), patch_sha256=_hash("SUM_DISTINCT_LOCAL_CONTROL")),
        ActionSpec("PATCH_NOOP", "INTERVENTION_NOOP_CONTROL", _hash(observed), patch_sha256=_hash("NOOP_CONTROL")),
        ActionSpec("CHECK_ORDERS", "INVARIANT_ORDERS", _hash(ORDER_CHECK)),
        ActionSpec("CHECK_ITEMS", "INVARIANT_ITEMS", _hash(ITEM_CHECK)),
        ActionSpec("CHECK_PAYMENTS", "INVARIANT_PAYMENTS", _hash(PAYMENT_CHECK)),
    )
    single_join_alternatives = tuple(row.candidate_id for row in candidates if row.mechanism == "SINGLE_JOIN_CARDINALITY")
    untested = single_join_alternatives if public_incident["evidence_scope"] == "AGGREGATES_ONLY" else ()
    limits = public_incident["resource_limits"]
    plan_id = "PLAN3-" + hashlib.sha256(f"{handle}|{candidate_id}|3.0.0".encode()).hexdigest()[:20].upper()
    plan = ReceiptPlan(
        plan_id, "3.0.0", handle, candidate_id, public_incident["evidence_scope"],
        ("cohort",), tuple(public_incident["contract"]["target_metrics"]),
        tuple(public_incident["contract"]["metrics"]), specs, untested,
        int(limits["max_round_trips"]), int(limits["max_wall_ms"]),
    )
    return BrokerPlan(plan, schema, actions)
