"""Closed, versioned SQL registry for the Batch 07 execution boundary."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class QueryTemplate:
    template_id: str
    version: str
    family: str
    sql: str
    kind: str = "QUERY"
    mandatory: bool = True


O2C_REFERENCE = """
WITH eligible AS (
  SELECT order_id, to_char(purchase_date, 'YYYY-MM') AS cohort
  FROM {schema}.orders WHERE status = 'delivered'
), item_agg AS (
  SELECT order_id, sum(price_cents)::bigint AS m02,
         sum(price_cents + freight_cents)::bigint AS m03
  FROM {schema}.order_items GROUP BY order_id
), pay_agg AS (
  SELECT order_id, sum(payment_cents)::bigint AS m04, count(*)::bigint AS m05
  FROM {schema}.order_payments GROUP BY order_id
)
SELECT e.cohort, count(*)::bigint AS m01,
       coalesce(sum(i.m02), 0)::bigint AS m02,
       coalesce(sum(i.m03), 0)::bigint AS m03,
       coalesce(sum(p.m04), 0)::bigint AS m04,
       coalesce(sum(p.m05), 0)::bigint AS m05
FROM eligible e LEFT JOIN item_agg i USING(order_id)
LEFT JOIN pay_agg p USING(order_id)
GROUP BY e.cohort ORDER BY e.cohort
"""

O2C_FANOUT = """
SELECT to_char(o.purchase_date, 'YYYY-MM') AS cohort,
       count(DISTINCT o.order_id)::bigint AS m01,
       coalesce(sum(i.price_cents), 0)::bigint AS m02,
       coalesce(sum(i.price_cents + i.freight_cents), 0)::bigint AS m03,
       coalesce(sum(p.payment_cents), 0)::bigint AS m04,
       count(p.*)::bigint AS m05
FROM {schema}.orders o
LEFT JOIN {schema}.order_items i ON i.order_id = o.order_id
LEFT JOIN {schema}.order_payments p ON p.order_id = o.order_id
WHERE o.status = 'delivered'
GROUP BY to_char(o.purchase_date, 'YYYY-MM') ORDER BY cohort
"""

O2C_BAD_FILTER = O2C_REFERENCE.replace("WHERE status = 'delivered'", "WHERE status IN ('delivered','canceled')")
O2C_BAD_GRAIN = O2C_REFERENCE.replace("count(*)::bigint AS m01", "coalesce(sum(p.m05), 0)::bigint AS m01")
O2C_DEDUP = O2C_REFERENCE.replace(
    "FROM {schema}.order_items GROUP BY order_id",
    "FROM (SELECT DISTINCT order_id, item_id, price_cents, freight_cents FROM {schema}.order_items) d GROUP BY order_id",
).replace(
    "FROM {schema}.order_payments GROUP BY order_id",
    "FROM (SELECT DISTINCT order_id, payment_sequence, payment_cents FROM {schema}.order_payments) d GROUP BY order_id",
)
O2C_WRONG_TARGET_PATCH = O2C_FANOUT.replace(
    "count(DISTINCT o.order_id)::bigint AS m01",
    "count(DISTINCT o.order_id)::bigint AS m01",
)

FULFILLMENT_REFERENCE = """
WITH eligible AS (
  SELECT shipment_id, order_id, to_char(shipped_date, 'YYYY-MM') AS cohort, fee_cents
  FROM {schema}.shipments WHERE status = 'delivered'
), unit_agg AS (
  SELECT shipment_id, sum(quantity)::bigint AS units
  FROM {schema}.shipment_lines GROUP BY shipment_id
)
SELECT e.cohort, count(*)::bigint AS fm01,
       coalesce(sum(u.units), 0)::bigint AS fm02,
       coalesce(sum(e.fee_cents), 0)::bigint AS fm03
FROM eligible e LEFT JOIN unit_agg u USING(shipment_id)
GROUP BY e.cohort ORDER BY e.cohort
"""

FULFILLMENT_FANOUT = """
SELECT to_char(s.shipped_date, 'YYYY-MM') AS cohort,
       count(DISTINCT s.shipment_id)::bigint AS fm01,
       coalesce(sum(l.quantity), 0)::bigint AS fm02,
       coalesce(sum(s.fee_cents), 0)::bigint AS fm03
FROM {schema}.shipments s
LEFT JOIN {schema}.shipment_lines l ON l.shipment_id = s.shipment_id
WHERE s.status = 'delivered'
GROUP BY to_char(s.shipped_date, 'YYYY-MM') ORDER BY cohort
"""

FULFILLMENT_BAD_FILTER = FULFILLMENT_REFERENCE.replace("WHERE status = 'delivered'", "WHERE status <> 'pending'")
FULFILLMENT_BAD_GRAIN = FULFILLMENT_REFERENCE.replace("count(*)::bigint AS fm01", "count(DISTINCT e.order_id)::bigint AS fm01")
FULFILLMENT_DEDUP = FULFILLMENT_REFERENCE.replace(
    "FROM {schema}.shipment_lines GROUP BY shipment_id",
    "FROM (SELECT DISTINCT shipment_id, line_id, quantity FROM {schema}.shipment_lines) d GROUP BY shipment_id",
).replace(
    "FROM {schema}.shipments WHERE status = 'delivered'",
    "FROM (SELECT DISTINCT shipment_id, order_id, status, shipped_date, fee_cents FROM {schema}.shipments) d WHERE status = 'delivered'",
)
FULFILLMENT_WRONG_TARGET_PATCH = FULFILLMENT_FANOUT


TEMPLATES = {
    row.template_id: row
    for row in (
        QueryTemplate("Q2-O-100", "2.0.0", "O2C", O2C_REFERENCE),
        QueryTemplate("E2-O-900", "2.0.0", "O2C", O2C_DEDUP),
        QueryTemplate("Q2-O-101", "2.0.0", "O2C", O2C_FANOUT),
        QueryTemplate("Q2-O-102", "2.0.0", "O2C", O2C_BAD_FILTER),
        QueryTemplate("Q2-O-103", "2.0.0", "O2C", O2C_BAD_GRAIN),
        QueryTemplate("I2-O-201", "2.0.0", "O2C", O2C_DEDUP),
        QueryTemplate("I2-O-202", "2.0.0", "O2C", O2C_REFERENCE),
        QueryTemplate("I2-O-203", "2.0.0", "O2C", O2C_REFERENCE),
        QueryTemplate("I2-O-204", "2.0.0", "O2C", O2C_REFERENCE),
        QueryTemplate("I2-O-299", "2.0.0", "O2C", O2C_WRONG_TARGET_PATCH),
        QueryTemplate("Q2-F-100", "2.0.0", "FULFILLMENT", FULFILLMENT_REFERENCE),
        QueryTemplate("E2-F-900", "2.0.0", "FULFILLMENT", FULFILLMENT_DEDUP),
        QueryTemplate("Q2-F-101", "2.0.0", "FULFILLMENT", FULFILLMENT_FANOUT),
        QueryTemplate("Q2-F-102", "2.0.0", "FULFILLMENT", FULFILLMENT_BAD_FILTER),
        QueryTemplate("Q2-F-103", "2.0.0", "FULFILLMENT", FULFILLMENT_BAD_GRAIN),
        QueryTemplate("I2-F-201", "2.0.0", "FULFILLMENT", FULFILLMENT_DEDUP),
        QueryTemplate("I2-F-202", "2.0.0", "FULFILLMENT", FULFILLMENT_REFERENCE),
        QueryTemplate("I2-F-203", "2.0.0", "FULFILLMENT", FULFILLMENT_REFERENCE),
        QueryTemplate("I2-F-204", "2.0.0", "FULFILLMENT", FULFILLMENT_REFERENCE),
        QueryTemplate("I2-F-299", "2.0.0", "FULFILLMENT", FULFILLMENT_WRONG_TARGET_PATCH),
        QueryTemplate("Q2-C-901", "2.0.0", "COMMON", "SELECT count(*) FROM generate_series(1, 1000000000)", mandatory=True),
        QueryTemplate("Q2-C-902", "2.0.0", "COMMON", "SELECT 1 / 0", mandatory=False),
    )
}


INTERVENTIONS = {
    "DUPLICATE_RECORD": {"O2C": "I2-O-201", "FULFILLMENT": "I2-F-201"},
    "JOIN_FANOUT": {"O2C": "I2-O-202", "FULFILLMENT": "I2-F-202"},
    "INCORRECT_FILTER": {"O2C": "I2-O-203", "FULFILLMENT": "I2-F-203"},
    "WRONG_GRAIN": {"O2C": "I2-O-204", "FULFILLMENT": "I2-F-204"},
}
