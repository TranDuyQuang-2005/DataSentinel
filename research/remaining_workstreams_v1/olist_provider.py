"""Second-generation Olist development provider for the canonical runner.

The provider uses a new deterministic source slice and five structurally
registered business pipelines.  Faults are controlled local injections over
licensed source rows; they are not natural enterprise incidents and do not
constitute an independent data source.  Expected documents and causal
references are derived from the clean source slice and mutation provenance,
never from runtime candidates.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Mapping, Sequence

from psycopg import sql

from research.canonical_reference_v1 import engineering_reference_spec
from research.independent_engine_v1.engineering import EngineeringCase, public_incident
from research.independent_engine_v1.public import digest
from research.scientific_generalization_v1.olist_pipeline import (
    contract, load_cohort, metric, relation,
)


PROVIDER_ID = "datasentinel.olist.real_data_injected_v2"
CONNECTOR_ID = "OLIST-LOCAL-RD2"
SOURCE_OFFSET = 240
SOURCE_LIMIT = 120


def _document(rows: Mapping[str, tuple[int, int]]) -> tuple[tuple[Any, ...], ...]:
    return tuple((key, *values) for key, values in sorted(rows.items()))


def _cases(schema: str) -> list[EngineeringCase]:
    cohort = load_cohort(SOURCE_LIMIT, offset=SOURCE_OFFSET)
    order_by = {row[0]: row for row in cohort.orders}
    customer_state = dict(cohort.customers)

    item_totals: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    freight_totals: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    month_items: dict[str, int] = defaultdict(int)
    month_payments: dict[str, int] = defaultdict(int)
    seller_rows: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for order_id, _, _, seller_id, value, freight in cohort.items:
        item_totals[seller_id][0] += 1
        item_totals[seller_id][1] += value
        freight_totals[seller_id][0] += 1
        freight_totals[seller_id][1] += freight
        month_items[order_by[order_id][3]] += value
        seller_rows[seller_id][0] += 1
        seller_rows[seller_id][1] += value
    for order_id, _, _, value in cohort.payments:
        month_payments[order_by[order_id][3]] += value
    state_orders: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for order_id, customer_id, status, _ in cohort.orders:
        if status == "delivered":
            state_orders[customer_state[customer_id]][0] += 1
            state_orders[customer_state[customer_id]][1] += 1

    event_relation = lambda table: relation(
        "events", table, "EVENT_FACT", ["row_id"], ["event_key"],
    )
    inventory = lambda rows, **extra: {
        "role": "events", "declaration_id": "RD2-INV-" + digest([rows, extra])[:20].upper(),
        "complete": True, "expected_columns": ["event_key", "multiplicity"],
        "expected_rows": rows,
        "expected_digest": digest({"columns": ["event_key", "multiplicity"], "rows": rows}),
        **extra,
    }
    item_keys = [[f"{row[0]}:{row[1]}", 1] for row in cohort.items]
    first_item = cohort.items[0]
    second_item = cohort.items[1]

    f01_contract = contract(
        "RD2-SELLER-ITEM-DUP-V1", "SELLER_ITEM_SETTLEMENT",
        [event_relation("item_events_duplicate")],
        [metric("item_event_count", "ROWS", "seller", "events", "event_key", "COUNT"),
         metric("item_value_cents", "CENTS", "seller", "events", "amount", "SUM")],
        required_group_by=["e.seller_id"], required_predicates=[],
        protected_metrics=["item_value_cents"],
    )
    f02_contract = contract(
        "RD2-SELLER-FREIGHT-MISSING-V1", "SELLER_FREIGHT_RECONCILIATION",
        [event_relation("freight_events_missing")],
        [metric("freight_event_count", "ROWS", "seller", "events", "event_key", "COUNT"),
         metric("freight_cents", "CENTS", "seller", "events", "amount", "SUM")],
        required_group_by=["e.seller_id"], required_predicates=[],
        protected_metrics=["freight_cents"],
    )
    relational = [
        relation("orders", "orders_v2", "PARENT", ["order_id"]),
        relation("items", "items_v2", "CHILD", ["row_id"], parent_key_columns=["order_id"]),
        relation("payments", "payments_v2", "CHILD", ["row_id"], parent_key_columns=["order_id"]),
    ]
    f03_contract = contract(
        "RD2-MONTH-ITEM-PAYMENT-FANOUT-V1", "MONTHLY_COMMERCE_RECONCILIATION", relational,
        [metric("item_value_cents", "CENTS", "month", "items", "amount", "SUM"),
         metric("payment_value_cents", "CENTS", "month", "payments", "amount", "SUM")],
        required_group_by=["o.purchase_month"], required_predicates=[],
        protected_metrics=["payment_value_cents"],
    )
    order_relation = relation("orders", "order_facts_v2", "PARENT", ["order_id"])
    f04_contract = contract(
        "RD2-DELIVERED-STATE-SCOPE-V1", "FULFILLMENT_STATE_MONITOR",
        [order_relation],
        [metric("delivered_order_count", "ORDERS", "state", "orders", "order_id", "COUNT"),
         metric("customer_count", "CUSTOMERS", "state", "orders", "customer_id", "COUNT")],
        required_group_by=["o.customer_state"],
        required_predicates=[{"predicate_sql": "o.order_status = 'delivered'", "scope": "query/root", "policy_id": "DELIVERED_ONLY"}],
        protected_metrics=["customer_count"],
    )
    item_relation = relation("items", "item_facts_v2", "EVENT_FACT", ["row_id"])
    f05_contract = contract(
        "RD2-SELLER-GRAIN-V1", "SELLER_PORTFOLIO_MONITOR", [item_relation],
        [metric("item_count", "ROWS", "seller", "items", "row_id", "COUNT"),
         metric("item_value_cents", "CENTS", "seller", "items", "amount", "SUM")],
        required_group_by=["i.seller_id"], required_predicates=[],
        protected_metrics=["item_value_cents"],
    )

    month_expected = tuple(
        (key, month_items[key], month_payments[key])
        for key in sorted(set(month_items) | set(month_payments))
    )
    return [
        EngineeringCase(
            "RD2-F01-SELLER-ITEM-DUPLICATE", "F01_POSITIVE", "SELLER_ITEM_EVENT_MULTISET",
            f"SELECT e.seller_id,COUNT(*)::bigint AS item_event_count,SUM(e.amount)::bigint AS item_value_cents FROM {schema}.item_events_duplicate e GROUP BY e.seller_id ORDER BY e.seller_id",
            f01_contract, {"role_inventories": [inventory(
                item_keys, removal_authorized=True,
                extra_row_locator={"row_id": len(cohort.items) + 1},
            )]}, ("seller_id", "item_event_count", "item_value_cents"),
            _document({key: tuple(value) for key, value in item_totals.items()}), "VERIFIED_IN_SCOPE",
        ),
        EngineeringCase(
            "RD2-F02-SELLER-FREIGHT-MISSING", "F02_POSITIVE", "SELLER_FREIGHT_EVENT_MULTISET",
            f"SELECT e.seller_id,COUNT(*)::bigint AS freight_event_count,SUM(e.amount)::bigint AS freight_cents FROM {schema}.freight_events_missing e GROUP BY e.seller_id ORDER BY e.seller_id",
            f02_contract, {"role_inventories": [inventory(
                item_keys, insertion_authorized=True,
                row_columns=["row_id", "event_key", "seller_id", "amount"],
                missing_row={"row_id": 2, "event_key": f"{second_item[0]}:{second_item[1]}",
                             "seller_id": second_item[3], "amount": second_item[5]},
            )]}, ("seller_id", "freight_event_count", "freight_cents"),
            _document({key: tuple(value) for key, value in freight_totals.items()}), "VERIFIED_IN_SCOPE",
        ),
        EngineeringCase(
            "RD2-F03-MONTH-ITEM-PAYMENT-FANOUT", "F03_POSITIVE", "MONTH_PARENT_TWO_CHILD",
            f"SELECT o.purchase_month,SUM(i.amount)::bigint AS item_value_cents,SUM(p.amount)::bigint AS payment_value_cents FROM {schema}.orders_v2 o JOIN {schema}.items_v2 i USING(order_id) JOIN {schema}.payments_v2 p USING(order_id) GROUP BY o.purchase_month ORDER BY o.purchase_month",
            f03_contract, {"role_inventories": []},
            ("purchase_month", "item_value_cents", "payment_value_cents"), month_expected,
            "VERIFIED_IN_SCOPE",
        ),
        EngineeringCase(
            "RD2-F04-DELIVERED-STATE-FILTER", "F04_POSITIVE", "FULFILLMENT_STATUS_SCOPE",
            f"SELECT o.customer_state,COUNT(*)::bigint AS delivered_order_count,COUNT(DISTINCT o.customer_id)::bigint AS customer_count FROM {schema}.order_facts_v2 o GROUP BY o.customer_state ORDER BY o.customer_state",
            f04_contract, {"role_inventories": []},
            ("customer_state", "delivered_order_count", "customer_count"),
            _document({key: tuple(value) for key, value in state_orders.items()}), "VERIFIED_IN_SCOPE",
        ),
        EngineeringCase(
            "RD2-F05-SELLER-GRAIN", "F05_POSITIVE", "SELLER_VS_MONTH_GRAIN",
            f"SELECT i.purchase_month AS segment,COUNT(*)::bigint AS item_count,SUM(i.amount)::bigint AS item_value_cents FROM {schema}.item_facts_v2 i GROUP BY i.purchase_month ORDER BY i.purchase_month",
            f05_contract, {"role_inventories": []},
            ("segment", "item_count", "item_value_cents"),
            _document({key: tuple(value) for key, value in seller_rows.items()}), "VERIFIED_IN_SCOPE",
        ),
    ]


class OlistRealDataProvider:
    provider_id = PROVIDER_ID
    connector_id = CONNECTOR_ID
    # Public/broker source types are a security enum. The more precise
    # real-data-based injected classification stays in the admitted manifest
    # and provision evidence rather than widening that trusted enum.
    source_type = "AUTHORIZED_LOCAL"

    def load_cases(self, schema: str, case_ids: Sequence[str]) -> list[EngineeringCase]:
        available = {case.case_id: case for case in _cases(schema)}
        missing = sorted(set(case_ids) - set(available))
        if missing:
            raise RuntimeError("COHORT_INCIDENT_SOURCE_MISSING:" + ",".join(missing))
        return [available[value] for value in case_ids]

    def provision(self, connection: Any, schema: str) -> Mapping[str, Any]:
        cohort = load_cohort(SOURCE_LIMIT, offset=SOURCE_OFFSET)
        order_by = {row[0]: row for row in cohort.orders}
        customer_state = dict(cohort.customers)
        item_rows = [
            (index, f"{order_id}:{item_id}", order_id, seller_id, order_by[order_id][3], value, freight)
            for index, (order_id, item_id, _, seller_id, value, freight) in enumerate(cohort.items, 1)
        ]
        payment_rows = [
            (index, order_id, order_by[order_id][3], value)
            for index, (order_id, _, _, value) in enumerate(cohort.payments, 1)
        ]
        order_rows = [
            (order_id, customer_id, customer_state[customer_id], status, month)
            for order_id, customer_id, status, month in cohort.orders
        ]
        with connection.cursor() as cursor:
            cursor.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))
            cursor.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
            cursor.execute(sql.SQL("CREATE TABLE {}.item_events_duplicate(row_id integer PRIMARY KEY,event_key text NOT NULL,seller_id text NOT NULL,amount bigint NOT NULL)").format(sql.Identifier(schema)))
            cursor.execute(sql.SQL("CREATE TABLE {}.freight_events_missing(row_id integer PRIMARY KEY,event_key text NOT NULL,seller_id text NOT NULL,amount bigint NOT NULL)").format(sql.Identifier(schema)))
            cursor.execute(sql.SQL("CREATE TABLE {}.orders_v2(order_id text PRIMARY KEY,purchase_month text NOT NULL)").format(sql.Identifier(schema)))
            cursor.execute(sql.SQL("CREATE TABLE {}.items_v2(row_id integer PRIMARY KEY,order_id text NOT NULL,amount bigint NOT NULL)").format(sql.Identifier(schema)))
            cursor.execute(sql.SQL("CREATE TABLE {}.payments_v2(row_id integer PRIMARY KEY,order_id text NOT NULL,amount bigint NOT NULL)").format(sql.Identifier(schema)))
            cursor.execute(sql.SQL("CREATE TABLE {}.order_facts_v2(order_id text PRIMARY KEY,customer_id text NOT NULL,customer_state text NOT NULL,order_status text NOT NULL)").format(sql.Identifier(schema)))
            cursor.execute(sql.SQL("CREATE TABLE {}.item_facts_v2(row_id integer PRIMARY KEY,seller_id text NOT NULL,purchase_month text NOT NULL,amount bigint NOT NULL)").format(sql.Identifier(schema)))
            event_rows = [(row[0], row[1], row[3], row[5]) for row in item_rows]
            cursor.executemany(sql.SQL("INSERT INTO {}.item_events_duplicate VALUES(%s,%s,%s,%s)").format(sql.Identifier(schema)), event_rows + [(len(event_rows) + 1, event_rows[0][1], event_rows[0][2], event_rows[0][3])])
            cursor.executemany(sql.SQL("INSERT INTO {}.freight_events_missing VALUES(%s,%s,%s,%s)").format(sql.Identifier(schema)), [(row[0], row[1], row[3], row[6]) for row in item_rows if row[0] != 2])
            cursor.executemany(sql.SQL("INSERT INTO {}.orders_v2 VALUES(%s,%s)").format(sql.Identifier(schema)), [(row[0], row[4]) for row in order_rows])
            cursor.executemany(sql.SQL("INSERT INTO {}.items_v2 VALUES(%s,%s,%s)").format(sql.Identifier(schema)), [(row[0], row[2], row[5]) for row in item_rows])
            cursor.executemany(sql.SQL("INSERT INTO {}.payments_v2 VALUES(%s,%s,%s)").format(sql.Identifier(schema)), [(row[0], row[1], row[3]) for row in payment_rows])
            cursor.executemany(sql.SQL("INSERT INTO {}.order_facts_v2 VALUES(%s,%s,%s,%s)").format(sql.Identifier(schema)), [(row[0], row[1], row[2], row[3]) for row in order_rows])
            cursor.executemany(sql.SQL("INSERT INTO {}.item_facts_v2 VALUES(%s,%s,%s,%s)").format(sql.Identifier(schema)), [(row[0], row[3], row[4], row[5]) for row in item_rows])
        connection.commit()
        return {
            "claim_status": "MEASURED", "schema": schema,
            "classification": "REAL_DATA_BASED_INJECTED_NOT_NATURAL_ENTERPRISE_INCIDENTS",
            "source_offset": SOURCE_OFFSET, "source_limit": SOURCE_LIMIT,
            "source_profile": cohort.public_profile(), "raw_rows_exported": False,
            "rows_written": len(event_rows) * 4 + len(payment_rows) + len(order_rows) * 2 + 1,
            "source_database_written": False, "sandbox_only": True,
        }

    def attest(self, connection: Any, schema: str) -> Mapping[str, Any]:
        tables = ["freight_events_missing", "item_events_duplicate", "item_facts_v2", "items_v2", "order_facts_v2", "orders_v2", "payments_v2"]
        content: dict[str, Any] = {}
        with connection.cursor() as cursor:
            cursor.execute("SELECT table_name,column_name,data_type,ordinal_position FROM information_schema.columns WHERE table_schema=%s ORDER BY table_name,ordinal_position", (schema,))
            catalog = [list(row) for row in cursor.fetchall()]
            for table in tables:
                cursor.execute(sql.SQL("SELECT * FROM {}.{} ORDER BY 1").format(sql.Identifier(schema), sql.Identifier(table)))
                content[table] = {"columns": [str(row.name) for row in cursor.description or ()], "rows": [list(row) for row in cursor.fetchall()]}
        return {"snapshot_id": "OLIST-RD2-SNAPSHOT-" + digest(content)[:16].upper(), "snapshot_digest": digest(content), "catalog_digest": digest(catalog), "table_count": len(tables)}

    def public_incidents(self, cases: Sequence[EngineeringCase], attestation: Mapping[str, Any], connection: Any) -> list[dict[str, Any]]:
        result = []
        for case in cases:
            incident = public_incident(case, attestation, connection)
            incident["source"] = {**incident["source"], "connector_id": CONNECTOR_ID, "source_type": self.source_type}
            incident["registration"]["registered_at_utc"] = "2026-12-09T00:00:00+00:00"
            result.append(incident)
        return result

    def reference_spec(self, case: EngineeringCase, incident: Mapping[str, Any]) -> dict[str, Any]:
        base = engineering_reference_spec(case, incident)
        return {**base, "parent_world_id": "OLIST-S14-HASH-SLICE-240-359", "mutation_id": "RD2-PRELOCKED-" + case.case_id}

    def case_id(self, case: EngineeringCase) -> str:
        return case.case_id
