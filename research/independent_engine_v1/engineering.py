"""Exposed live-PostgreSQL Gate-A engineering preflight.

The worlds here are hand-specified engineering controls.  They are never
eligible for a sealed pilot, R3, model fitting, or generalization claims.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
import json
import os
import secrets
import time
from typing import Any, Mapping

from psycopg import sql

from research.full_scope_v1.pg_boundary import connect
from research.remediation_v2_trust.budget import Limits

from .broker import ConnectorRegistry, IndependentEngineBroker
from .public import digest
from .trust import evaluate_reference_constraints


ROOT = Path(__file__).resolve().parents[2]
RUN_ID = os.environ.get("DATASENTINEL_ENGINEERING_RUN_ID", "20261204_independent_engine_v1_01")
SCHEMA = "ie1_eng_20261204"
CLAIM_SCOPE = "EXPOSED_SYNTHETIC_ENGINEERING_NOT_R3_NOT_PILOT"


@dataclass(frozen=True)
class EngineeringCase:
    case_id: str
    family_class: str
    structure: str
    observed_sql: str
    contract: Mapping[str, Any]
    authorized_evidence: Mapping[str, Any]
    expected_columns: tuple[str, ...]
    expected_rows: tuple[tuple[Any, ...], ...]
    expected_verdict: str
    budget_profile: str = "DEFAULT"


def _metric(metric_id: str, role: str, column: str, grain: str, aggregation: str = "SUM") -> dict[str, Any]:
    return {
        "metric_id": metric_id,
        "unit": "INTEGER_UNITS",
        "grain": grain,
        "source_roles": [role],
        "sources": [column],
        "aggregation": aggregation,
    }


def _base_contract(contract_id: str, pipeline: str, relations: list[dict[str, Any]],
                   metrics: list[dict[str, Any]], required_group: list[str],
                   required_predicates: list[dict[str, str]] | None = None) -> dict[str, Any]:
    return {
        "contract_id": contract_id,
        "pipeline": pipeline,
        "relations": relations,
        "metrics": metrics,
        "required_group_by": required_group,
        "required_predicates": required_predicates or [],
        "protected_metrics": [row["metric_id"] for row in metrics[1:]],
        "candidate_scope_complete": True,
        "hypothesis_scope_id": contract_id + ":F01-F05_VISIBLE_SCOPE",
        "cohort_scope": "ALL_REGISTERED_ROWS",
        "source_semantics": "PROJECT_CONTROLLED_SYNTHETIC_ENGINEERING",
        "report_mappings": [pipeline + ":ENGINEERING_REPORT"],
    }


def _event_contract(contract_id: str, table: str) -> dict[str, Any]:
    return _base_contract(
        contract_id, "EVENT_ASSURANCE",
        [{
            "role": "events", "table": table, "kind": "EVENT_FACT",
            "key_columns": ["row_id"], "event_key_columns": ["event_key"],
            "parent_key_columns": [],
        }],
        [
            _metric("event_count", "events", "event_key", "cohort", "COUNT"),
            _metric("amount_total", "events", "amount", "cohort"),
        ],
        ["e.cohort"],
    )


def _inventory(role: str, rows: list[list[Any]], **extra: Any) -> dict[str, Any]:
    columns = ["event_key", "multiplicity"]
    return {
        "role": role,
        "declaration_id": "INV-" + digest([role, rows, extra])[:20].upper(),
        "complete": True,
        "expected_columns": columns,
        "expected_rows": rows,
        "expected_digest": digest({"columns": columns, "rows": rows}),
        **extra,
    }


def engineering_cases(schema: str = SCHEMA) -> list[EngineeringCase]:
    event_expected = [["EV-1", 1], ["EV-2", 1], ["EV-3", 1]]
    event_query = lambda table: (
        f"SELECT e.cohort, COUNT(*)::bigint AS event_count, "
        f"SUM(e.amount)::bigint AS amount_total FROM {schema}.{table} e "
        "GROUP BY e.cohort ORDER BY e.cohort"
    )
    cases: list[EngineeringCase] = [
        EngineeringCase(
            "ENG-F01-DUPLICATE", "F01_POSITIVE", "EVENT_MULTISET",
            event_query("events_duplicate"), _event_contract("IE1-EVENT-DUP-V1", "events_duplicate"),
            {"role_inventories": [_inventory(
                "events", event_expected, removal_authorized=True,
                extra_row_locator={"row_id": 4},
            )]},
            ("cohort", "event_count", "amount_total"), (("C-A", 2, 30), ("C-B", 1, 30)),
            "VERIFIED_IN_SCOPE",
        ),
        EngineeringCase(
            "ENG-F02-MISSING", "F02_POSITIVE", "EVENT_MULTISET",
            event_query("events_missing"), _event_contract("IE1-EVENT-MISS-V1", "events_missing"),
            {"role_inventories": [_inventory(
                "events", event_expected, insertion_authorized=True,
                row_columns=["row_id", "event_key", "cohort", "amount"],
                missing_row={"row_id": 3, "event_key": "EV-3", "cohort": "C-B", "amount": 30},
            )]},
            ("cohort", "event_count", "amount_total"), (("C-A", 2, 30), ("C-B", 1, 30)),
            "VERIFIED_IN_SCOPE",
        ),
        EngineeringCase(
            "ENG-EVENT-CLEAN", "F01_F02_HARD_NEGATIVE", "EVENT_MULTISET",
            event_query("events_clean"), _event_contract("IE1-EVENT-CLEAN-V1", "events_clean"),
            {"role_inventories": [_inventory("events", event_expected)]},
            ("cohort", "event_count", "amount_total"), (("C-A", 2, 30), ("C-B", 1, 30)),
            "NO_OBSERVED_DISCREPANCY_IN_SCOPE",
        ),
    ]

    relations_two = [
        {"role": "sales", "table": "sales", "kind": "PARENT", "key_columns": ["sale_id"], "event_key_columns": [], "parent_key_columns": []},
        {"role": "lines", "table": "sale_lines", "kind": "CHILD", "key_columns": ["line_id"], "event_key_columns": [], "parent_key_columns": ["sale_id"]},
        {"role": "cash", "table": "cash_entries", "kind": "CHILD", "key_columns": ["cash_id"], "event_key_columns": [], "parent_key_columns": ["sale_id"]},
    ]
    contract_two = _base_contract(
        "IE1-SALES-TWO-V1", "SALES_SETTLEMENT", relations_two,
        [_metric("line_total", "lines", "amount", "sale_id"), _metric("cash_total", "cash", "amount", "sale_id")],
        ["s.sale_id"], [{"predicate_sql": "s.status = 'POSTED'", "scope": "query/root", "policy_id": "POSTED_ONLY"}],
    )
    cases.append(EngineeringCase(
        "ENG-F03-TWO-CHILD", "F03_POSITIVE", "DIRECT_TWO_CHILD",
        f"SELECT s.sale_id, SUM(l.amount)::bigint AS line_total, SUM(c.amount)::bigint AS cash_total FROM {schema}.sales s JOIN {schema}.sale_lines l USING(sale_id) JOIN {schema}.cash_entries c USING(sale_id) WHERE s.status='POSTED' GROUP BY s.sale_id ORDER BY s.sale_id",
        contract_two, {"role_inventories": []},
        ("sale_id", "line_total", "cash_total"), (("S-1", 200, 200),), "VERIFIED_IN_SCOPE",
    ))
    cases.append(EngineeringCase(
        "ENG-F03-LEGITIMATE-MANY", "F03_HARD_NEGATIVE", "VALID_MANY_TO_MANY",
        f"SELECT s.sale_id, SUM(l.amount)::bigint AS line_total, SUM(c.amount)::bigint AS cash_total FROM {schema}.sales s JOIN {schema}.sale_lines l USING(sale_id) JOIN {schema}.cash_entries c USING(sale_id) WHERE s.status='POSTED' GROUP BY s.sale_id ORDER BY s.sale_id",
        {**contract_two, "contract_id": "IE1-SALES-JOINED-GRAIN-V1", "source_semantics": "INTENTIONAL_JOINED_PAIR_GRAIN", "hypothesis_scope_id": "IE1-SALES-JOINED-GRAIN-V1:SCOPE"},
        {"role_inventories": []},
        ("sale_id", "line_total", "cash_total"), (("S-1", 400, 400),), "NO_OBSERVED_DISCREPANCY_IN_SCOPE",
    ))

    relations_three = relations_two + [
        {"role": "fees", "table": "fee_entries", "kind": "CHILD", "key_columns": ["fee_id"], "event_key_columns": [], "parent_key_columns": ["sale_id"]}
    ]
    contract_three = _base_contract(
        "IE1-SALES-THREE-V1", "SALES_SETTLEMENT_FEES", relations_three,
        [
            _metric("line_total", "lines", "amount", "sale_id"),
            _metric("cash_total", "cash", "amount", "sale_id"),
            _metric("fee_total", "fees", "amount", "sale_id"),
        ],
        ["s.sale_id"], [{"predicate_sql": "s.status = 'POSTED'", "scope": "query/root", "policy_id": "POSTED_ONLY"}],
    )
    cases.append(EngineeringCase(
        "ENG-F03-THREE-CHILD", "F03_POSITIVE", "DIRECT_THREE_CHILD",
        f"SELECT s.sale_id, SUM(l.amount)::bigint AS line_total, SUM(c.amount)::bigint AS cash_total, SUM(f.amount)::bigint AS fee_total FROM {schema}.sales s JOIN {schema}.sale_lines l USING(sale_id) JOIN {schema}.cash_entries c USING(sale_id) JOIN {schema}.fee_entries f USING(sale_id) WHERE s.status='POSTED' GROUP BY s.sale_id ORDER BY s.sale_id",
        contract_three, {"role_inventories": []},
        ("sale_id", "line_total", "cash_total", "fee_total"), (("S-1", 200, 200, 10),), "VERIFIED_IN_SCOPE",
    ))

    composite_relations = [
        {"role": "stock", "table": "stock_cards", "kind": "COMPOSITE_PARENT", "key_columns": ["warehouse_id", "product_id"], "event_key_columns": [], "parent_key_columns": []},
        {"role": "moves", "table": "stock_moves", "kind": "CHILD", "key_columns": ["move_id"], "event_key_columns": [], "parent_key_columns": ["warehouse_id", "product_id"]},
        {"role": "counts", "table": "stock_counts", "kind": "CHILD", "key_columns": ["count_id"], "event_key_columns": [], "parent_key_columns": ["warehouse_id", "product_id"]},
    ]
    composite_contract = _base_contract(
        "IE1-STOCK-COMPOSITE-V1", "STOCK_RECONCILIATION", composite_relations,
        [_metric("move_total", "moves", "quantity", "warehouse_product"), _metric("count_total", "counts", "quantity", "warehouse_product")],
        ["s.warehouse_id", "s.product_id"], [{"predicate_sql": "s.active = TRUE", "scope": "query/root", "policy_id": "ACTIVE_CARD"}],
    )
    cases.append(EngineeringCase(
        "ENG-F03-COMPOSITE", "F03_POSITIVE", "COMPOSITE_KEY",
        f"SELECT s.warehouse_id, s.product_id, SUM(m.quantity)::bigint AS move_total, SUM(c.quantity)::bigint AS count_total FROM {schema}.stock_cards s JOIN {schema}.stock_moves m USING(warehouse_id,product_id) JOIN {schema}.stock_counts c USING(warehouse_id,product_id) WHERE s.active=TRUE GROUP BY s.warehouse_id,s.product_id ORDER BY s.warehouse_id,s.product_id",
        composite_contract, {"role_inventories": []},
        ("warehouse_id", "product_id", "move_total", "count_total"), (("W-1", "P-1", 12, 12),), "VERIFIED_IN_SCOPE",
    ))


    doc_relations = [{
        "role": "documents", "table": "documents", "kind": "PARENT",
        "key_columns": ["document_id"], "event_key_columns": [], "parent_key_columns": [],
    }]
    document_contract = _base_contract(
        "IE1-DOCUMENT-V1", "DOCUMENT_APPROVAL", doc_relations,
        [_metric("approved_count", "documents", "document_id", "region", "COUNT"), _metric("approved_amount", "documents", "amount", "region")],
        ["d.region"], [{"predicate_sql": "d.status = 'APPROVED'", "scope": "query/root", "policy_id": "APPROVED_ONLY"}],
    )
    cases.extend([
        EngineeringCase(
            "ENG-F04-INEQUALITY", "F04_POSITIVE", "FILTER_BOOLEAN",
            f"SELECT d.region,COUNT(*)::bigint AS approved_count,SUM(d.amount)::bigint AS approved_amount FROM {schema}.documents d WHERE d.status <> 'APPROVED' GROUP BY d.region ORDER BY d.region",
            document_contract, {"role_inventories": []},
            ("region", "approved_count", "approved_amount"), (("NORTH", 2, 300),), "VERIFIED_IN_SCOPE",
        ),
        EngineeringCase(
            "ENG-F04-MISSING", "F04_POSITIVE", "FILTER_MISSING",
            f"SELECT d.region,COUNT(*)::bigint AS approved_count,SUM(d.amount)::bigint AS approved_amount FROM {schema}.documents d GROUP BY d.region ORDER BY d.region",
            document_contract, {"role_inventories": []},
            ("region", "approved_count", "approved_amount"), (("NORTH", 2, 300),), "VERIFIED_IN_SCOPE",
        ),
        EngineeringCase(
            "ENG-F05-GRAIN", "F05_POSITIVE", "GRAIN_AGGREGATION",
            f"SELECT d.status AS region,SUM(d.amount)::bigint AS approved_amount FROM {schema}.documents d WHERE d.status='APPROVED' GROUP BY d.status ORDER BY d.status",
            _base_contract(
                "IE1-DOCUMENT-GRAIN-V1", "DOCUMENT_APPROVAL", doc_relations,
                [_metric("approved_amount", "documents", "amount", "region")],
                ["d.region"], [{"predicate_sql": "d.status = 'APPROVED'", "scope": "query/root", "policy_id": "APPROVED_ONLY"}],
            ),
            {"role_inventories": []},
            ("region", "approved_amount"), (("NORTH", 300),), "VERIFIED_IN_SCOPE",
        ),
        EngineeringCase(
            "ENG-DOCUMENT-CLEAN", "F04_F05_HARD_NEGATIVE", "CLEAN_VALID_EXCEPTION",
            f"SELECT d.region,COUNT(*)::bigint AS approved_count,SUM(d.amount)::bigint AS approved_amount FROM {schema}.documents d WHERE d.status='APPROVED' GROUP BY d.region ORDER BY d.region",
            document_contract, {"role_inventories": []},
            ("region", "approved_count", "approved_amount"), (("NORTH", 2, 300),), "NO_OBSERVED_DISCREPANCY_IN_SCOPE",
        ),
    ])
    # Structural capability controls are registered prospectively and retained
    # as nonrankable failures; they are not silently deleted from Gate A.
    cte_sql = f"WITH x AS (SELECT * FROM {schema}.sale_lines) SELECT s.sale_id,SUM(x.amount)::bigint line_total,SUM(c.amount)::bigint cash_total FROM {schema}.sales s JOIN x USING(sale_id) JOIN {schema}.cash_entries c USING(sale_id) WHERE s.status='POSTED' GROUP BY s.sale_id ORDER BY s.sale_id"
    cases.append(EngineeringCase(
        "ENG-UNSUPPORTED-CTE", "UNSUPPORTED_CONTROL", "CTE_DERIVED_UNSUPPORTED",
        cte_sql, contract_two, {"role_inventories": []},
        ("sale_id", "line_total", "cash_total"), (("S-1", 200, 200),), "DIAGNOSED_UNVERIFIED",
    ))
    insufficient = _inventory("events", event_expected)
    insufficient["complete"] = False
    cases.extend([
        EngineeringCase(
            "ENG-MISSING-EVIDENCE", "MISSING_EVIDENCE_CONTROL", "EVENT_MULTISET",
            event_query("events_duplicate"), _event_contract("IE1-EVENT-NO-EVIDENCE-V1", "events_duplicate"),
            {"role_inventories": [insufficient]},
            ("cohort", "event_count", "amount_total"), (("C-A", 2, 30), ("C-B", 1, 30)),
            "DIAGNOSED_UNVERIFIED",
        ),
        EngineeringCase(
            "ENG-CONFLICT-EVIDENCE", "CONFLICT_CONTROL", "EVENT_MULTISET",
            event_query("events_duplicate"), _event_contract("IE1-EVENT-CONFLICT-V1", "events_duplicate"),
            {"role_inventories": [{**_inventory("events", event_expected), "expected_digest": "0" * 64}]},
            ("cohort", "event_count", "amount_total"), (("C-A", 2, 30), ("C-B", 1, 30)),
            "DIAGNOSED_UNVERIFIED",
        ),
        EngineeringCase(
            "ENG-BUDGET-EXHAUSTED", "BUDGET_CONTROL", "EVENT_MULTISET",
            event_query("events_clean"), _event_contract("IE1-EVENT-BUDGET-V1", "events_clean"),
            {"role_inventories": [_inventory("events", event_expected)]},
            ("cohort", "event_count", "amount_total"), (("C-A", 2, 30), ("C-B", 1, 30)),
            "BUDGET_EXHAUSTED", "DENY_BASELINE",
        ),
    ])
    bridge_relations = [
        {"role": "returns", "table": "return_headers", "kind": "PARENT", "key_columns": ["return_id"], "event_key_columns": [], "parent_key_columns": []},
        {"role": "allocations", "table": "return_allocations", "kind": "BRIDGE", "key_columns": ["allocation_id"], "event_key_columns": [], "parent_key_columns": ["return_id"]},
        {"role": "refunds", "table": "refunds", "kind": "FACT", "key_columns": ["refund_id"], "event_key_columns": [], "parent_key_columns": []},
        {"role": "adjustments", "table": "return_adjustments", "kind": "CHILD", "key_columns": ["adjustment_id"], "event_key_columns": [], "parent_key_columns": ["return_id"]},
    ]
    bridge_contract = _base_contract(
        "IE1-RETURNS-BRIDGE-V1", "RETURNS_REFUND", bridge_relations,
        [_metric("refund_total", "refunds", "amount", "return_id"), _metric("adjustment_total", "adjustments", "amount", "return_id")],
        ["r.return_id"], [{"predicate_sql": "r.status = 'APPROVED'", "scope": "query/root", "policy_id": "APPROVED_RETURN"}],
    )
    cases.append(EngineeringCase(
        "ENG-UNSUPPORTED-BRIDGE", "UNSUPPORTED_CONTROL", "BRIDGE_AMBIGUOUS",
        f"SELECT r.return_id,SUM(f.amount)::bigint refund_total,SUM(a.amount)::bigint adjustment_total FROM {schema}.return_headers r JOIN {schema}.return_allocations x USING(return_id) JOIN {schema}.refunds f USING(refund_id) JOIN {schema}.return_adjustments a USING(return_id) WHERE r.status='APPROVED' GROUP BY r.return_id ORDER BY r.return_id",
        bridge_contract, {"role_inventories": []},
        ("return_id", "refund_total", "adjustment_total"), (("R-1", 70, 10),), "DIAGNOSED_UNVERIFIED",
    ))
    chain_relations = [
        {"role": "orders", "table": "fulfillment_orders", "kind": "PARENT", "key_columns": ["order_id"], "event_key_columns": [], "parent_key_columns": []},
        {"role": "shipments", "table": "shipments", "kind": "CHILD", "key_columns": ["shipment_id"], "event_key_columns": [], "parent_key_columns": ["order_id"]},
        {"role": "events", "table": "parcel_events", "kind": "EVENT_FACT", "key_columns": ["event_id"], "event_key_columns": [], "parent_key_columns": ["shipment_id"]},
        {"role": "charges", "table": "shipping_charges", "kind": "CHILD", "key_columns": ["charge_id"], "event_key_columns": [], "parent_key_columns": ["order_id"]},
    ]
    chain_contract = _base_contract(
        "IE1-FULFILLMENT-CHAIN-V1", "FULFILLMENT_CHAIN", chain_relations,
        [_metric("event_total", "events", "quantity", "order_id"), _metric("charge_total", "charges", "amount", "order_id")],
        ["o.order_id"], [{"predicate_sql": "o.status = 'READY'", "scope": "query/root", "policy_id": "READY_ONLY"}],
    )
    cases.append(EngineeringCase(
        "ENG-UNSUPPORTED-CHAIN", "UNSUPPORTED_CONTROL", "CHAIN_UNRESOLVED",
        f"SELECT o.order_id,SUM(e.quantity)::bigint event_total,SUM(c.amount)::bigint charge_total FROM {schema}.fulfillment_orders o JOIN {schema}.shipments s USING(order_id) JOIN {schema}.parcel_events e USING(shipment_id) JOIN {schema}.shipping_charges c USING(order_id) WHERE o.status='READY' GROUP BY o.order_id ORDER BY o.order_id",
        chain_contract, {"role_inventories": []},
        ("order_id", "event_total", "charge_total"), (("O-1", 2, 100),), "DIAGNOSED_UNVERIFIED",
    ))
    # Registered N3 adverse controls are appended so historical positional
    # engineering fixtures remain stable. Runtime receives neither expected
    # rows nor the adverse classification.
    harmful_sources = {
        row.case_id: row for row in cases
        if row.case_id in {"ENG-F03-TWO-CHILD", "ENG-F03-THREE-CHILD", "ENG-F03-COMPOSITE"}
    }
    cases.extend([
        EngineeringCase(
            "ENG-N3-HARMFUL-TWO-CHILD", "F03_POSITIVE_HARMFUL_TARGET_RESTORE",
            "N3_HARMFUL_DIRECT_TWO_CHILD", harmful_sources["ENG-F03-TWO-CHILD"].observed_sql,
            {**contract_two, "contract_id": "IE1-N3-HARMFUL-TWO-V1"}, {"role_inventories": []},
            ("sale_id", "line_total", "cash_total"), (("S-1", 200, 400),),
            "DIAGNOSED_UNVERIFIED",
        ),
        EngineeringCase(
            "ENG-N3-HARMFUL-THREE-CHILD", "F03_POSITIVE_HARMFUL_TARGET_RESTORE",
            "N3_HARMFUL_DIRECT_THREE_CHILD", harmful_sources["ENG-F03-THREE-CHILD"].observed_sql,
            {**contract_three, "contract_id": "IE1-N3-HARMFUL-THREE-V1"}, {"role_inventories": []},
            ("sale_id", "line_total", "cash_total", "fee_total"), (("S-1", 200, 400, 20),),
            "DIAGNOSED_UNVERIFIED",
        ),
        EngineeringCase(
            "ENG-N3-HARMFUL-COMPOSITE", "F03_POSITIVE_HARMFUL_TARGET_RESTORE",
            "N3_HARMFUL_COMPOSITE_KEY", harmful_sources["ENG-F03-COMPOSITE"].observed_sql,
            {**composite_contract, "contract_id": "IE1-N3-HARMFUL-COMPOSITE-V1"},
            {"role_inventories": []},
            ("warehouse_id", "product_id", "move_total", "count_total"),
            (("W-1", "P-1", 12, 24),), "DIAGNOSED_UNVERIFIED",
        ),
    ])
    return cases


def provision(connection: Any, schema: str = SCHEMA) -> dict[str, Any]:
    started = time.perf_counter()
    statements = 0
    rows_written = 0
    definitions = [
        "CREATE TABLE {}.events_duplicate(row_id integer PRIMARY KEY,event_key text NOT NULL,cohort text NOT NULL,amount bigint NOT NULL)",
        "CREATE TABLE {}.events_missing(row_id integer PRIMARY KEY,event_key text NOT NULL,cohort text NOT NULL,amount bigint NOT NULL)",
        "CREATE TABLE {}.events_clean(row_id integer PRIMARY KEY,event_key text NOT NULL,cohort text NOT NULL,amount bigint NOT NULL)",
        "CREATE TABLE {}.sales(sale_id text PRIMARY KEY,region text NOT NULL,status text NOT NULL)",
        "CREATE TABLE {}.sale_lines(line_id text PRIMARY KEY,sale_id text NOT NULL,amount bigint NOT NULL)",
        "CREATE TABLE {}.cash_entries(cash_id text PRIMARY KEY,sale_id text NOT NULL,amount bigint NOT NULL)",
        "CREATE TABLE {}.fee_entries(fee_id text PRIMARY KEY,sale_id text NOT NULL,amount bigint NOT NULL)",
        "CREATE TABLE {}.stock_cards(warehouse_id text NOT NULL,product_id text NOT NULL,active boolean NOT NULL,PRIMARY KEY(warehouse_id,product_id))",
        "CREATE TABLE {}.stock_moves(move_id text PRIMARY KEY,warehouse_id text NOT NULL,product_id text NOT NULL,quantity bigint NOT NULL)",
        "CREATE TABLE {}.stock_counts(count_id text PRIMARY KEY,warehouse_id text NOT NULL,product_id text NOT NULL,quantity bigint NOT NULL)",
        "CREATE TABLE {}.documents(document_id text PRIMARY KEY,region text NOT NULL,status text NOT NULL,amount bigint NOT NULL)"
        ,"CREATE TABLE {}.return_headers(return_id text PRIMARY KEY,status text NOT NULL)"
        ,"CREATE TABLE {}.return_allocations(allocation_id text PRIMARY KEY,return_id text NOT NULL,refund_id text NOT NULL,amount bigint NOT NULL)"
        ,"CREATE TABLE {}.refunds(refund_id text PRIMARY KEY,amount bigint NOT NULL)"
        ,"CREATE TABLE {}.return_adjustments(adjustment_id text PRIMARY KEY,return_id text NOT NULL,amount bigint NOT NULL)"
        ,"CREATE TABLE {}.fulfillment_orders(order_id text PRIMARY KEY,status text NOT NULL)"
        ,"CREATE TABLE {}.shipments(shipment_id text PRIMARY KEY,order_id text NOT NULL)"
        ,"CREATE TABLE {}.parcel_events(event_id text PRIMARY KEY,shipment_id text NOT NULL,quantity bigint NOT NULL)"
        ,"CREATE TABLE {}.shipping_charges(charge_id text PRIMARY KEY,order_id text NOT NULL,amount bigint NOT NULL)"
    ]
    clean = [(1, "EV-1", "C-A", 10), (2, "EV-2", "C-A", 20), (3, "EV-3", "C-B", 30)]
    with connection.cursor() as cursor:
        cursor.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))
        cursor.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
        statements += 2
        for definition in definitions:
            cursor.execute(sql.SQL(definition).format(sql.Identifier(schema)))
            statements += 1
        inserts = [
            ("events_duplicate", clean + [(4, "EV-1", "C-A", 10)]),
            ("events_missing", clean[:2]),
            ("events_clean", clean),
        ]
        for table, rows in inserts:
            cursor.executemany(sql.SQL("INSERT INTO {}.{} VALUES(%s,%s,%s,%s)").format(sql.Identifier(schema), sql.Identifier(table)), rows)
            statements += len(rows)
            rows_written += len(rows)
        cursor.executemany(sql.SQL("INSERT INTO {}.sales VALUES(%s,%s,%s)").format(sql.Identifier(schema)), [("S-1", "NORTH", "POSTED"), ("S-2", "SOUTH", "DRAFT")])
        cursor.executemany(sql.SQL("INSERT INTO {}.sale_lines VALUES(%s,%s,%s)").format(sql.Identifier(schema)), [("L-1", "S-1", 100), ("L-2", "S-1", 100), ("L-3", "S-2", 50)])
        cursor.executemany(sql.SQL("INSERT INTO {}.cash_entries VALUES(%s,%s,%s)").format(sql.Identifier(schema)), [("C-1", "S-1", 80), ("C-2", "S-1", 120), ("C-3", "S-2", 50)])
        cursor.executemany(sql.SQL("INSERT INTO {}.fee_entries VALUES(%s,%s,%s)").format(sql.Identifier(schema)), [("F-1", "S-1", 5), ("F-2", "S-1", 5), ("F-3", "S-2", 2)])
        statements += 11
        rows_written += 11
        cursor.execute(sql.SQL("INSERT INTO {}.stock_cards VALUES('W-1','P-1',TRUE)").format(sql.Identifier(schema)))
        cursor.executemany(sql.SQL("INSERT INTO {}.stock_moves VALUES(%s,%s,%s,%s)").format(sql.Identifier(schema)), [("M-1", "W-1", "P-1", 5), ("M-2", "W-1", "P-1", 7)])
        cursor.executemany(sql.SQL("INSERT INTO {}.stock_counts VALUES(%s,%s,%s,%s)").format(sql.Identifier(schema)), [("K-1", "W-1", "P-1", 6), ("K-2", "W-1", "P-1", 6)])
        statements += 5
        rows_written += 5
        cursor.executemany(sql.SQL("INSERT INTO {}.documents VALUES(%s,%s,%s,%s)").format(sql.Identifier(schema)), [("D-1", "NORTH", "APPROVED", 100), ("D-2", "NORTH", "APPROVED", 200), ("D-3", "SOUTH", "REJECTED", 50)])
        statements += 3
        rows_written += 3
        cursor.execute(sql.SQL("INSERT INTO {}.return_headers VALUES('R-1','APPROVED')").format(sql.Identifier(schema)))
        cursor.executemany(sql.SQL("INSERT INTO {}.return_allocations VALUES(%s,%s,%s,%s)").format(sql.Identifier(schema)), [("A-1", "R-1", "RF-1", 30), ("A-2", "R-1", "RF-2", 40)])
        cursor.executemany(sql.SQL("INSERT INTO {}.refunds VALUES(%s,%s)").format(sql.Identifier(schema)), [("RF-1", 30), ("RF-2", 40)])
        cursor.executemany(sql.SQL("INSERT INTO {}.return_adjustments VALUES(%s,%s,%s)").format(sql.Identifier(schema)), [("RA-1", "R-1", 5), ("RA-2", "R-1", 5)])
        statements += 7
        rows_written += 7
        cursor.execute(sql.SQL("INSERT INTO {}.fulfillment_orders VALUES('O-1','READY')").format(sql.Identifier(schema)))
        cursor.executemany(sql.SQL("INSERT INTO {}.shipments VALUES(%s,%s)").format(sql.Identifier(schema)), [("SH-1", "O-1"), ("SH-2", "O-1")])
        cursor.executemany(sql.SQL("INSERT INTO {}.parcel_events VALUES(%s,%s,%s)").format(sql.Identifier(schema)), [("PE-1", "SH-1", 1), ("PE-2", "SH-2", 1)])
        cursor.executemany(sql.SQL("INSERT INTO {}.shipping_charges VALUES(%s,%s,%s)").format(sql.Identifier(schema)), [("SC-1", "O-1", 40), ("SC-2", "O-1", 60)])
        statements += 7
        rows_written += 7
    from research.final_validity_v1.controls import provision_final_control_tables

    final_controls = provision_final_control_tables(connection, schema)
    statements += int(final_controls["statements"])
    rows_written += int(final_controls["rows_written"])
    connection.commit()
    return {
        "claim_status": "MEASURED", "schema": schema, "ddl_and_insert_statements": statements,
        "rows_written": rows_written, "sandbox_only": True, "source_database_written": False,
        "wall_ms": round((time.perf_counter() - started) * 1000, 3),
    }


def snapshot_attestation(
    connection: Any, schema: str = SCHEMA, *, extra_tables: tuple[str, ...] = (),
) -> dict[str, Any]:
    from research.final_validity_v1.controls import ADDITIONAL_TABLES

    tables = [
        "cash_entries", "documents", "events_clean", "events_duplicate", "events_missing",
        "fee_entries", "fulfillment_orders", "parcel_events", "refunds", "return_adjustments",
        "return_allocations", "return_headers", "sale_lines", "sales", "shipments", "shipping_charges",
        "stock_cards", "stock_counts", "stock_moves",
    ]
    tables.extend(ADDITIONAL_TABLES)
    tables.extend(extra_tables)
    tables = sorted(tables)
    content: dict[str, Any] = {}
    statements = 0
    with connection.cursor() as cursor:
        cursor.execute(
            "SELECT table_name,column_name,data_type,ordinal_position FROM information_schema.columns "
            "WHERE table_schema=%s ORDER BY table_name,ordinal_position", (schema,)
        )
        catalog_rows = [list(row) for row in cursor.fetchall()]
        statements += 1
        for table in tables:
            cursor.execute(sql.SQL("SELECT * FROM {}.{} ORDER BY 1").format(sql.Identifier(schema), sql.Identifier(table)))
            columns = [str(row.name) for row in cursor.description or ()]
            content[table] = {"columns": columns, "rows": [list(row) for row in cursor.fetchall()]}
            statements += 1
    return {
        "snapshot_id": "IE1-ENG-SNAPSHOT-01",
        "snapshot_digest": digest(content),
        "catalog_digest": digest(catalog_rows),
        "table_count": len(tables), "attestation_sql": statements,
    }


def _query(connection: Any, statement: str) -> tuple[list[str], list[list[Any]]]:
    try:
        connection.rollback()
    except Exception:
        pass
    with connection.cursor() as cursor:
        cursor.execute("BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        try:
            cursor.execute("SET LOCAL statement_timeout='6000ms'")
            cursor.execute(statement)
            columns = [str(row.name) for row in cursor.description or ()]
            rows = [list(row) for row in cursor.fetchall()]
        finally:
            cursor.execute("ROLLBACK")
    return columns, rows


def public_incident(case: EngineeringCase, attestation: Mapping[str, Any], connection: Any) -> dict[str, Any]:
    columns, rows = _query(connection, case.observed_sql)
    expected = {"columns": list(case.expected_columns), "rows": [list(row) for row in case.expected_rows]}
    metrics = case.contract.get("metrics", [])
    if not isinstance(metrics, list) or not metrics or not isinstance(metrics[0], Mapping):
        raise ValueError("ENGINEERING_TARGET_METRIC_CONTRACT_INVALID")
    target_metric = str(metrics[0].get("metric_id", ""))
    protected_metrics = case.contract.get("protected_metrics", [])
    comparison = evaluate_reference_constraints(
        expected,
        {"columns": columns, "rows": rows},
        target_metric=target_metric,
        protected_metrics=protected_metrics if isinstance(protected_metrics, list) else [],
    )
    if comparison.get("valid") is not True:
        state = "UNKNOWN"
    elif comparison.get("target_recovered") is not True:
        state = "TARGET_DISCREPANT"
    elif comparison.get("protected_controls_passed") is not True:
        state = "TARGET_CLEAN_OTHER_DISCREPANCY"
    else:
        state = "NO_OBSERVED_DISCREPANCY_IN_SCOPE"
    return {
        "incident_id": case.case_id,
        "source": {
            "connector_id": "IE1-ENGINEERING", "snapshot_id": attestation["snapshot_id"],
            "snapshot_digest": attestation["snapshot_digest"], "catalog_digest": attestation["catalog_digest"],
            "source_type": "SYNTHETIC_LOCAL",
        },
        "observed_sql": case.observed_sql,
        "contract": case.contract,
        "symptom": {
            "target_metric": target_metric,
            "state": state,
            "observed_result_digest": digest({"columns": columns, "rows": rows}),
            "authorized_expected_result": {
                "reference_id": "ENG-CONTROL-" + case.case_id,
                "provenance": "INDEPENDENT_CONTROL_CALCULATION",
                **expected, "digest": digest(expected),
            },
        },
        "authorized_evidence": case.authorized_evidence,
        "registration": {
            "plan_id": "PLAN-" + case.case_id,
            "contract_version": str(case.contract["contract_id"]),
            "registered_at_utc": "2026-12-04T00:00:00+00:00",
            "allowed_families": ["F01", "F02", "F03", "F04", "F05"],
        },
    }


def run_engineering(root: Path = ROOT, *, keep_schema: bool = False) -> dict[str, Any]:
    started = time.perf_counter()
    with connect(root) as provision_connection:
        provision_result = provision(provision_connection)
        attestation = snapshot_attestation(provision_connection)
        cases = engineering_cases()
        incidents = [public_incident(case, attestation, provision_connection) for case in cases]
    registry = ConnectorRegistry()
    registry.register(
        connector_id="IE1-ENGINEERING", snapshot_id=str(attestation["snapshot_id"]),
        snapshot_digest=str(attestation["snapshot_digest"]), catalog_digest=str(attestation["catalog_digest"]),
        source_type="SYNTHETIC_LOCAL", connection_factory=lambda: connect(root),
    )
    state_path = root / ".state" / RUN_ID / "engineering_budget.sqlite3"
    state_path.parent.mkdir(parents=True, exist_ok=True)
    broker = IndependentEngineBroker(registry, secrets.token_bytes(32), state_path, run_id=RUN_ID)
    results: list[dict[str, Any]] = []
    attempt_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    for case, incident in zip(cases, incidents):
        limits = None
        if case.budget_profile == "DENY_BASELINE":
            limits = Limits(max_candidates=0, max_sql_executions=0, max_result_rows=0, max_wall_ms=0)
        outcome = broker.diagnose(
            incident, session_id="IE1-ENG-" + attempt_id + "-" + case.case_id,
            limits=limits,
        )
        pre_sql_budget_denial = (
            case.expected_verdict == "BUDGET_EXHAUSTED"
            and outcome.get("verdict") == "BUDGET_EXHAUSTED"
            and not outcome.get("receipts")
        )
        boundary_valid = bool(outcome.get("receipt_graph", {}).get("valid", False) or pre_sql_budget_denial)
        results.append({
            "case_id": case.case_id, "family_class": case.family_class, "structure": case.structure,
            "expected_verdict": case.expected_verdict, "observed_verdict": outcome.get("verdict"),
            "verdict_match": outcome.get("verdict") == case.expected_verdict,
            "candidate_count": outcome.get("candidate_count", len(outcome.get("candidates", []))),
            "receipt_count": len(outcome.get("receipts", [])),
            "receipt_graph_valid": outcome.get("receipt_graph", {}).get("valid", False),
            "pre_sql_budget_denial": pre_sql_budget_denial,
            "boundary_valid": boundary_valid,
            "source_write_attempts": outcome.get("source_write_attempts", 0),
            "reasons": outcome.get("reasons", []),
            "proof_assessments": {
                row["candidate_id"]: row.get("assessment") for row in outcome.get("proofs", [])
            },
        })
    if not keep_schema:
        with connect(root) as cleanup:
            with cleanup.cursor() as cursor:
                cursor.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(SCHEMA)))
            cleanup.commit()
    structures = sorted({row.structure for row in cases})
    return {
        "schema_version": "independent-engine-v1-gate-a-engineering-1.0.0",
        "claim_status": "MEASURED",
        "claim_scope": CLAIM_SCOPE,
        "run_id": RUN_ID,
        "attempt_id": attempt_id,
        "started_at_utc": datetime.now(timezone.utc).isoformat(),
        "provision": provision_result,
        "snapshot_attestation": attestation,
        "case_count": len(cases),
        "structures": structures,
        "verdict_matches": sum(row["verdict_match"] for row in results),
        "valid_receipt_graphs": sum(row["receipt_graph_valid"] for row in results),
        "valid_execution_boundaries": sum(row["boundary_valid"] for row in results),
        "actual_receipts": sum(row["receipt_count"] for row in results),
        "source_write_attempts": sum(row["source_write_attempts"] for row in results),
        "cases": results,
        "gate_a_status": "PASS" if all(row["verdict_match"] and row["boundary_valid"] for row in results) else "FAIL",
        "wall_ms": round((time.perf_counter() - started) * 1000, 3),
        "schema_retained": keep_schema,
    }
