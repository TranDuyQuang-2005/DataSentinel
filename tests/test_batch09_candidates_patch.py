"""A21 candidate and local patch generalization regressions."""
from __future__ import annotations

from dataclasses import replace

import pytest

from research.bcrv_v4.candidates import derive_candidates, structural_artifact_sha256
from research.bcrv_v4.patches import PatchValidationError, generate_scoped_join_patch, validate_scoped_join_patch


def contract(item_table="order_items", payment_table="order_payments"):
    return {
        "id": "O2C-V4",
        "version": "4.0.0",
        "metrics": ["m01", "m02", "m03", "m04", "m05"],
        "target_metrics": ["m02"],
        "status_column": "status",
        "eligible_status": "delivered",
        "cohort_date_column": "purchase_date",
        "relations": [
            {"role": "ORDER", "kind": "PARENT", "table": "orders", "parent_key": "order_id"},
            {
                "role": "ITEM", "kind": "CHILD", "table": item_table,
                "parent_key": "order_id", "cardinality_to_parent": "MANY_TO_ONE",
                "metrics": {
                    "m02": {"kind": "SUM", "expression": "price_cents"},
                    "m03": {"kind": "SUM", "expression": "price_cents + freight_cents"},
                },
            },
            {
                "role": "PAYMENT", "kind": "CHILD", "table": payment_table,
                "parent_key": "order_id", "cardinality_to_parent": "MANY_TO_ONE",
                "metrics": {
                    "m04": {"kind": "SUM", "expression": "payment_cents"},
                    "m05": {"kind": "COUNT_ROWS"},
                },
            },
        ],
    }


def fanout_sql(item_table="order_items", payment_table="order_payments", aliases=("o", "i", "p"), extra_filter=""):
    parent, item, payment = aliases
    return f"""
SELECT to_char({parent}.purchase_date,'YYYY-MM') AS cohort,
       count(DISTINCT {parent}.order_id)::bigint AS m01,
       coalesce(sum({item}.price_cents),0)::bigint AS m02,
       coalesce(sum({item}.price_cents+{item}.freight_cents),0)::bigint AS m03,
       coalesce(sum({payment}.payment_cents),0)::bigint AS m04,
       count({payment}.*)::bigint AS m05
FROM incident.orders {parent}
LEFT JOIN incident.{item_table} {item} ON {item}.order_id={parent}.order_id
LEFT JOIN incident.{payment_table} {payment} ON {payment}.order_id={parent}.order_id
WHERE {parent}.status='delivered' {extra_filter}
GROUP BY to_char({parent}.purchase_date,'YYYY-MM') ORDER BY cohort
"""


def incident(sql, value):
    return {"incident_handle": "OPAQUE", "observed_sql": sql, "contract": value}


def composite(rows):
    return next(row for row in rows if row.mechanism == "JOIN_INTERACTION_FANOUT")


def test_alias_and_schema_names_do_not_control_candidate_identity():
    value = contract()
    first = fanout_sql(aliases=("o", "i", "p"))
    second = fanout_sql(aliases=("header", "line", "tender"))
    assert structural_artifact_sha256(first, value) == structural_artifact_sha256(second, value)
    one = composite(derive_candidates(incident(first, value)))
    two = composite(derive_candidates(incident(second, value)))
    assert one.candidate_id == two.candidate_id
    assert one.relation_roles == ("ITEM", "PAYMENT")


def test_alternate_declared_table_names_use_same_mechanism_without_known_incident_id():
    value = contract("sales_lines", "tenders")
    sql = fanout_sql("sales_lines", "tenders", ("h", "ln", "tx"))
    rows = derive_candidates(incident(sql, value))
    candidate = composite(rows)
    after, metadata = generate_scoped_join_patch(sql, value, candidate)
    assert "ds_preagg_item" in after and "ds_preagg_payment" in after
    assert metadata["full_query_replacement"] is False
    assert metadata["before_ast_sha256"] != metadata["after_ast_sha256"]


def test_generated_patch_preserves_filter_group_order_and_output_schema():
    value = contract()
    sql = fanout_sql()
    candidate = composite(derive_candidates(incident(sql, value)))
    after, metadata = generate_scoped_join_patch(sql, value, candidate)
    assert metadata["preserved_context"] == (
        "WHERE", "GROUP_BY", "ORDER_BY", "NON_METRIC_PROJECTIONS", "OUTPUT_SCHEMA",
    )
    changed = after.replace("o.status = 'delivered'", "o.status = 'canceled'")
    with pytest.raises(PatchValidationError, match="UNRELATED_FILTER_CHANGE"):
        validate_scoped_join_patch(sql, changed, value, candidate)

    changed_group = after.replace("'YYYY-MM'", "'YYYY'", 1)
    with pytest.raises(PatchValidationError, match="UNRELATED_PROJECTION_CHANGE|UNRELATED_GROUP_CHANGE"):
        validate_scoped_join_patch(sql, changed_group, value, candidate)

    changed_output = after.replace("\nFROM ", ", 1::bigint AS unrelated_metric\nFROM ", 1)
    with pytest.raises(PatchValidationError, match="UNRELATED_PROJECTION_CHANGE|OUTPUT_SCHEMA_CHANGED"):
        validate_scoped_join_patch(sql, changed_output, value, candidate)


def test_unsupported_query_shapes_abstain_in_patch_generation():
    value = contract()
    sql = fanout_sql()
    candidate = composite(derive_candidates(incident(sql, value)))
    unsupported = sql.replace(" ORDER BY", " HAVING count(*) > 0 ORDER BY")
    with pytest.raises(PatchValidationError, match="UNSUPPORTED_F03_GRAMMAR"):
        generate_scoped_join_patch(unsupported, value, candidate)


def test_wrong_operator_hash_and_mechanism_are_rejected():
    value = contract()
    sql = fanout_sql()
    candidate = composite(derive_candidates(incident(sql, value)))
    with pytest.raises(PatchValidationError, match="WRONG_MECHANISM"):
        generate_scoped_join_patch(sql, value, replace(candidate, mechanism="FILTER_MISMATCH"))
    with pytest.raises(PatchValidationError, match="ARTIFACT_HASH_MISMATCH"):
        generate_scoped_join_patch(sql, value, replace(candidate, structural_artifact_sha256="0" * 64))


def test_empty_or_single_child_contract_never_creates_composite_candidate():
    value = contract()
    for relations in (value["relations"][:1], value["relations"][:2]):
        changed = dict(value)
        changed["relations"] = relations
        assert not any(
            row.mechanism == "JOIN_INTERACTION_FANOUT"
            for row in derive_candidates(incident(fanout_sql(), changed))
        )


def test_clean_preaggregated_query_does_not_receive_raw_join_patch():
    value = contract()
    sql = """
WITH item_agg AS (SELECT order_id,sum(price_cents)::bigint m02,sum(price_cents+freight_cents)::bigint m03 FROM incident.order_items GROUP BY order_id),
pay_agg AS (SELECT order_id,sum(payment_cents)::bigint m04,count(*)::bigint m05 FROM incident.order_payments GROUP BY order_id)
SELECT to_char(o.purchase_date,'YYYY-MM') cohort,count(DISTINCT o.order_id)::bigint m01,
coalesce(sum(i.m02),0)::bigint m02,coalesce(sum(i.m03),0)::bigint m03,
coalesce(sum(p.m04),0)::bigint m04,coalesce(sum(p.m05),0)::bigint m05
FROM incident.orders o LEFT JOIN item_agg i USING(order_id) LEFT JOIN pay_agg p USING(order_id)
WHERE o.status='delivered' GROUP BY to_char(o.purchase_date,'YYYY-MM') ORDER BY cohort
"""
    assert not any(
        row.mechanism == "JOIN_INTERACTION_FANOUT"
        for row in derive_candidates(incident(sql, value))
    )


def test_reasons_report_checked_state_not_claimed_match():
    value = contract()
    matched = derive_candidates(incident(fanout_sql(), value))
    filter_candidate = next(row for row in matched if row.mechanism == "FILTER_MISMATCH")
    assert filter_candidate.reasons == ("CHECKED_FILTER_MATCHES_CONTRACT",)
    mismatched_sql = fanout_sql().replace("status='delivered'", "status='canceled'")
    mismatched = derive_candidates(incident(mismatched_sql, value))
    filter_candidate = next(row for row in mismatched if row.mechanism == "FILTER_MISMATCH")
    assert filter_candidate.reasons == ("CHECKED_FILTER_CONTRACT_MISMATCH",)

def test_a29_extra_conjunct_wrong_join_and_shifted_grain_abstain():
    value = contract()
    variants = (
        fanout_sql(extra_filter="AND o.order_id IS NOT NULL"),
        fanout_sql().replace("i.order_id=o.order_id", "i.item_id=o.order_id"),
        fanout_sql().replace("'YYYY-MM'", "'YYYY'"),
        fanout_sql().replace("sum(p.payment_cents)", "sum(i.price_cents)"),
    )
    for sql in variants:
        candidates = derive_candidates(incident(sql, value))
        assert not any(row.patch_plan_id for row in candidates)


def test_a30_technical_ranking_does_not_change_with_contract_status_value():
    first_contract = contract()
    second_contract = {**first_contract, "eligible_status": "canceled"}
    first = derive_candidates(incident(fanout_sql(), first_contract))
    second = derive_candidates(incident(fanout_sql(), second_contract))
    first_scores = {(row.mechanism, row.operator_paths): row.technical_score for row in first}
    second_scores = {(row.mechanism, row.operator_paths): row.technical_score for row in second}
    assert first_scores == second_scores



def test_a26_candidate_inventory_keeps_unresolved_data_fault_alternatives():
    value = contract()
    rows = derive_candidates(incident(fanout_sql(), value))
    mechanisms = {row.mechanism for row in rows}
    assert {"DATA_DUPLICATE_OR_EXTRA", "DATA_MISSING"} <= mechanisms
    assert all(
        row.patch_plan_id is None
        for row in rows
        if row.mechanism in {"DATA_DUPLICATE_OR_EXTRA", "DATA_MISSING"}
    )
