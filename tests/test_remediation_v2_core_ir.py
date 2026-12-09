from __future__ import annotations

import json
from pathlib import Path

from research.remediation_v2_core import (
    build_capability_manifest,
    build_fault_family_matrix,
    build_typed_ir,
)


def test_structural_fingerprint_accepts_cte_relation_without_physical_kind():
    contract = {
        "contract_id": "C-CTE",
        "relations": [
            {"role": "PARENT", "kind": "PARENT", "table": "parents", "key_columns": ["id"]},
        ],
        "metrics": [{"metric_id": "m", "source_roles": ["PARENT"]}],
    }
    ir = build_typed_ir(
        "WITH x AS (SELECT id, amount AS m FROM parents) SELECT id, m FROM x",
        contract,
    )
    from research.remediation_v2_core.ir import structural_fingerprint
    value = structural_fingerprint(ir)
    assert len(value) == 64


ROOT = Path(__file__).resolve().parents[1]
PUBLIC = ROOT / "data/derived/independent_science/public_incidents.json"


def _incidents() -> list[dict]:
    return json.loads(PUBLIC.read_text(encoding="utf-8"))["incidents"]


def _incident(pipeline: str, *, cte: bool) -> dict:
    return next(
        row for row in _incidents()
        if row["contract"]["pipeline"] == pipeline
        and row["observed_sql"].lstrip().lower().startswith("with") is cte
    )


def _topologies(manifest: dict) -> dict[str, dict]:
    return {row["topology"]: row for row in manifest["topologies"]}


def _families(matrix: dict) -> dict[str, dict]:
    return {row["family"]: row for row in matrix["families"]}


def test_actual_o2c_cte_resolves_derived_output_lineage_and_graph():
    incident = _incident("O2C", cte=True)
    ir = build_typed_ir(incident["observed_sql"], incident["contract"])

    assert ir.has_cte is True
    assert ir.unknown_edges == ()
    lineage = {
        row.output_name: {(origin.role, origin.column) for origin in row.origins}
        for row in ir.metric_lineage
    }
    assert lineage == {
        "m_target": {("ITEM", "amount")},
        "m_protected": {("PAYMENT", "amount")},
    }
    graph = ir.graph()
    assert {row["id"] for row in graph["nodes"]} >= {"metric:m_target", "relation:ITEM", "relation:PAYMENT"}
    assert "digraph typed_lineage" in ir.to_dot()
    assert _topologies(build_capability_manifest(ir))["CTE_DERIVED"]["status"] == "SUPPORTED_OBSERVED"


def test_actual_returns_contract_resolves_bridge_and_composite_join_without_recipe_branching():
    incident = _incident("RETURNS_REFUNDS", cte=False)
    ir = build_typed_ir(incident["observed_sql"], incident["contract"])
    manifest = _topologies(build_capability_manifest(ir))

    assert ir.unknown_edges == ()
    assert manifest["BRIDGE_MULTI_STAGE"]["status"] == "SUPPORTED_OBSERVED"
    assert manifest["COMPOSITE_EQUI_JOIN"]["status"] == "SUPPORTED_OBSERVED"
    bridge_join = next(row for row in ir.joins if row.touches_bridge and row.composite_key)
    assert len(bridge_join.key_pairs) == 2
    assert {origin.role for pair in bridge_join.key_pairs for origin in pair} == {"RETURN_LINE", "ALLOCATION"}


def test_actual_inventory_contract_preserves_two_column_join_identity():
    incident = _incident("INVENTORY_MOVEMENTS", cte=False)
    ir = build_typed_ir(incident["observed_sql"], incident["contract"])

    assert ir.unknown_edges == ()
    assert len(ir.joins) == 2
    assert all(row.composite_key and len(row.key_pairs) == 2 for row in ir.joins)
    assert {
        (pair[0].column, pair[1].column)
        for row in ir.joins
        for pair in row.key_pairs
    } == {("location_id", "location_id"), ("sku_id", "sku_id")}


def test_using_resolution_is_left_to_right_and_ignores_future_join_relations():
    contract = {
        "contract_id": "LEFT-TO-RIGHT-USING",
        "relations": [
            {"role": "parent", "kind": "PARENT", "table": "parents", "key_columns": ["id"]},
            {"role": "left_child", "kind": "CHILD", "table": "left_rows", "key_columns": ["left_id"], "parent_key_columns": ["id"]},
            {"role": "right_child", "kind": "CHILD", "table": "right_rows", "key_columns": ["right_id"], "parent_key_columns": ["id"]},
        ],
        "metrics": [{"metric_id": "amount", "source_roles": ["left_child", "right_child"]}],
    }
    ir = build_typed_ir(
        "SELECT p.id, sum(l.amount), sum(r.amount) FROM parents p "
        "JOIN left_rows l USING(id) JOIN right_rows r USING(id) GROUP BY p.id",
        contract,
    )

    assert len(ir.joins) == 2
    assert all(len(row.key_pairs) == 1 for row in ir.joins)
    assert all(row.unresolved_predicates == () for row in ir.joins)
    assert [
        {origin.role for origin in row.key_pairs[0]}
        for row in ir.joins
    ] == [{"parent", "left_child"}, {"parent", "right_child"}]


def test_window_is_parsed_but_fail_closed_until_safe_dedup_semantics_exist():
    incident = _incident("SUBSCRIPTION_BILLING", cte=True)
    contract = incident["contract"]
    schema = contract["relations"][0]["schema"]
    sql = f"""
WITH ranked AS (
  SELECT subscription_id,
         row_number() OVER (PARTITION BY subscription_id ORDER BY period_id DESC) AS rn
  FROM {schema}.billing_periods
)
SELECT subscription_id AS cohort, count(*)::numeric AS m_target
FROM ranked WHERE rn = 1 GROUP BY subscription_id
"""
    ir = build_typed_ir(sql, contract)
    topology = _topologies(build_capability_manifest(ir))["WINDOW_DEDUP"]

    assert ir.has_window is True
    assert topology["status"] == "UNSUPPORTED_OBSERVED"
    assert topology["reason_codes"] == ("SAFE_WINDOW_DEDUP_SEMANTICS_NOT_ESTABLISHED",)


def test_f01_f05_matrix_never_upgrades_static_risk_or_count_only_to_verification():
    incident = _incident("RETURNS_REFUNDS", cte=False)
    ir = build_typed_ir(incident["observed_sql"], incident["contract"])
    without_evidence = _families(build_fault_family_matrix(ir, incident["contract"]))

    assert without_evidence["F01"]["detection"] == "EVIDENCE_REQUIRED"
    assert without_evidence["F03"]["detection"] == "STRUCTURAL_FANOUT_RISK"
    assert without_evidence["F03"]["verification"] == "NOT_VERIFIED"
    assert without_evidence["F04"]["detection"] == "CONTRACT_INCOMPLETE"
    assert all(row["auto_repair_authorized"] is False for row in without_evidence.values())

    exact_event_evidence = {
        "authorized": True,
        "exact_key_multiset": True,
        "provenance_bound": True,
        "snapshot_bound": True,
        "coverage_complete": True,
        "ttl_valid": True,
        "duplicate_keys": [["R-1", "L-1"]],
        "missing_keys": [],
    }
    full_proof = {
        "exact_candidate_identity": True,
        "bound_receipt_graph": True,
        "candidate_local_intervention": True,
        "independent_protected_controls": True,
        "alternatives_excluded_within_declared_scope": True,
    }
    with_proof = _families(build_fault_family_matrix(
        ir,
        incident["contract"],
        event_evidence=exact_event_evidence,
        candidate_proofs={"F01": full_proof, "F03": full_proof},
    ))
    assert with_proof["F01"]["detection"] == "DISCREPANCY_DETECTED"
    assert with_proof["F01"]["verification"] == "VERIFIED_IN_SCOPE"
    assert with_proof["F02"]["verification"] == "NOT_VERIFIED"
    assert with_proof["F03"]["verification"] == "VERIFIED_IN_SCOPE"


def test_undeclared_relation_is_an_explicit_unknown_edge_not_a_guessed_role():
    incident = _incident("O2C", cte=False)
    sql = incident["observed_sql"].replace('"order_items"', '"undeclared_items"')
    ir = build_typed_ir(sql, incident["contract"])
    manifest = build_capability_manifest(ir)

    assert any(reason.startswith("UNRESOLVED_RELATION:") for reason in ir.unknown_edges)
    assert manifest["status"] == "ANALYZED_WITH_ABSTENTIONS"
    assert "UNRESOLVED_LINEAGE_EDGES" in manifest["global_reason_codes"]
    assert manifest["arbitrary_dynamic_sql_supported"] is False
