from __future__ import annotations

from research.design_concordance_v1 import audit_public_design


def test_declared_union_and_contract_mapping_mismatch_are_detected() -> None:
    result = audit_public_design({
        "design_handle": "PE-NEXT-01",
        "topology": "UNION_BRANCH_PROVENANCE",
        "description": "UNION ALL branches",
        "mechanism": "OVERLAP",
        "allocation": "INTENDED_FAULT",
        "family": "F01",
        "dependency_component_id": "C1",
        "public_sql_skeleton": "SELECT a.entity_id, SUM(a.amount) AS amount_total FROM pe_a a JOIN pe_b b ON b.entity_id=a.entity_id GROUP BY a.entity_id",
        "public_contract_skeleton": {
            "relations": [
                {"kind": "FACT", "role": "FACT", "table": "pe_fact", "key_columns": ["entity_id"]},
                {"kind": "CONTROL", "role": "AUX", "table": "pe_auxiliary", "key_columns": ["entity_id"]},
            ],
            "metrics": [{"metric_id": "amount_total", "aggregation": "SUM", "grain": ["entity_id"]}],
        },
    })
    assert result["status"] == "FAIL"
    assert "DECLARED_UNION_WITHOUT_UNION_OPERATOR" in result["defects"]
    assert "SQL_TABLE_NOT_IN_CONTRACT" in result["defects"]


def test_concordant_static_design_remains_partial_without_dependency_proof() -> None:
    result = audit_public_design({
        "design_handle": "D-1",
        "topology": "DIRECT_JOIN",
        "description": "join with aggregate",
        "mechanism": "JOIN_CARDINALITY",
        "allocation": "INTENDED_FAULT",
        "family": "F03",
        "dependency_component_id": "C1",
        "public_sql_skeleton": "SELECT p.entity_id, SUM(c.amount) AS amount_total FROM parents p JOIN children c ON c.entity_id=p.entity_id GROUP BY p.entity_id",
        "public_contract_skeleton": {
            "relations": [
                {"kind": "PARENT", "role": "PARENT", "table": "parents", "key_columns": ["entity_id"]},
                {"kind": "CHILD", "role": "CHILD", "table": "children", "key_columns": ["entity_id", "child_id"]},
            ],
            "metrics": [{"metric_id": "amount_total", "aggregation": "SUM", "grain": ["entity_id"]}],
        },
    })
    assert result["status"] == "PARTIAL"
    assert result["unmapped_sql_tables"] == []
    assert result["missing_grain_columns"] == []
    assert "DEPENDENCY_COMPONENT_DECLARED_WITHOUT_ACTUAL_LINK_EVIDENCE" in result["defects"]
