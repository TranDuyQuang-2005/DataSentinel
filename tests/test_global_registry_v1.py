from __future__ import annotations

from research.global_registry_v1 import dependency_components, design_identities


def contract(*, grain: list[str] | None = None) -> dict:
    return {
        "grain": grain or ["entity_id"],
        "target_metrics": ["m_total"],
        "protected_metrics": ["m_count"],
        "relations": [
            {"kind": "PARENT", "role": "ORDER", "table": "orders", "key_columns": ["entity_id"]},
            {"kind": "CHILD", "role": "ITEM", "table": "items", "key_columns": ["entity_id", "item_id"]},
        ],
    }


def test_alias_and_schema_rename_keep_common_structural_identity() -> None:
    left_contract = contract()
    left_sql = "SELECT o.entity_id, SUM(i.amount) AS m_total FROM alpha.orders o JOIN alpha.items i ON i.entity_id=o.entity_id GROUP BY o.entity_id"
    right_contract = {
        **contract(),
        "relations": [
            {"kind": "PARENT", "role": "ENTITY", "table": "entities", "key_columns": ["entity_id"]},
            {"kind": "CHILD", "role": "EVENT", "table": "events", "key_columns": ["entity_id", "event_id"]},
        ],
    }
    right_sql = "SELECT x.entity_id, SUM(y.amount) AS m_total FROM beta.entities AS x JOIN beta.events AS y ON y.entity_id=x.entity_id GROUP BY x.entity_id"
    left = design_identities(left_sql, left_contract)
    right = design_identities(right_sql, right_contract)
    assert left["common_ast_sha256"] == right["common_ast_sha256"]
    assert left["structural_signature_sha256"] == right["structural_signature_sha256"]
    assert left["exact_sql_bytes_sha256"] != right["exact_sql_bytes_sha256"]


def test_superficial_ids_do_not_enter_structural_identity() -> None:
    sql = "SELECT o.entity_id, SUM(i.amount) FROM orders o JOIN items i ON i.entity_id=o.entity_id GROUP BY o.entity_id"
    first = design_identities(sql, contract())
    second = design_identities(sql, {**contract(), "contract_id": "OTHER-ID", "seed": 999})
    assert first["common_ast_sha256"] == second["common_ast_sha256"]
    assert first["semantic_contract_sha256"] == second["semantic_contract_sha256"]


def test_operator_or_grain_change_changes_structural_identity() -> None:
    sql_sum = "SELECT o.entity_id, SUM(i.amount) FROM orders o JOIN items i ON i.entity_id=o.entity_id GROUP BY o.entity_id"
    sql_count = "SELECT o.entity_id, COUNT(i.amount) FROM orders o JOIN items i ON i.entity_id=o.entity_id GROUP BY o.entity_id"
    summed = design_identities(sql_sum, contract())
    counted = design_identities(sql_count, contract())
    wider_grain = design_identities(sql_sum, contract(grain=["entity_id", "day"]))
    assert summed["structural_signature_sha256"] != counted["structural_signature_sha256"]
    assert summed["structural_signature_sha256"] != wider_grain["structural_signature_sha256"]


def test_missing_sql_or_contract_is_unknown_not_zero_overlap() -> None:
    missing_sql = design_identities(None, contract())
    missing_contract = design_identities("SELECT 1", None)
    assert missing_sql["identity_status"] == "PARTIAL_IDENTITY"
    assert missing_contract["identity_status"] == "PARTIAL_IDENTITY"
    assert missing_sql["structural_signature_sha256"] is None
    assert missing_contract["structural_signature_sha256"] is None


def test_dependency_components_follow_transitive_edges() -> None:
    designs = [
        {
            "registry_design_id": "A",
            "primary_source_path": "a.json",
            "identities": {"structural_signature_sha256": "s1"},
            "dependency_tokens": {"parent": ["P1"]},
        },
        {
            "registry_design_id": "B",
            "primary_source_path": "b.json",
            "identities": {"structural_signature_sha256": "s1"},
            "dependency_tokens": {"recipe": ["R1"]},
        },
        {
            "registry_design_id": "C",
            "primary_source_path": "c.json",
            "identities": {"structural_signature_sha256": "s2"},
            "dependency_tokens": {"recipe": ["R1"]},
        },
        {
            "registry_design_id": "D",
            "primary_source_path": "d.json",
            "identities": {"structural_signature_sha256": None},
            "dependency_tokens": {"snapshot": ["S2"]},
        },
    ]
    _, components = dependency_components(designs)
    assert components["A"] == components["B"] == components["C"]
    assert components["D"] != components["A"]
