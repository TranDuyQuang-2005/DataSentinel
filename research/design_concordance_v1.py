"""Static concordance audit for already-public prospective design records."""

from __future__ import annotations

from typing import Any, Mapping

import sqlglot
from sqlglot import exp

from research.global_registry_v1 import design_identities


def _contract_tables(contract: Mapping[str, Any]) -> set[str]:
    rows = contract.get("relations", [])
    if not isinstance(rows, list):
        return set()
    return {
        str(row.get("table")).lower()
        for row in rows if isinstance(row, Mapping) and row.get("table")
    }


def _metric_grain_columns(contract: Mapping[str, Any]) -> set[str]:
    columns: set[str] = set()
    metrics = contract.get("metrics", [])
    if not isinstance(metrics, list):
        return columns
    for row in metrics:
        if not isinstance(row, Mapping):
            continue
        grain = row.get("grain")
        if isinstance(grain, list):
            columns.update(str(value).lower() for value in grain)
    return columns


def _metric_ids(contract: Mapping[str, Any]) -> set[str]:
    metrics = contract.get("metrics", [])
    result: set[str] = set()
    if isinstance(metrics, list):
        for row in metrics:
            if isinstance(row, Mapping) and row.get("metric_id"):
                result.add(str(row["metric_id"]).lower())
            elif isinstance(row, str):
                result.add(row.lower())
    return result


def audit_public_design(design: Mapping[str, Any]) -> dict[str, Any]:
    handle = str(design.get("design_handle", "UNKNOWN"))
    sql = design.get("public_sql_skeleton")
    contract = design.get("public_contract_skeleton")
    defects: list[str] = []
    if not isinstance(sql, str) or not sql.strip():
        defects.append("SQL_SKELETON_MISSING")
        return {"design_handle": handle, "status": "FAIL", "defects": defects}
    if not isinstance(contract, Mapping):
        defects.append("CONTRACT_SKELETON_MISSING")
        return {"design_handle": handle, "status": "FAIL", "defects": defects}
    try:
        trees = sqlglot.parse(sql, read="postgres")
    except Exception:
        defects.append("POSTGRES_SQL_PARSE_FAILED")
        return {"design_handle": handle, "status": "FAIL", "defects": defects}
    if len(trees) != 1:
        defects.append("SQL_NOT_EXACTLY_ONE_STATEMENT")
        return {"design_handle": handle, "status": "FAIL", "defects": defects}
    tree = trees[0]
    sql_tables = {table.name.lower() for table in tree.find_all(exp.Table)}
    contract_tables = _contract_tables(contract)
    unmapped_sql_tables = sorted(sql_tables - contract_tables)
    unused_contract_tables = sorted(contract_tables - sql_tables)
    if unmapped_sql_tables:
        defects.append("SQL_TABLE_NOT_IN_CONTRACT")
    if unused_contract_tables:
        defects.append("CONTRACT_RELATION_UNUSED_BY_SQL")

    operator_inventory = {
        "join_count": sum(1 for _ in tree.find_all(exp.Join)),
        "union_count": sum(1 for _ in tree.find_all(exp.Union)),
        "cte_count": sum(1 for _ in tree.find_all(exp.CTE)),
        "group_count": sum(1 for _ in tree.find_all(exp.Group)),
        "window_count": sum(1 for _ in tree.find_all(exp.Window)),
        "where_count": sum(1 for _ in tree.find_all(exp.Where)),
        "aggregate_count": sum(1 for node in tree.walk() if isinstance(node, exp.AggFunc)),
    }
    topology = str(design.get("topology", "")).upper()
    description = str(design.get("description", "")).upper()
    mechanism = str(design.get("mechanism", "")).upper()
    declared = " ".join((topology, description, mechanism))
    if "UNION" in declared and operator_inventory["union_count"] == 0:
        defects.append("DECLARED_UNION_WITHOUT_UNION_OPERATOR")
    if any(token in declared for token in ("JOIN", "BRIDGE", "MANY_TO_MANY")) and operator_inventory["join_count"] == 0:
        defects.append("DECLARED_JOIN_TOPOLOGY_WITHOUT_JOIN_OPERATOR")
    if "CTE" in declared and operator_inventory["cte_count"] == 0:
        defects.append("DECLARED_CTE_WITHOUT_CTE_OPERATOR")
    if "WINDOW" in declared and operator_inventory["window_count"] == 0:
        defects.append("DECLARED_WINDOW_WITHOUT_WINDOW_OPERATOR")
    if any(token in declared for token in ("FILTER", "PREDICATE")) and operator_inventory["where_count"] == 0:
        defects.append("DECLARED_FILTER_WITHOUT_WHERE_OPERATOR")
    if any(token in declared for token in ("AGGREGATION", "GRAIN", "SUM", "COUNT")) and operator_inventory["aggregate_count"] == 0:
        defects.append("DECLARED_AGGREGATION_WITHOUT_AGGREGATE_OPERATOR")

    group_columns = {
        column.name.lower() for group in tree.find_all(exp.Group)
        for column in group.find_all(exp.Column)
    }
    grain_columns = _metric_grain_columns(contract)
    missing_grain = sorted(grain_columns - group_columns)
    if grain_columns and operator_inventory["aggregate_count"] and missing_grain:
        defects.append("CONTRACT_GRAIN_NOT_FULLY_GROUPED")
    aliases = {str(alias.alias).lower() for alias in tree.find_all(exp.Alias) if alias.alias}
    missing_metrics = sorted(_metric_ids(contract) - aliases)
    if missing_metrics:
        defects.append("CONTRACT_METRIC_ALIAS_MISSING")

    has_actual_dependency_links = any(
        isinstance(design.get(name), list) and bool(design.get(name))
        for name in ("parent_design_ids", "shared_source_ids", "shared_recipe_ids")
    )
    if not has_actual_dependency_links:
        defects.append("DEPENDENCY_COMPONENT_DECLARED_WITHOUT_ACTUAL_LINK_EVIDENCE")
    if any(name in design for name in ("family", "mechanism", "allocation")):
        defects.append("AUTHORING_METADATA_MUST_NOT_ENTER_RUNTIME_FEATURES")

    blocking = {
        "SQL_SKELETON_MISSING", "CONTRACT_SKELETON_MISSING",
        "POSTGRES_SQL_PARSE_FAILED", "SQL_NOT_EXACTLY_ONE_STATEMENT",
        "SQL_TABLE_NOT_IN_CONTRACT", "CONTRACT_RELATION_UNUSED_BY_SQL",
        "DECLARED_UNION_WITHOUT_UNION_OPERATOR",
        "DECLARED_JOIN_TOPOLOGY_WITHOUT_JOIN_OPERATOR",
        "DECLARED_CTE_WITHOUT_CTE_OPERATOR",
        "DECLARED_WINDOW_WITHOUT_WINDOW_OPERATOR",
        "DECLARED_FILTER_WITHOUT_WHERE_OPERATOR",
        "DECLARED_AGGREGATION_WITHOUT_AGGREGATE_OPERATOR",
        "CONTRACT_GRAIN_NOT_FULLY_GROUPED", "CONTRACT_METRIC_ALIAS_MISSING",
    }
    status = "FAIL" if any(value in blocking for value in defects) else "PARTIAL"
    return {
        "design_handle": handle,
        "status": status,
        "defects": sorted(set(defects)),
        "operator_inventory": operator_inventory,
        "sql_table_count": len(sql_tables),
        "contract_relation_count": len(contract_tables),
        "unmapped_sql_tables": unmapped_sql_tables,
        "unused_contract_tables": unused_contract_tables,
        "missing_grain_columns": missing_grain,
        "missing_metric_aliases": missing_metrics,
        "actual_dependency_links_verified": has_actual_dependency_links,
        "identities": design_identities(sql, contract),
    }
