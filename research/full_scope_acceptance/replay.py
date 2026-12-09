"""Oracle-free exact F03 query intervention for the frozen full-scope schema."""
from __future__ import annotations

import hashlib
from typing import Any, Mapping

import sqlglot
from sqlglot import exp


class ReplayNotSupported(ValueError):
    pass


def _identifier(value: str) -> str:
    if not value or not value.replace("_", "").isalnum():
        raise ReplayNotSupported("UNSAFE_IDENTIFIER")
    return value


def generate_exact_f03_patch(incident: Mapping[str, Any], candidate: Mapping[str, Any]) -> dict[str, Any]:
    """Return a narrowly allowlisted preaggregation query without gold input."""

    if candidate.get("mechanism") != "JOIN_INTERACTION_FANOUT" or candidate.get("candidate_has_patch") is not True:
        raise ReplayNotSupported("CANDIDATE_NOT_EXACT_F03_PATCHABLE")
    contract = incident["contract"]
    relations = list(contract.get("relations", ()))
    parents = [row for row in relations if str(row.get("kind", "")).upper() == "PARENT"]
    children = [row for row in relations if str(row.get("kind", "")).upper() == "CHILD"]
    if len(parents) != 1 or len(children) != 2:
        raise ReplayNotSupported("RELATION_TOPOLOGY_NOT_EXACT_TWO_CHILD")
    if tuple(candidate.get("relation_roles", ())) != tuple(row["role"] for row in children):
        raise ReplayNotSupported("CANDIDATE_ROLE_ORDER_MISMATCH")
    if tuple(candidate.get("resolved_objects", ())) != tuple(row["table"] for row in children):
        raise ReplayNotSupported("CANDIDATE_OBJECT_BINDING_MISMATCH")

    sql = str(incident["observed_sql"])
    tree = sqlglot.parse_one(sql, read="postgres")
    if not isinstance(tree, exp.Select) or any(tree.args.get(key) is not None for key in ("with_", "having", "limit", "offset")):
        raise ReplayNotSupported("QUERY_ROOT_OR_CLAUSE_UNSUPPORTED")
    if len(list(tree.find_all(exp.Join))) != 2 or len(list(tree.find_all(exp.Group))) != 1:
        raise ReplayNotSupported("JOIN_OR_GROUP_SHAPE_MISMATCH")
    rendered_where = (tree.args.get("where") or exp.Where(this=exp.false())).sql(dialect="postgres")
    if f"'{contract.get('eligible_status')}'" not in rendered_where:
        raise ReplayNotSupported("FILTER_NOT_EXACT_CONTRACT")
    aliases = tuple(row.alias_or_name for row in tree.expressions)
    if aliases != ("cohort", "m_parent", "m_a", "m_b", "m_total"):
        raise ReplayNotSupported("PROJECTION_SCHEMA_MISMATCH")

    parent, child_a, child_b = parents[0], children[0], children[1]
    schema = _identifier(str(parent["schema"]))
    if any(str(row.get("schema")) != schema for row in relations):
        raise ReplayNotSupported("CROSS_SCHEMA_RELATION_UNSUPPORTED")
    p_table = _identifier(str(parent["table"]))
    a_table = _identifier(str(child_a["table"]))
    b_table = _identifier(str(child_b["table"]))
    cohort = _identifier(str(contract["cohort_column"]))
    status = _identifier(str(contract["status_column"]))
    eligible = str(contract["eligible_status"]).replace("'", "''")
    patch = (
        f'WITH child_a_rollup AS (SELECT parent_id,sum(amount)::bigint amount_sum FROM "{schema}"."{a_table}" GROUP BY parent_id),'
        f'child_b_rollup AS (SELECT parent_id,sum(amount)::bigint amount_sum FROM "{schema}"."{b_table}" GROUP BY parent_id) '
        f'SELECT p."{cohort}" AS cohort,count(DISTINCT p.parent_id)::bigint AS m_parent,'
        f'coalesce(sum(a.amount_sum),0)::bigint AS m_a,coalesce(sum(b.amount_sum),0)::bigint AS m_b,'
        f'(coalesce(sum(a.amount_sum),0)+coalesce(sum(b.amount_sum),0))::bigint AS m_total '
        f'FROM "{schema}"."{p_table}" p LEFT JOIN child_a_rollup a ON a.parent_id=p.parent_id '
        f'LEFT JOIN child_b_rollup b ON b.parent_id=p.parent_id '
        f'WHERE p."{status}"=\'{eligible}\' GROUP BY p."{cohort}" ORDER BY p."{cohort}"'
    )
    parsed = sqlglot.parse_one(patch, read="postgres")
    if not isinstance(parsed, exp.Select) or len(list(parsed.find_all(exp.CTE))) != 2:
        raise ReplayNotSupported("GENERATED_PATCH_SELF_CHECK_FAILED")
    return {
        "sql": patch,
        "patch_identity_sha256": hashlib.sha256(patch.encode("utf-8")).hexdigest(),
        "scope": "EXACT_TWO_CHILD_PREAGGREGATION_QUERY_ONLY",
        "operator_paths": list(candidate["operator_paths"]),
        "relation_roles": list(candidate["relation_roles"]),
        "source": "PUBLIC_SQL_AND_CONTRACT_ONLY",
    }
