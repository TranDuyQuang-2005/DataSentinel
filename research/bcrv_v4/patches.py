"""Bounded AST-inspected pre-aggregation transformation for Batch 09."""
from __future__ import annotations

import hashlib
import re
from typing import Any

import sqlglot
from sqlglot import exp

from .candidates import CandidateV4, structural_artifact_sha256, supported_f03_shape


class PatchValidationError(ValueError):
    pass


IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _identifier(value: str) -> str:
    if not IDENTIFIER.fullmatch(value):
        raise PatchValidationError("UNSUPPORTED_IDENTIFIER")
    return value


def _relations(contract: dict[str, Any]) -> dict[str, dict[str, Any]]:
    rows = contract.get("relations", [])
    return {str(row["role"]): row for row in rows if isinstance(row, dict) and row.get("role")}


def _main_select(tree: exp.Expression) -> exp.Select:
    if not isinstance(tree, exp.Select):
        raise PatchValidationError("UNSUPPORTED_QUERY_ROOT")
    return tree


def generate_scoped_join_patch(
    before_sql: str, contract: dict[str, Any], candidate: CandidateV4,
) -> tuple[str, dict[str, Any]]:
    if candidate.mechanism != "JOIN_INTERACTION_FANOUT" or candidate.patch_plan_id != "PATCH4-O-JOIN-PREAGG":
        raise PatchValidationError("WRONG_MECHANISM")
    tree = _main_select(sqlglot.parse_one(before_sql, read="postgres"))
    supported, reasons = supported_f03_shape(tree, contract)
    if not supported:
        raise PatchValidationError("UNSUPPORTED_F03_GRAMMAR:" + ",".join(reasons))
    if tree.args.get("with_") or any(tree.args.get(key) is not None for key in ("having", "qualify", "limit", "offset")):
        raise PatchValidationError("UNSUPPORTED_QUERY_SHAPE")
    relations = _relations(contract)
    parent_roles = [role for role, row in relations.items() if row.get("kind") == "PARENT"]
    child_roles = [role for role, row in relations.items() if row.get("kind") == "CHILD"]
    if len(parent_roles) != 1 or len(child_roles) < 2 or set(candidate.relation_roles) != set(child_roles):
        raise PatchValidationError("WRONG_OBJECT_OR_OPERATOR_SET")
    role_by_table = {str(row["table"]).lower(): role for role, row in relations.items()}
    alias_by_role: dict[str, str] = {}
    table_sql_by_role: dict[str, str] = {}
    for table in tree.find_all(exp.Table):
        role = role_by_table.get(table.name.lower())
        if role:
            alias_by_role[role] = table.alias_or_name
            base = table.copy()
            base.set("alias", None)
            table_sql_by_role[role] = base.sql(dialect="postgres")
    if any(role not in alias_by_role for role in (parent_roles[0], *child_roles)):
        raise PatchValidationError("DECLARED_RELATION_NOT_RESOLVED")

    joins = list(tree.args.get("joins") or ())
    join_by_role: dict[str, exp.Join] = {}
    for join in joins:
        if not isinstance(join.this, exp.Table):
            raise PatchValidationError("UNSUPPORTED_JOIN_TARGET")
        role = role_by_table.get(join.this.name.lower())
        if role in child_roles:
            join_by_role[role] = join
    if set(join_by_role) != set(child_roles):
        raise PatchValidationError("DECLARED_CHILD_JOIN_NOT_RESOLVED")

    metric_to_role: dict[str, str] = {}
    ctes: list[str] = []
    for role in child_roles:
        row = relations[role]
        key = _identifier(str(row["parent_key"]))
        metric_defs = row.get("metrics", {})
        if not metric_defs:
            raise PatchValidationError("CHILD_METRICS_MISSING")
        selections = [key]
        for metric, definition in metric_defs.items():
            metric = _identifier(str(metric))
            kind = definition.get("kind")
            if kind == "SUM":
                expression = str(definition.get("expression", ""))
                parsed = sqlglot.parse_one(expression, read="postgres")
                if any(isinstance(node, (exp.Subquery, exp.Select, exp.Star)) for node in parsed.walk()):
                    raise PatchValidationError("UNSUPPORTED_CHILD_METRIC_EXPRESSION")
                selections.append(f"sum({parsed.sql(dialect='postgres')})::bigint AS {metric}")
            elif kind == "COUNT_ROWS":
                selections.append(f"count(*)::bigint AS {metric}")
            else:
                raise PatchValidationError("UNSUPPORTED_CHILD_METRIC_KIND")
            metric_to_role[metric] = role
        cte_name = f"ds_preagg_{_identifier(role.lower())}"
        ctes.append(
            f"{cte_name} AS (SELECT {', '.join(selections)} FROM {table_sql_by_role[role]} GROUP BY {key})"
        )

    projections: list[str] = []
    seen_aliases: set[str] = set()
    for projection in tree.expressions:
        alias = projection.alias_or_name
        if not alias or alias in seen_aliases:
            raise PatchValidationError("UNSUPPORTED_OR_DUPLICATE_PROJECTION_ALIAS")
        seen_aliases.add(alias)
        role = metric_to_role.get(alias)
        if role:
            projections.append(f"coalesce(sum({alias_by_role[role]}.{alias}), 0)::bigint AS {alias}")
        else:
            projections.append(projection.sql(dialect="postgres"))
    declared_metrics = set(contract.get("metrics", ()))
    if not declared_metrics.issubset(seen_aliases) or not set(metric_to_role).issubset(seen_aliases):
        raise PatchValidationError("OUTPUT_SCHEMA_NOT_SUPPORTED")

    from_clause = tree.args.get("from_")
    if from_clause is None or from_clause.this is None:
        raise PatchValidationError("MISSING_FROM")
    pieces = [f"WITH {', '.join(ctes)}", f"SELECT {', '.join(projections)}", f"FROM {from_clause.this.sql(dialect='postgres')}"]
    for join in joins:
        role = role_by_table.get(join.this.name.lower()) if isinstance(join.this, exp.Table) else None
        if role in child_roles:
            side = (join.args.get("side") or "").upper()
            kind = (join.args.get("kind") or "").upper()
            prefix = " ".join(value for value in (side, kind, "JOIN") if value)
            on = join.args.get("on")
            if on is None:
                raise PatchValidationError("JOIN_ON_REQUIRED")
            pieces.append(
                f"{prefix} ds_preagg_{role.lower()} AS {alias_by_role[role]} ON {on.sql(dialect='postgres')}"
            )
        else:
            pieces.append(join.sql(dialect="postgres"))
    for key, keyword in (("where", "WHERE"), ("group", "GROUP BY"), ("order", "ORDER BY")):
        node = tree.args.get(key)
        if node is not None:
            body = node.this.sql(dialect="postgres") if key == "where" else ", ".join(x.sql(dialect="postgres") for x in node.expressions)
            pieces.append(f"{keyword} {body}")
    after_sql = "\n".join(pieces)
    metadata = validate_scoped_join_patch(before_sql, after_sql, contract, candidate)
    return after_sql, metadata


def validate_scoped_join_patch(
    before_sql: str, after_sql: str, contract: dict[str, Any], candidate: CandidateV4,
) -> dict[str, Any]:
    before = _main_select(sqlglot.parse_one(before_sql, read="postgres"))
    after = _main_select(sqlglot.parse_one(after_sql, read="postgres"))
    supported, reasons = supported_f03_shape(before, contract)
    if not supported:
        raise PatchValidationError("UNSUPPORTED_F03_GRAMMAR:" + ",".join(reasons))
    if candidate.mechanism != "JOIN_INTERACTION_FANOUT":
        raise PatchValidationError("WRONG_MECHANISM")
    if structural_artifact_sha256(before_sql, contract) != candidate.structural_artifact_sha256:
        raise PatchValidationError("ARTIFACT_HASH_MISMATCH")
    child_roles = [role for role, row in _relations(contract).items() if row.get("kind") == "CHILD"]
    cte_names = {node.alias_or_name for node in after.find_all(exp.CTE)}
    if cte_names != {f"ds_preagg_{role.lower()}" for role in child_roles}:
        raise PatchValidationError("SCOPED_PREAGG_CTES_MISMATCH")
    for aggregate in after.find_all(exp.Sum):
        if aggregate.args.get("distinct") or isinstance(aggregate.this, exp.Distinct):
            raise PatchValidationError("SUM_DISTINCT_FORBIDDEN")
    for key, error in (("where", "UNRELATED_FILTER_CHANGE"), ("group", "UNRELATED_GROUP_CHANGE"), ("order", "UNRELATED_ORDER_CHANGE")):
        left, right = before.args.get(key), after.args.get(key)
        left_sql = left.sql(dialect="postgres", normalize=True) if left is not None else None
        right_sql = right.sql(dialect="postgres", normalize=True) if right is not None else None
        if left_sql != right_sql:
            raise PatchValidationError(error)
    metric_ids = set(contract.get("metrics", ()))
    before_nonmetrics = {
        row.alias_or_name: row.sql(dialect="postgres", normalize=True)
        for row in before.expressions if row.alias_or_name not in metric_ids
    }
    after_nonmetrics = {
        row.alias_or_name: row.sql(dialect="postgres", normalize=True)
        for row in after.expressions if row.alias_or_name not in metric_ids
    }
    if before_nonmetrics != after_nonmetrics:
        raise PatchValidationError("UNRELATED_PROJECTION_CHANGE")
    before_aliases = [row.alias_or_name for row in before.expressions]
    after_aliases = [row.alias_or_name for row in after.expressions]
    if before_aliases != after_aliases:
        raise PatchValidationError("OUTPUT_SCHEMA_CHANGED")
    before_hash = hashlib.sha256(before.sql(dialect="postgres", normalize=True).encode()).hexdigest()
    after_hash = hashlib.sha256(after.sql(dialect="postgres", normalize=True).encode()).hexdigest()
    if before_hash == after_hash:
        raise PatchValidationError("NO_OP_PATCH")
    return {
        "transformation": "PREAGGREGATE_DECLARED_ONE_TO_MANY_CHILDREN",
        "touched_operator_paths": candidate.operator_paths,
        "resolved_roles": candidate.relation_roles,
        "before_ast_sha256": before_hash,
        "after_ast_sha256": after_hash,
        "preserved_context": ("WHERE", "GROUP_BY", "ORDER_BY", "NON_METRIC_PROJECTIONS", "OUTPUT_SCHEMA"),
        "full_query_replacement": False,
    }
