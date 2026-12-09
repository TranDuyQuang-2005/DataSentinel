"""Candidate-local action compiler for a finite PostgreSQL subset.

The compiler consumes only a public candidate, the current observed AST and a
semantic contract.  It never accepts a reference/correct query.  Unsupported
or under-specified edits abstain with an explicit reason.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Mapping

import sqlglot
from sqlglot import exp

from research.remediation_v2_core.contracts import validate_contract

from .public import PublicIncident, digest, validate_public_incident


@dataclass(frozen=True)
class ActionPlan:
    action_id: str
    candidate_id: str
    family: str
    role: str
    sql: str
    query_digest: str
    ast_edit_digest: str
    preconditions: tuple[str, ...]
    protected_invariants: tuple[str, ...]
    statement_timeout_ms: int = 6000
    lock_timeout_ms: int = 1500
    source_write: bool = False


@dataclass(frozen=True)
class CompileResult:
    status: str
    reason: str
    actions: tuple[ActionPlan, ...] = ()
    candidate_local: bool = False

    def public_dict(self) -> dict[str, Any]:
        return asdict(self)


def _unsupported(reason: str) -> CompileResult:
    return CompileResult("UNSUPPORTED", reason)


def _tree(statement: str) -> exp.Expression:
    parsed = sqlglot.parse(statement, read="postgres")
    if len(parsed) != 1 or parsed[0].find(exp.Select) is None:
        raise ValueError("EXACTLY_ONE_SELECT_REQUIRED")
    return parsed[0]


def _root(tree: exp.Expression) -> exp.Select:
    return tree if isinstance(tree, exp.Select) else tree.find(exp.Select)  # type: ignore[return-value]


def _action(candidate: Mapping[str, Any], role: str, statement: str,
            preconditions: tuple[str, ...], invariants: tuple[str, ...]) -> ActionPlan:
    normalized = _tree(statement).sql(dialect="postgres")
    edit = {
        "candidate_id": candidate["candidate_id"],
        "family": candidate["family"],
        "role": role,
        "query_digest": digest(normalized),
        "operator_path": candidate["operator_path"],
    }
    action_id = "IE1-A-" + digest(edit)[:32].upper()
    return ActionPlan(
        action_id=action_id,
        candidate_id=str(candidate["candidate_id"]),
        family=str(candidate["family"]),
        role=role,
        sql=normalized,
        query_digest=digest(normalized),
        ast_edit_digest=digest(edit),
        preconditions=preconditions,
        protected_invariants=invariants,
    )


def _conjuncts(node: exp.Expression | None) -> list[exp.Expression]:
    if node is None:
        return []
    if isinstance(node, exp.And):
        return _conjuncts(node.left) + _conjuncts(node.right)
    return [node]


def _columns(node: exp.Expression) -> set[str]:
    return {column.sql(dialect="postgres", normalize=True) for column in node.find_all(exp.Column)}


def _combine_and(nodes: list[exp.Expression]) -> exp.Expression | None:
    if not nodes:
        return None
    value = nodes[0]
    for node in nodes[1:]:
        value = exp.and_(value, node)
    return value


def _compile_filter(incident: PublicIncident, candidate: Mapping[str, Any]) -> CompileResult:
    required_text = str(candidate.get("details", {}).get("required_predicate", ""))
    if not required_text:
        return _unsupported("REQUIRED_PREDICATE_UNAVAILABLE")
    required = sqlglot.parse_one(required_text, read="postgres", into=exp.Condition)
    if any(isinstance(node, exp.Or) for node in required.walk()):
        return _unsupported("BOOLEAN_OR_EQUIVALENCE_NOT_SUPPORTED")
    tree = _tree(incident.observed_sql).copy()
    root = _root(tree)
    where = root.args.get("where")
    observed = _conjuncts(where.this if where is not None else None)
    required_columns = _columns(required)
    if not required_columns:
        return _unsupported("REQUIRED_PREDICATE_HAS_NO_RESOLVED_COLUMN")
    retained: list[exp.Expression] = []
    # Adding a missing predicate is an AST change even when an unrelated
    # WHERE clause already exists.  The previous initialization only marked
    # a change when WHERE was absent, so ``WHERE posted = true`` incorrectly
    # prevented insertion of an independent tenant/status constraint.
    required_normalized = required.sql(dialect="postgres", normalize=True)
    changed = where is None or not any(
        item.sql(dialect="postgres", normalize=True) == required_normalized
        for item in observed
    )
    for item in observed:
        overlap = _columns(item) & required_columns
        if overlap:
            if item.sql(dialect="postgres", normalize=True) != required_normalized:
                changed = True
            continue
        retained.append(item.copy())
    retained.append(required.copy())
    if not changed:
        probe = _action(
            candidate, "CANDIDATE_LOCAL_PROBE", incident.observed_sql,
            ("PARSED_REQUIRED_PREDICATE", "REQUIRED_PREDICATE_ALREADY_PRESENT"),
            ("READ_ONLY", "OBSERVED_QUERY_UNCHANGED"),
        )
        return CompileResult("COMPILED", "REQUIRED_PREDICATE_ALREADY_PRESENT", (probe,), True)
    root.set("where", exp.Where(this=_combine_and(retained)))
    patched = tree.sql(dialect="postgres")
    action = _action(
        candidate, "CANDIDATE_LOCAL_INTERVENTION", patched,
        ("PARSED_REQUIRED_PREDICATE", "SAME_SELECT_SCOPE", "NO_OR_EQUIVALENCE_ASSUMPTION"),
        ("PROJECTION", "JOIN_GRAPH", "GROUPING", "NON_TARGET_PREDICATES", "COHORT"),
    )
    return CompileResult("COMPILED", "FILTER_AST_EDIT", (action,), True)


def _compile_grain(incident: PublicIncident, candidate: Mapping[str, Any]) -> CompileResult:
    details = candidate.get("details", {})
    required_values = details.get("required_group_by", [])
    observed_values = details.get("observed_group_by", [])
    if not isinstance(required_values, list) or not required_values:
        return _unsupported("REQUIRED_GRAIN_UNAVAILABLE")
    if sorted(map(str, required_values)) == sorted(map(str, observed_values)):
        probe = _action(
            candidate, "CANDIDATE_LOCAL_PROBE", incident.observed_sql,
            ("DECLARED_GRAIN", "REQUIRED_GRAIN_ALREADY_PRESENT"),
            ("READ_ONLY", "OBSERVED_QUERY_UNCHANGED"),
        )
        return CompileResult("COMPILED", "REQUIRED_GRAIN_ALREADY_PRESENT", (probe,), True)
    tree = _tree(incident.observed_sql).copy()
    root = _root(tree)
    required = [sqlglot.parse_one(str(item), read="postgres", into=exp.Condition) for item in required_values]
    old_group = root.args.get("group")
    old_group_expressions = list(old_group.expressions) if old_group is not None else []
    old_normalized = {
        item.sql(dialect="postgres", normalize=True): item for item in old_group_expressions
    }
    required_normalized = {
        item.sql(dialect="postgres", normalize=True): item for item in required
    }
    # Preserve every aggregate expression.  Non-aggregate projections must be
    # either a required group expression or a replaceable old group expression.
    new_projection: list[exp.Expression] = []
    required_used: set[str] = set()
    grain_replacements: dict[str, exp.Expression] = {}
    for projection in root.expressions:
        if projection.find(exp.AggFunc) is not None:
            new_projection.append(projection.copy())
            continue
        body = projection.this if isinstance(projection, exp.Alias) else projection
        normalized = body.sql(dialect="postgres", normalize=True)
        if normalized in required_normalized:
            new_projection.append(projection.copy())
            required_used.add(normalized)
            continue
        if normalized in old_normalized:
            available = [key for key in sorted(required_normalized) if key not in required_used]
            if len(available) != 1:
                return _unsupported("GRAIN_PROJECTION_REWRITE_AMBIGUOUS")
            replacement = required_normalized[available[0]].copy()
            grain_replacements[normalized] = replacement.copy()
            if isinstance(projection, exp.Alias):
                replacement = exp.alias_(replacement, projection.alias, quoted=False)
            new_projection.append(replacement)
            required_used.add(available[0])
            continue
        return _unsupported("NON_AGGREGATE_PROJECTION_OUTSIDE_DECLARED_GRAIN")
    if set(required_normalized) - required_used:
        return _unsupported("REQUIRED_GRAIN_NOT_PROJECTED")
    root.set("expressions", new_projection)
    root.set("group", exp.Group(expressions=[item.copy() for item in required]))
    order = root.args.get("order")
    if order is not None:
        for ordered in order.expressions:
            body = ordered.this if isinstance(ordered, exp.Ordered) else ordered
            normalized = body.sql(dialect="postgres", normalize=True)
            if normalized in grain_replacements:
                if isinstance(ordered, exp.Ordered):
                    ordered.set("this", grain_replacements[normalized].copy())
                else:
                    ordered.replace(grain_replacements[normalized].copy())
    action = _action(
        candidate, "CANDIDATE_LOCAL_INTERVENTION", tree.sql(dialect="postgres"),
        ("DECLARED_GRAIN", "AGGREGATE_PROJECTION_ONLY", "ONE_TO_ONE_GRAIN_PROJECTION_EDIT"),
        ("AGGREGATE_FUNCTIONS", "FILTERS", "JOIN_GRAPH", "COHORT"),
    )
    return CompileResult("COMPILED", "GROUP_AST_EDIT", (action,), True)


def _source_aliases(root: exp.Select) -> dict[str, exp.Table]:
    result: dict[str, exp.Table] = {}
    from_clause = root.args.get("from_")
    sources: list[exp.Expression] = []
    if from_clause is not None and from_clause.this is not None:
        sources.append(from_clause.this)
    sources.extend(join.this for join in root.args.get("joins") or ())
    for source in sources:
        if isinstance(source, exp.Table):
            result[source.alias_or_name.lower()] = source
    return result


def _compile_fanout(incident: PublicIncident, candidate: Mapping[str, Any]) -> CompileResult:
    validated = validate_contract(incident.contract)
    tree = _tree(incident.observed_sql)
    root = _root(tree)
    aliases = _source_aliases(root)
    if root.args.get("with_") is not None or any(isinstance(node, exp.Subquery) for node in root.walk()):
        return _unsupported("F03_CTE_OR_SUBQUERY_REWRITE_NOT_SUPPORTED")
    parents = [row for row in validated.relations if row.kind in {"PARENT", "COMPOSITE_PARENT"}]
    if len(parents) != 1:
        return _unsupported("F03_EXACTLY_ONE_PARENT_REQUIRED")
    parent = parents[0]
    parent_alias = next((alias for alias, table in aliases.items() if table.name.lower() == parent.table.lower()), None)
    if parent_alias is None or not parent.key_columns:
        return _unsupported("F03_PARENT_NOT_RESOLVED")
    relation_by_table = validated.relation_by_table
    child_aliases: dict[str, Any] = {}
    for alias, table in aliases.items():
        relation = relation_by_table.get(table.name.lower())
        if relation and relation.role != parent.role and relation.parent_key_columns:
            child_aliases[alias] = relation
    if len(child_aliases) < 2:
        return _unsupported("F03_REQUIRES_TWO_DIRECT_CHILD_BRANCHES")
    if any(len(row.parent_key_columns) != len(parent.key_columns) for row in child_aliases.values()):
        return _unsupported("F03_PARENT_CHILD_KEY_ARITY_MISMATCH")

    metric_projection: dict[str, tuple[str, exp.Expression, str]] = {}
    projection_sequence: list[tuple[str, str]] = []
    for projection in root.expressions:
        alias_name = str(projection.alias_or_name)
        aggregate = projection.find(exp.AggFunc)
        if aggregate is None:
            body = projection.this if isinstance(projection, exp.Alias) else projection
            if not isinstance(body, exp.Column) or body.table.lower() != parent_alias:
                return _unsupported("F03_NON_PARENT_NON_AGGREGATE_PROJECTION")
            projection_sequence.append(("SQL", projection.sql(dialect="postgres")))
            continue
        columns = list(aggregate.find_all(exp.Column))
        source_aliases = {column.table.lower() for column in columns if column.table}
        if len(source_aliases) != 1 or next(iter(source_aliases)) not in child_aliases:
            return _unsupported("F03_AGGREGATE_MUST_BIND_ONE_CHILD")
        source_alias = next(iter(source_aliases))
        # A child aggregate is reduced to the parent key inside the derived
        # relation and must then be re-aggregated at the original outer grain.
        # Dropping that outer aggregation emits one row per parent and can make
        # an otherwise valid fan-out repair fail the registered KPI contract.
        # SUM and COUNT are decomposable through SUM(child_partial); MAX/MIN
        # retain their operator across parent-key partials. Other aggregate
        # families fail closed until a sound combiner is registered.
        if not isinstance(aggregate, (exp.Sum, exp.Count, exp.Max, exp.Min)):
            return _unsupported("F03_AGGREGATE_COMBINER_NOT_SUPPORTED")
        metric_projection[alias_name] = (source_alias, aggregate.copy(), alias_name)
        projection_sequence.append(("METRIC", alias_name))
    if set(child_aliases) - {row[0] for row in metric_projection.values()}:
        return _unsupported("F03_EVERY_CHILD_REQUIRES_DECLARED_METRIC")

    schema_prefix = ""
    parent_table = aliases[parent_alias]
    if parent_table.db:
        schema_prefix = parent_table.db + "."
    derived: list[str] = []
    joins: list[str] = []
    metric_references: dict[str, str] = {}
    for child_alias, relation in sorted(child_aliases.items()):
        local_metrics = [row for row in metric_projection.values() if row[0] == child_alias]
        aggregate_sql = []
        for _, aggregate, output in local_metrics:
            local = aggregate.copy()
            for column in local.find_all(exp.Column):
                column.set("table", None)
            aggregate_sql.append(f"{local.sql(dialect='postgres')} AS {output}")
            combiner = "SUM" if isinstance(aggregate, (exp.Sum, exp.Count)) else aggregate.key.upper()
            metric_references[output] = f"{combiner}({child_alias}.{output}) AS {output}"
        keys = ", ".join(relation.parent_key_columns)
        derived_sql = (
            f"(SELECT {keys}, {', '.join(aggregate_sql)} FROM {schema_prefix}{relation.table} "
            f"GROUP BY {keys}) AS {child_alias}"
        )
        derived.append(derived_sql)
        condition = " AND ".join(
            f"{child_alias}.{child_key} = {parent_alias}.{parent_key}"
            for child_key, parent_key in zip(relation.parent_key_columns, parent.key_columns)
        )
        joins.append(f"JOIN {derived_sql} ON {condition}")
    where = root.args.get("where")
    where_sql = " " + where.sql(dialect="postgres") if where is not None else ""
    group = root.args.get("group")
    group_sql = " " + group.sql(dialect="postgres") if group is not None else ""
    order = root.args.get("order")
    order_sql = " " + order.sql(dialect="postgres") if order is not None else ""
    parent_source = parent_table.sql(dialect="postgres")
    if not parent_table.alias:
        parent_source += f" AS {parent_alias}"
    select_parts = [value if kind == "SQL" else metric_references[value] for kind, value in projection_sequence]
    patched = (
        f"SELECT {', '.join(select_parts)} FROM {parent_source} "
        f"{' '.join(joins)}{where_sql}{group_sql}{order_sql}"
    )
    action = _action(
        candidate, "CANDIDATE_LOCAL_INTERVENTION", patched,
        ("DIRECT_PHYSICAL_CHILDREN", "DECLARED_PARENT_KEYS", "ONE_CHILD_PER_AGGREGATE", "NO_UNKNOWN_BRANCH"),
        ("PARENT_PROJECTION", "FILTERS", "CHILD_AGGREGATIONS", "COHORT", "JOIN_TYPE_INNER"),
    )
    return CompileResult("COMPILED", "CONTRACT_DERIVED_CHILD_PREAGGREGATION", (action,), True)


def _evidence_for_role(incident: PublicIncident, role: str) -> Mapping[str, Any] | None:
    rows = incident.authorized_evidence.get("role_inventories", [])
    if not isinstance(rows, list):
        return None
    matches = [row for row in rows if isinstance(row, Mapping) and str(row.get("role")) == role]
    return matches[0] if len(matches) == 1 else None


def _replace_table_with_subquery(statement: str, table_name: str, subquery_sql: str) -> str:
    tree = _tree(statement).copy()
    matches = [row for row in tree.find_all(exp.Table) if row.name.lower() == table_name.lower()]
    if len(matches) != 1:
        raise ValueError("RELATION_OCCURRENCE_NOT_UNIQUE")
    table = matches[0]
    alias = table.alias_or_name
    subquery = sqlglot.parse_one(subquery_sql, read="postgres")
    table.replace(exp.Subquery(this=subquery, alias=exp.TableAlias(this=exp.to_identifier(alias))))
    return tree.sql(dialect="postgres")


def _compile_event(incident: PublicIncident, candidate: Mapping[str, Any]) -> CompileResult:
    family = str(candidate["family"])
    roles = list(candidate.get("relation_roles", []))
    objects = list(candidate.get("resolved_objects", []))
    if len(roles) != 1 or len(objects) != 1:
        return _unsupported("EVENT_CANDIDATE_SCOPE_INVALID")
    role, table = str(roles[0]), str(objects[0])
    evidence = _evidence_for_role(incident, role)
    if evidence is None or evidence.get("complete") is not True or not evidence.get("declaration_id"):
        return _unsupported("AUTHORIZED_ROLE_INVENTORY_INCOMPLETE")
    validated = validate_contract(incident.contract)
    relation = validated.relation_by_role.get(role)
    if relation is None:
        return _unsupported("EVENT_ROLE_NOT_IN_CONTRACT")
    schema_table = next((row.sql(dialect="postgres") for row in _tree(incident.observed_sql).find_all(exp.Table) if row.name.lower() == table.lower()), table)
    keys = list(relation.event_key_columns)
    if not keys:
        return _unsupported("EVENT_KEY_COLUMNS_UNDECLARED")
    probe_sql = (
        f"SELECT {', '.join(keys)}, COUNT(*)::bigint AS multiplicity FROM {schema_table} "
        f"GROUP BY {', '.join(keys)} ORDER BY {', '.join(keys)}"
    )
    probe = _action(
        candidate, "CANDIDATE_LOCAL_PROBE", probe_sql,
        ("COMPLETE_AUTHORIZED_INVENTORY", "DECLARED_EVENT_KEYS"),
        ("READ_ONLY", "KEY_MULTIPLICITY", "COHORT_SCOPE"),
    )
    if family == "F01":
        locator = evidence.get("extra_row_locator")
        if evidence.get("removal_authorized") is not True or not isinstance(locator, Mapping) or not locator:
            return CompileResult("COMPILED", "INVENTORY_PROBE_ONLY_NO_REMOVAL_AUTHORITY", (probe,), True)
        conditions = []
        for column, value in sorted(locator.items()):
            conditions.append(exp.EQ(this=exp.column(str(column)), expression=exp.convert(value)).sql(dialect="postgres"))
        subquery = f"SELECT * FROM {schema_table} WHERE NOT ({' AND '.join(conditions)})"
        try:
            patched = _replace_table_with_subquery(incident.observed_sql, table, subquery)
        except ValueError as exc:
            return _unsupported(str(exc))
        action = _action(
            candidate, "CANDIDATE_LOCAL_INTERVENTION", patched,
            ("BOUND_EXTRA_ROW_LOCATOR", "REMOVAL_AUTHORIZED", "COMPLETE_KEY_MULTISET"),
            ("ALL_NON_LOCATOR_ROWS", "PROJECTION", "COHORT", "OTHER_RELATIONS"),
        )
        return CompileResult("COMPILED", "AUTHORIZED_EXCESS_ROW_QUERY_LOCAL_REMOVAL", (probe, action), True)
    if family == "F02":
        missing = evidence.get("missing_row")
        columns = evidence.get("row_columns")
        if evidence.get("insertion_authorized") is not True or not isinstance(missing, Mapping) or not isinstance(columns, list):
            return CompileResult("COMPILED", "INVENTORY_PROBE_ONLY_NO_INSERTION_AUTHORITY", (probe,), True)
        if set(map(str, columns)) != set(map(str, missing)):
            return _unsupported("MISSING_ROW_SCHEMA_MISMATCH")
        selected = ", ".join(exp.convert(missing[str(column)]).sql(dialect="postgres") + " AS " + str(column) for column in columns)
        subquery = f"SELECT * FROM {schema_table} UNION ALL SELECT {selected}"
        try:
            patched = _replace_table_with_subquery(incident.observed_sql, table, subquery)
        except ValueError as exc:
            return _unsupported(str(exc))
        action = _action(
            candidate, "CANDIDATE_LOCAL_INTERVENTION", patched,
            ("BOUND_MISSING_ROW_CONTENT", "INSERTION_AUTHORIZED", "COMPLETE_KEY_MULTISET"),
            ("ALL_OBSERVED_ROWS", "PROJECTION", "COHORT", "OTHER_RELATIONS"),
        )
        return CompileResult("COMPILED", "AUTHORIZED_MISSING_ROW_QUERY_LOCAL_INSERTION", (probe, action), True)
    return _unsupported("EVENT_FAMILY_UNSUPPORTED")


def compile_candidate_action(
    incident_value: PublicIncident | Mapping[str, Any], candidate: Mapping[str, Any]
) -> CompileResult:
    """Compile one candidate without accepting a fixture/reference repair."""

    incident = incident_value if isinstance(incident_value, PublicIncident) else validate_public_incident(incident_value)
    if not isinstance(candidate, Mapping) or not candidate.get("candidate_id"):
        return _unsupported("CANDIDATE_INVALID")
    family = str(candidate.get("family"))
    if family in {"F01", "F02"}:
        return _compile_event(incident, candidate)
    if family == "F03":
        return _compile_fanout(incident, candidate)
    if family == "F04":
        return _compile_filter(incident, candidate)
    if family == "F05":
        return _compile_grain(incident, candidate)
    return _unsupported("FAMILY_UNSUPPORTED")
