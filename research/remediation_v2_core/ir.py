"""Typed PostgreSQL operator and lineage IR.

This is an analysis IR, not a SQL rewriter.  It resolves physical relations,
CTE/subquery outputs, composite equi-join keys and declared bridge roles.  Any
unresolved edge remains explicit and blocks the relevant capability.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
from typing import Any, Iterable, Mapping

import sqlglot
from sqlglot import exp

from research.bcrv_v5.identity import canonical_sql_identity

from .contracts import RelationContract, ValidatedContract, validate_contract


@dataclass(frozen=True, order=True)
class ColumnOrigin:
    role: str
    column: str
    table: str
    path: tuple[str, ...] = ()


@dataclass(frozen=True)
class RelationNode:
    alias: str
    source_name: str
    source_type: str
    role: str | None
    kind: str | None
    key_columns: tuple[str, ...]
    scope_path: str


@dataclass(frozen=True)
class JoinOperator:
    path: str
    scope_path: str
    join_type: str
    right_alias: str
    key_pairs: tuple[tuple[ColumnOrigin, ColumnOrigin], ...]
    unresolved_predicates: tuple[str, ...]
    composite_key: bool
    touches_bridge: bool


@dataclass(frozen=True)
class OutputLineage:
    output_name: str
    expression_kind: str
    aggregate: str | None
    origins: tuple[ColumnOrigin, ...]
    scope_path: str


@dataclass(frozen=True)
class ScopeIR:
    path: str
    source_aliases: tuple[str, ...]
    output_lineage: tuple[OutputLineage, ...]
    group_origins: tuple[ColumnOrigin, ...]
    filter_origins: tuple[ColumnOrigin, ...]
    has_aggregate: bool
    has_window: bool


@dataclass(frozen=True)
class TypedQueryIR:
    sql_identity_sha256: str
    contract_id: str
    relations: tuple[RelationNode, ...]
    joins: tuple[JoinOperator, ...]
    scopes: tuple[ScopeIR, ...]
    metric_lineage: tuple[OutputLineage, ...]
    unknown_edges: tuple[str, ...]
    has_cte: bool
    has_subquery: bool
    has_recursive_cte: bool
    has_set_operation: bool
    has_window: bool
    statement_type: str
    contract_warnings: tuple[str, ...]
    contract_topology: tuple[tuple[str, int, int], ...]

    def public_dict(self) -> dict[str, Any]:
        return asdict(self)

    def graph(self) -> dict[str, Any]:
        """Return deterministic nodes/edges for explainability rendering."""

        nodes: dict[str, dict[str, str]] = {}
        edges: set[tuple[str, str, str]] = set()
        for relation in self.relations:
            node_id = f"relation:{relation.role or relation.source_name}"
            nodes[node_id] = {"id": node_id, "kind": relation.kind or relation.source_type, "label": relation.source_name}
        for join in self.joins:
            nodes[join.path] = {"id": join.path, "kind": "JOIN", "label": join.join_type}
            for left, right in join.key_pairs:
                for origin in (left, right):
                    edges.add((f"relation:{origin.role}", join.path, "JOIN_KEY"))
        for metric in self.metric_lineage:
            metric_id = f"metric:{metric.output_name}"
            nodes[metric_id] = {"id": metric_id, "kind": "METRIC", "label": metric.output_name}
            for origin in metric.origins:
                edges.add((f"relation:{origin.role}", metric_id, "LINEAGE"))
        return {
            "nodes": [nodes[key] for key in sorted(nodes)],
            "edges": [
                {"from": source, "to": target, "kind": kind}
                for source, target, kind in sorted(edges)
            ],
            "unknown_edges": list(self.unknown_edges),
        }

    def to_dot(self) -> str:
        graph = self.graph()
        lines = ["digraph typed_lineage {"]
        for node in graph["nodes"]:
            safe = node["label"].replace('"', '\\"')
            lines.append(f'  "{node["id"]}" [label="{safe}"];')
        for edge in graph["edges"]:
            lines.append(f'  "{edge["from"]}" -> "{edge["to"]}" [label="{edge["kind"]}"];')
        lines.append("}")
        return "\n".join(lines)


@dataclass
class _Source:
    alias: str
    source_name: str
    source_type: str
    relation: RelationContract | None
    outputs: dict[str, tuple[ColumnOrigin, ...]] | None


def _digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")).hexdigest()


def _scope_columns(node: exp.Expression, scope: exp.Select) -> Iterable[exp.Column]:
    for column in node.find_all(exp.Column):
        if column.find_ancestor(exp.Select) is scope:
            yield column


def _conjuncts(node: exp.Expression | None) -> list[exp.Expression]:
    if node is None:
        return []
    if isinstance(node, exp.And):
        return _conjuncts(node.left) + _conjuncts(node.right)
    return [node]


def _aggregate_name(expression: exp.Expression) -> str | None:
    values = [node.sql_name().upper() for node in expression.find_all(exp.AggFunc)]
    return values[0] if len(values) == 1 else "MULTIPLE" if values else None


def _source_from_expression(
    expression: exp.Expression,
    *,
    scope_path: str,
    contract: ValidatedContract,
    derived_outputs: Mapping[str, dict[str, tuple[ColumnOrigin, ...]]],
    analyze_subquery: Any,
    unknown: list[str],
) -> _Source | None:
    if isinstance(expression, exp.Table):
        alias = expression.alias_or_name.lower()
        name = expression.name
        if name.lower() in derived_outputs:
            return _Source(alias, name, "CTE", None, derived_outputs[name.lower()])
        relation = contract.relation_by_table.get(name.lower())
        if relation is None:
            unknown.append(f"UNRESOLVED_RELATION:{scope_path}:{name}")
            return _Source(alias, name, "UNRESOLVED", None, None)
        return _Source(alias, name, "PHYSICAL", relation, None)
    if isinstance(expression, exp.Subquery):
        alias = expression.alias_or_name.lower()
        select = expression.this if isinstance(expression.this, exp.Select) else expression.this.find(exp.Select)
        if select is None:
            unknown.append(f"UNRESOLVED_SUBQUERY:{scope_path}:{alias}")
            return _Source(alias, alias, "SUBQUERY", None, None)
        outputs = analyze_subquery(select, f"{scope_path}/subquery/{alias}")
        return _Source(alias, alias, "SUBQUERY", None, outputs)
    unknown.append(f"UNSUPPORTED_SOURCE:{scope_path}:{expression.key}")
    return None


def _resolve_column(
    column: exp.Column,
    sources: Mapping[str, _Source],
    *,
    scope_path: str,
    unknown: list[str],
) -> tuple[ColumnOrigin, ...]:
    qualifier = column.table.lower() if column.table else None
    candidates = [sources[qualifier]] if qualifier in sources else list(sources.values()) if qualifier is None else []
    resolved: list[ColumnOrigin] = []
    for source in candidates:
        if source.relation is not None:
            # An unqualified column is safe when the scope has one source.  In
            # a multi-source scope we only resolve it when the public contract
            # makes the column a key of exactly one relation; arbitrary data
            # columns would otherwise be guessed from names.
            if (
                qualifier is None
                and len(candidates) > 1
                and source.relation.key_columns
                and column.name not in source.relation.key_columns
            ):
                continue
            resolved.append(ColumnOrigin(source.relation.role, column.name, source.relation.table, (scope_path, source.alias)))
        elif source.outputs is not None and column.name.lower() in source.outputs:
            resolved.extend(source.outputs[column.name.lower()])
    unique = tuple(sorted(set(resolved)))
    if len(unique) == 1 or qualifier is not None and unique:
        return unique
    reason = "AMBIGUOUS_COLUMN" if len(unique) > 1 else "UNRESOLVED_COLUMN"
    unknown.append(f"{reason}:{scope_path}:{column.sql(dialect='postgres')}")
    return ()


def build_typed_ir(sql: str, contract_value: Mapping[str, Any]) -> TypedQueryIR:
    """Build a fail-closed typed IR for one PostgreSQL SELECT statement."""

    contract = validate_contract(contract_value)
    parsed = sqlglot.parse(sql, read="postgres")
    if len(parsed) != 1:
        raise ValueError("EXACTLY_ONE_POSTGRES_STATEMENT_REQUIRED")
    tree = parsed[0]
    statement_type = tree.key.upper()
    root = tree if isinstance(tree, exp.Select) else tree.find(exp.Select)
    if root is None:
        raise ValueError("SELECT_STATEMENT_REQUIRED")

    unknown: list[str] = []
    relation_nodes: list[RelationNode] = []
    joins: list[JoinOperator] = []
    scopes: list[ScopeIR] = []
    derived_outputs: dict[str, dict[str, tuple[ColumnOrigin, ...]]] = {}
    analyzed_scope_ids: set[int] = set()

    def analyze_scope(select: exp.Select, path: str) -> dict[str, tuple[ColumnOrigin, ...]]:
        existing = next((scope for scope in scopes if scope.path == path), None)
        if existing is not None:
            return {row.output_name.lower(): row.origins for row in existing.output_lineage}
        if id(select) in analyzed_scope_ids:
            unknown.append(f"RECURSIVE_OR_REUSED_SCOPE:{path}")
            return {}
        analyzed_scope_ids.add(id(select))
        sources: dict[str, _Source] = {}
        source_expressions: list[exp.Expression] = []
        from_clause = select.args.get("from_")
        if from_clause is not None and from_clause.this is not None:
            source_expressions.append(from_clause.this)
        source_expressions.extend(join.this for join in select.args.get("joins") or ())
        for expression in source_expressions:
            source = _source_from_expression(
                expression,
                scope_path=path,
                contract=contract,
                derived_outputs=derived_outputs,
                analyze_subquery=analyze_scope,
                unknown=unknown,
            )
            if source is None:
                continue
            sources[source.alias] = source
            relation_nodes.append(RelationNode(
                source.alias,
                source.source_name,
                source.source_type,
                source.relation.role if source.relation else None,
                source.relation.kind if source.relation else None,
                source.relation.key_columns if source.relation else (),
                path,
            ))

        output_rows: list[OutputLineage] = []
        for ordinal, expression in enumerate(select.expressions):
            output_name = str(expression.alias_or_name or f"column_{ordinal:03d}")
            origins: list[ColumnOrigin] = []
            for column in _scope_columns(expression, select):
                origins.extend(_resolve_column(column, sources, scope_path=path, unknown=unknown))
            output_rows.append(OutputLineage(
                output_name,
                expression.this.key.upper() if isinstance(expression, exp.Alias) else expression.key.upper(),
                _aggregate_name(expression),
                tuple(sorted(set(origins))),
                path,
            ))

        # SQL JOIN scope grows from left to right.  Resolving a USING column
        # against all relations in the SELECT (including later joins) creates
        # a false ambiguity and erases the actual operator identity.
        from_aliases: list[str] = []
        if from_clause is not None and from_clause.this is not None:
            from_aliases.append(from_clause.this.alias_or_name.lower())
        available_left_aliases = list(from_aliases)
        for ordinal, join in enumerate(select.args.get("joins") or ()):
            right_alias = join.this.alias_or_name.lower()
            pairs: list[tuple[ColumnOrigin, ColumnOrigin]] = []
            unresolved_predicates: list[str] = []
            on = join.args.get("on")
            for predicate in _conjuncts(on):
                if not isinstance(predicate, exp.EQ) or not isinstance(predicate.left, exp.Column) or not isinstance(predicate.right, exp.Column):
                    unresolved_predicates.append(predicate.sql(dialect="postgres"))
                    continue
                left = _resolve_column(predicate.left, sources, scope_path=path, unknown=unknown)
                right = _resolve_column(predicate.right, sources, scope_path=path, unknown=unknown)
                if not left or not right:
                    unresolved_predicates.append(predicate.sql(dialect="postgres"))
                    continue
                pairs.extend((one, two) for one in left for two in right if one != two)
            using = join.args.get("using") or ()
            for identifier in using:
                column_name = identifier.name
                right_source = sources.get(right_alias)
                right_rows: tuple[ColumnOrigin, ...] = ()
                if right_source is not None:
                    synthetic = exp.column(column_name, table=right_alias)
                    right_rows = _resolve_column(synthetic, sources, scope_path=path, unknown=unknown)
                left_candidates: list[ColumnOrigin] = []
                key_owner_aliases = [
                    alias for alias in available_left_aliases
                    if sources[alias].relation is not None
                    and column_name in sources[alias].relation.key_columns
                ]
                candidate_aliases = key_owner_aliases if len(key_owner_aliases) == 1 else available_left_aliases
                for alias in candidate_aliases:
                    source = sources[alias]
                    synthetic = exp.column(column_name, table=alias)
                    left_candidates.extend(_resolve_column(synthetic, sources, scope_path=path, unknown=unknown))
                if len(set(left_candidates)) == 1 and right_rows:
                    pairs.extend((next(iter(set(left_candidates))), row) for row in right_rows)
                else:
                    unresolved_predicates.append(f"USING({column_name})")
            unique_pairs = tuple(sorted(set(pairs)))
            touched_roles = {origin.role for pair in unique_pairs for origin in pair}
            touches_bridge = any(
                contract.relation_by_role.get(role) is not None
                and contract.relation_by_role[role].kind == "BRIDGE"
                for role in touched_roles
            )
            joins.append(JoinOperator(
                path=f"{path}/join/{ordinal:03d}",
                scope_path=path,
                join_type=str(join.args.get("side") or join.args.get("kind") or "INNER").upper(),
                right_alias=right_alias,
                key_pairs=unique_pairs,
                unresolved_predicates=tuple(unresolved_predicates),
                composite_key=len(unique_pairs) >= 2,
                touches_bridge=touches_bridge,
            ))
            available_left_aliases.append(right_alias)

        group = select.args.get("group")
        group_origins: list[ColumnOrigin] = []
        if group is not None:
            for column in _scope_columns(group, select):
                group_origins.extend(_resolve_column(column, sources, scope_path=path, unknown=unknown))
        where = select.args.get("where")
        filter_origins: list[ColumnOrigin] = []
        if where is not None:
            for column in _scope_columns(where, select):
                filter_origins.extend(_resolve_column(column, sources, scope_path=path, unknown=unknown))
        scope = ScopeIR(
            path=path,
            source_aliases=tuple(sorted(sources)),
            output_lineage=tuple(output_rows),
            group_origins=tuple(sorted(set(group_origins))),
            filter_origins=tuple(sorted(set(filter_origins))),
            has_aggregate=any(row.aggregate is not None for row in output_rows),
            has_window=any(column.find_ancestor(exp.Window) is not None for column in select.find_all(exp.Column)),
        )
        scopes.append(scope)
        return {row.output_name.lower(): row.origins for row in output_rows}

    with_clause = root.args.get("with_")
    has_recursive = bool(with_clause and with_clause.args.get("recursive"))
    if with_clause is not None:
        for ordinal, cte in enumerate(with_clause.expressions):
            cte_name = cte.alias.lower()
            select = cte.this if isinstance(cte.this, exp.Select) else cte.this.find(exp.Select)
            if select is None:
                unknown.append(f"UNSUPPORTED_CTE_BODY:{cte_name}")
                continue
            derived_outputs[cte_name] = analyze_scope(select, f"query/cte/{ordinal:03d}:{cte_name}")
    root_outputs = analyze_scope(root, "query/root")

    metric_ids = {row.metric_id.lower() for row in contract.metrics}
    if not metric_ids:
        raw_metrics = contract_value.get("target_metrics", ())
        metric_ids.update(str(value).lower() for value in raw_metrics)
        raw_protected = contract_value.get("protected_metrics", ())
        metric_ids.update(str(value).lower() for value in raw_protected)
    root_scope = next(row for row in scopes if row.path == "query/root")
    metric_lineage = tuple(row for row in root_scope.output_lineage if row.output_name.lower() in metric_ids)
    for metric in metric_lineage:
        declared = next((row for row in contract.metrics if row.metric_id.lower() == metric.output_name.lower()), None)
        if declared and declared.source_roles:
            actual = {origin.role for origin in metric.origins}
            if actual != set(declared.source_roles):
                unknown.append(f"METRIC_LINEAGE_CONTRACT_MISMATCH:{metric.output_name}")

    return TypedQueryIR(
        sql_identity_sha256=canonical_sql_identity(sql, contract_value),
        contract_id=contract.contract_id,
        relations=tuple(relation_nodes),
        joins=tuple(joins),
        scopes=tuple(scopes),
        metric_lineage=metric_lineage,
        unknown_edges=tuple(sorted(set(unknown))),
        has_cte=with_clause is not None,
        has_subquery=any(True for _ in tree.find_all(exp.Subquery)),
        has_recursive_cte=has_recursive,
        has_set_operation=any(isinstance(node, (exp.Union, exp.Intersect, exp.Except)) for node in tree.walk()),
        has_window=any(True for _ in tree.find_all(exp.Window)),
        statement_type=statement_type,
        contract_warnings=contract.warnings,
        contract_topology=tuple(sorted(
            (
                row.kind or "UNKNOWN",
                len(row.key_columns),
                len(row.parent_key_columns),
            )
            for row in contract.relations
        )),
    )


def structural_fingerprint(ir: TypedQueryIR) -> str:
    """Alias/schema/literal-independent observable topology fingerprint."""

    document = {
        # Public contract topology is included independently of the parsed SQL
        # scope tree.  A projection wrapper or nested WITH must not collapse a
        # parent/child/bridge/fact graph into the same dependency component as
        # a simpler two-child topology.
        "contract_topology": list(ir.contract_topology),
        "relations": sorted(((row.kind or "UNDECLARED"), len(row.key_columns), row.source_type) for row in ir.relations),
        "joins": sorted((row.join_type, len(row.key_pairs), row.composite_key, row.touches_bridge) for row in ir.joins),
        "scopes": sorted((row.has_aggregate, row.has_window, len(row.source_aliases), len(row.group_origins)) for row in ir.scopes),
        "metrics": sorted(((row.aggregate or "NONE"), len(row.origins), sorted((origin.role or "UNDECLARED") for origin in row.origins)) for row in ir.metric_lineage),
        "shape": (ir.has_cte, ir.has_subquery, ir.has_window, ir.has_set_operation),
    }
    return _digest(document)
