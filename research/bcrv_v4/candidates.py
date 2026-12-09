"""Observable candidate generation without incident-specific answers."""
from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import asdict, dataclass
from typing import Any

import sqlglot
from sqlglot import exp

from .event_evidence import evaluate_event_evidence


@dataclass(frozen=True)
class CandidateV4:
    candidate_id: str
    mechanism: str
    operator_paths: tuple[str, ...]
    relation_roles: tuple[str, ...]
    resolved_objects: tuple[str, ...]
    structural_artifact_sha256: str
    patch_plan_id: str | None
    technical_score: int
    business_score: int
    reasons: tuple[str, ...]

    def public_dict(self) -> dict[str, Any]:
        return asdict(self)


def _relations(contract: dict[str, Any]) -> list[dict[str, Any]]:
    rows = contract.get("relations")
    if not isinstance(rows, list):
        return []
    return [row for row in rows if isinstance(row, dict) and row.get("role") and row.get("table")]


def _canonical_sql(sql: str, contract: dict[str, Any]) -> str:
    tree = copy.deepcopy(sqlglot.parse_one(sql, read="postgres"))
    role_by_table = {str(row["table"]).lower(): str(row["role"]).lower() for row in _relations(contract)}
    alias_to_role: dict[str, str] = {}
    for table in tree.find_all(exp.Table):
        role = role_by_table.get(table.name.lower())
        if role is None:
            continue
        alias_to_role[table.alias_or_name.lower()] = role
        table.set("this", exp.to_identifier(f"relation_{role}"))
        table.set("db", exp.to_identifier("logical_schema"))
        table.set("catalog", None)
        table.set("alias", exp.TableAlias(this=exp.to_identifier(f"alias_{role}")))
    for column in tree.find_all(exp.Column):
        if column.table and column.table.lower() in alias_to_role:
            column.set("table", exp.to_identifier(f"alias_{alias_to_role[column.table.lower()]}"))
    return tree.sql(dialect="postgres", normalize=True, pretty=False)


def structural_artifact_sha256(sql: str, contract: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical_sql(sql, contract).encode()).hexdigest()


def _candidate_id(artifact: str, mechanism: str, paths: tuple[str, ...]) -> str:
    payload = f"{artifact}|{mechanism}|{'|'.join(paths)}"
    return "C4-" + hashlib.sha256(payload.encode()).hexdigest()[:20].upper()


def _status_filter_matches(tree: exp.Expression, contract: dict[str, Any], parent_alias: str) -> bool | None:
    status_column = contract.get("status_column")
    status_value = contract.get("eligible_status")
    where = tree.args.get("where")
    if where is None or not status_column or status_value is None:
        return None
    equality = where.this
    if not isinstance(equality, exp.EQ):
        return None
    left, right = equality.left, equality.right
    if not isinstance(left, exp.Column) or left.name != status_column:
        return None
    if left.table and left.table != parent_alias:
        return None
    if not isinstance(right, exp.Literal) or not right.is_string:
        return None
    return right.this == str(status_value)


def _group_matches(tree: exp.Expression, contract: dict[str, Any], parent_alias: str) -> bool | None:
    group = tree.args.get("group")
    date_column = contract.get("cohort_date_column")
    if group is None or not date_column or len(group.expressions) != 1:
        return None
    actual = group.expressions[0].sql(dialect="postgres", normalize=True)
    expected = sqlglot.parse_one(
        f"SELECT 1 GROUP BY to_char({parent_alias}.{date_column},'YYYY-MM')", read="postgres"
    ).args["group"].expressions[0].sql(dialect="postgres", normalize=True)
    return actual == expected


def supported_f03_shape(tree: exp.Expression, contract: dict[str, Any]) -> tuple[bool, tuple[str, ...]]:
    """Validate the exact, intentionally narrow F03 grammar supported by v4."""

    reasons: list[str] = []
    if not isinstance(tree, exp.Select) or tree.args.get("with_"):
        return False, ("UNSUPPORTED_QUERY_ROOT",)
    if any(tree.args.get(key) is not None for key in ("having", "qualify", "limit", "offset")):
        reasons.append("UNSUPPORTED_QUERY_CLAUSE")
    relations = _relations(contract)
    role_by_table = {str(row["table"]).lower(): str(row["role"]) for row in relations}
    by_role = {str(row["role"]): row for row in relations}
    parents = [role for role, row in by_role.items() if row.get("kind") == "PARENT"]
    children = [role for role, row in by_role.items() if row.get("kind") == "CHILD"]
    tables = list(tree.find_all(exp.Table))
    resolved = [(role_by_table.get(row.name.lower()), row.alias_or_name) for row in tables]
    counts = {role: sum(1 for value, _ in resolved if value == role) for role in by_role}
    if len(parents) != 1 or len(children) != 2 or any(counts.get(role) != 1 for role in by_role):
        reasons.append("RELATION_TOPOLOGY_MISMATCH")
        return False, tuple(reasons)
    parent = parents[0]
    aliases = {role: alias for role, alias in resolved if role}
    joins = list(tree.args.get("joins") or ())
    if len(joins) != 2:
        reasons.append("JOIN_COUNT_MISMATCH")
    for join in joins:
        if not isinstance(join.this, exp.Table):
            reasons.append("NON_TABLE_JOIN")
            continue
        role = role_by_table.get(join.this.name.lower())
        if role not in children or (join.args.get("side") or "").upper() != "LEFT":
            reasons.append("JOIN_KIND_OR_OBJECT_MISMATCH")
            continue
        on = join.args.get("on")
        expected_pairs = {
            (aliases[role], str(by_role[role]["parent_key"]), aliases[parent], str(by_role[parent]["parent_key"])),
            (aliases[parent], str(by_role[parent]["parent_key"]), aliases[role], str(by_role[role]["parent_key"])),
        }
        if not isinstance(on, exp.EQ) or not isinstance(on.left, exp.Column) or not isinstance(on.right, exp.Column):
            reasons.append("JOIN_PREDICATE_MISMATCH")
        elif (on.left.table, on.left.name, on.right.table, on.right.name) not in expected_pairs:
            reasons.append("JOIN_PREDICATE_MISMATCH")
    if _status_filter_matches(tree, contract, aliases[parent]) is not True:
        reasons.append("FILTER_NOT_EXACT_CONTRACT")
    if _group_matches(tree, contract, aliases[parent]) is not True:
        reasons.append("GRAIN_NOT_EXACT_CONTRACT")
    expected_aliases = ("cohort", *tuple(contract.get("metrics", ())))
    actual_aliases = tuple(row.alias_or_name for row in tree.expressions)
    if actual_aliases != expected_aliases or len(set(actual_aliases)) != len(actual_aliases):
        reasons.append("PROJECTION_SCHEMA_MISMATCH")
    for role in children:
        declared = set(by_role[role].get("metrics", {}))
        for metric in declared:
            projection = next((row for row in tree.expressions if row.alias_or_name == metric), None)
            if projection is None:
                reasons.append("DECLARED_METRIC_MISSING")
                continue
            column_roles = {
                next((r for r, alias in aliases.items() if alias == column.table), None)
                for column in projection.find_all(exp.Column) if column.table
            }
            if column_roles != {role}:
                reasons.append("METRIC_LINEAGE_MISMATCH")
    return not reasons, tuple(dict.fromkeys(reasons))


def derive_candidates(
    public_incident: dict[str, Any], *, event_integrity: dict[str, Any] | None = None,
) -> list[CandidateV4]:
    sql = public_incident["observed_sql"]
    contract = public_incident["contract"]
    tree = sqlglot.parse_one(sql, read="postgres")
    artifact = structural_artifact_sha256(sql, contract)
    relations = _relations(contract)
    role_by_table = {str(row["table"]).lower(): str(row["role"]) for row in relations}
    relation_by_role = {str(row["role"]): row for row in relations}
    parent_roles = [role for role, row in relation_by_role.items() if row.get("kind") == "PARENT"]
    parent_role = parent_roles[0] if len(parent_roles) == 1 else None
    parent_alias = ""
    parent_objects = (str(relation_by_role[parent_role]["table"]),) if parent_role else ()
    table_alias_to_role: dict[str, str] = {}
    for table in tree.find_all(exp.Table):
        role = role_by_table.get(table.name.lower())
        if role:
            table_alias_to_role[table.alias_or_name] = role
            if role == parent_role:
                parent_alias = table.alias_or_name

    join_rows: list[tuple[str, str, str, str]] = []
    where_paths: list[str] = []
    group_paths: list[str] = []
    for ordinal, node in enumerate(tree.walk()):
        if isinstance(node, exp.Join) and isinstance(node.this, exp.Table):
            alias = node.this.alias_or_name
            role = table_alias_to_role.get(alias, "UNRESOLVED")
            join_rows.append((f"ast/{ordinal:04d}/join/{role}", role, alias, node.this.name))
        elif isinstance(node, exp.Where):
            where_paths.append(f"ast/{ordinal:04d}/where")
        elif isinstance(node, exp.Group):
            group_paths.append(f"ast/{ordinal:04d}/group")

    aggregate_roles: set[str] = set()
    for aggregate in (*tree.find_all(exp.Sum), *tree.find_all(exp.Count)):
        for column in aggregate.find_all(exp.Column):
            role = table_alias_to_role.get(column.table)
            if role:
                aggregate_roles.add(role)

    result: list[CandidateV4] = []
    for path, role, alias, table_name in join_rows:
        result.append(CandidateV4(
            _candidate_id(artifact, "SINGLE_JOIN_CARDINALITY", (path,)),
            "SINGLE_JOIN_CARDINALITY", (path,), (role,), (table_name,), artifact,
            None, 70, 65, ("OBSERVED_JOIN", f"RESOLVED_ROLE:{role}"),
        ))

    child_roles = tuple(
        str(row["role"]) for row in relations
        if row.get("kind") == "CHILD" and row.get("cardinality_to_parent") == "MANY_TO_ONE"
    )
    joined_child_roles = {role for _, role, _, _ in join_rows if role in child_roles}
    f03_supported, _ = supported_f03_shape(tree, contract)
    if len(child_roles) == 2 and set(child_roles).issubset(joined_child_roles) and set(child_roles).issubset(aggregate_roles):
        paths = tuple(path for path, role, _, _ in join_rows if role in child_roles)
        objects = tuple(table for _, role, _, table in join_rows if role in child_roles)
        reasons = (
            ("CHECKED_EXACT_SUPPORTED_F03_GRAMMAR", "CHECKED_MULTIPLE_DECLARED_ONE_TO_MANY_CHILDREN",
             "CHECKED_ADDITIVE_AGGREGATES_FROM_EACH_CHILD", "COMPOSITE_INTERVENTION_REQUIRED")
            if f03_supported else
            ("TECHNICAL_MULTI_CHILD_AGGREGATE", "PATCH_SCOPE_NOT_VALIDATED")
        )
        result.append(CandidateV4(
            _candidate_id(artifact, "JOIN_INTERACTION_FANOUT", paths),
            "JOIN_INTERACTION_FANOUT", paths, child_roles, objects, artifact,
            "PATCH4-O-JOIN-PREAGG" if f03_supported else None, 95, 115 if f03_supported else 55,
            reasons,
        ))

    filter_match = _status_filter_matches(tree, contract, parent_alias)
    for path in where_paths:
        if filter_match is True:
            reasons, technical, business = (("CHECKED_FILTER_MATCHES_CONTRACT",), 80, 30)
        elif filter_match is False:
            reasons, technical, business = (("CHECKED_FILTER_CONTRACT_MISMATCH",), 80, 120)
        else:
            reasons, technical, business = (("FILTER_CONTRACT_UNCHECKED",), 80, 45)
        result.append(CandidateV4(
            _candidate_id(artifact, "FILTER_MISMATCH", (path,)), "FILTER_MISMATCH",
            (path,), (parent_role or "UNRESOLVED",), parent_objects, artifact, None,
            technical, business, reasons,
        ))

    group_match = _group_matches(tree, contract, parent_alias)
    for path in group_paths:
        if group_match is True:
            reasons, technical, business = (("CHECKED_GROUP_MATCHES_DECLARED_GRAIN",), 75, 35)
        elif group_match is False:
            reasons, technical, business = (("CHECKED_GROUP_CONTRACT_MISMATCH",), 75, 105)
        else:
            reasons, technical, business = (("GROUP_CONTRACT_UNCHECKED",), 75, 50)
        result.append(CandidateV4(
            _candidate_id(artifact, "GRAIN_MISMATCH", (path,)), "GRAIN_MISMATCH",
            (path,), (parent_role or "UNRESOLVED",), parent_objects, artifact, None,
            technical, business, reasons,
        ))
    if event_integrity is None:
        event_integrity = evaluate_event_evidence(public_incident)
    if event_integrity["status"] == "EVENT_INTEGRITY_DISCREPANCY":
        mechanism = event_integrity["supported_mechanism"]
        event_keys = event_integrity["missing_events"] or event_integrity["extra_events"]
        event_role = (event_keys[0].get("role") if event_keys and isinstance(event_keys[0], dict) else None)
        if event_role is None:
            event_role = next(iter(event_integrity.get("affected_roles", ())), "UNRESOLVED")
        event_relation = relation_by_role.get(event_role, {})
        paths = tuple(
            "event_manifest/{}/{}".format(
                str(event_role).lower(),
                hashlib.sha256(json.dumps({
                    "cohort": row.get("cohort") if isinstance(row, dict) else None,
                    "key": row.get("key") if isinstance(row, dict) else row,
                }, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:16],
            )
            for row in event_keys
        )
        result.append(CandidateV4(
            _candidate_id(artifact, mechanism, paths), mechanism, paths,
            (str(event_role),), (str(event_relation.get("table", "UNRESOLVED")),), artifact, None,
            125, 130,
            ("AUTHORIZED_COMPLETE_EVENT_MANIFEST_DELTA", "NO_SOURCE_WRITE_OR_ROW_RECONSTRUCTION_AUTHORIZED"),
        ))

    for mechanism, score, reason in (
        ("DATA_DUPLICATE_OR_EXTRA", 58, "NO_AUTHORIZED_SOURCE_INTEGRITY_PROOF"),
        ("DATA_MISSING", 57, "NO_AUTHORIZED_COMPLETENESS_PROOF"),
    ):
        paths = ("relational/authorized_snapshot",)
        result.append(CandidateV4(
            _candidate_id(artifact, mechanism, paths), mechanism, paths,
            tuple(str(row["role"]) for row in relations),
            tuple(str(row["table"]) for row in relations), artifact, None,
            score, score, (reason, "PLAUSIBLE_DATA_ALTERNATIVE_UNTESTED"),
        ))
    return sorted(result, key=lambda row: (-row.business_score, row.operator_paths, row.mechanism))


def technical_ranking(candidates: list[CandidateV4]) -> list[CandidateV4]:
    return sorted(candidates, key=lambda row: (-row.technical_score, row.operator_paths, row.mechanism))
