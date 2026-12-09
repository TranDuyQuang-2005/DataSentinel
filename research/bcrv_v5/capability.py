"""Typed capability mapping and public-input hypothesis generation for F01-F05.

This module diagnoses only what can be justified from a public SQL artifact,
public business contract and explicitly authorised observation capabilities.
It never reads a generator, evaluator, case ID or private answer.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import Enum
import hashlib
from typing import Any, Mapping

import sqlglot
from sqlglot import exp

from .identity import canonical_sql_identity


class FaultFamily(str, Enum):
    F01_DUPLICATE_EVENTS = "F01_DUPLICATE_EVENTS"
    F02_MISSING_EVENTS = "F02_MISSING_EVENTS"
    F03_JOIN_FANOUT = "F03_JOIN_FANOUT"
    F04_FILTER = "F04_FILTER"
    F05_GRAIN_AGGREGATION = "F05_GRAIN_AGGREGATION"


@dataclass(frozen=True)
class FamilyCapability:
    family: FaultFamily
    status: str
    detection_supported: bool
    diagnosis_supported: bool
    intervention_supported: bool
    reason_codes: tuple[str, ...]

    def public_dict(self) -> dict[str, Any]:
        value = asdict(self)
        value["family"] = self.family.value
        return value


@dataclass(frozen=True)
class DiagnosisHypothesis:
    candidate_id: str
    family: FaultFamily
    mechanism: str
    operator_paths: tuple[str, ...]
    relation_roles: tuple[str, ...]
    resolved_objects: tuple[str, ...]
    status: str
    repair_authorized: bool
    reason_codes: tuple[str, ...]

    def public_dict(self) -> dict[str, Any]:
        value = asdict(self)
        value["family"] = self.family.value
        return value


@dataclass(frozen=True)
class CapabilityReport:
    status: str
    artifact_identity_sha256: str | None
    ast_features: Mapping[str, Any]
    families: tuple[FamilyCapability, ...]
    hypotheses: tuple[DiagnosisHypothesis, ...]
    abstention_reasons: tuple[str, ...]

    def public_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "artifact_identity_sha256": self.artifact_identity_sha256,
            "ast_features": dict(self.ast_features),
            "families": [row.public_dict() for row in self.families],
            "hypotheses": [row.public_dict() for row in self.hypotheses],
            "abstention_reasons": list(self.abstention_reasons),
        }


SAFE_FUNCTIONS = frozenset({
    "AND", "AVG", "CAST", "COALESCE", "COUNT", "DATE_TRUNC", "MAX", "MIN", "OR", "SUM",
    "TIME_TO_STR", "TO_CHAR",
})
VOLATILE_OR_SIDE_EFFECTING = frozenset({
    "CLOCK_TIMESTAMP", "CURRENT_TIMESTAMP", "GEN_RANDOM_UUID", "NEXTVAL", "NOW",
    "PG_ADVISORY_LOCK", "RAND", "RANDOM", "SET_CONFIG", "TXID_CURRENT", "UUID_GENERATE_V4",
})


def _relations(contract: Mapping[str, Any]) -> tuple[dict[str, Mapping[str, Any]], dict[str, str]]:
    rows = contract.get("relations", [])
    if not isinstance(rows, list):
        return {}, {}
    by_role: dict[str, Mapping[str, Any]] = {}
    role_by_table: dict[str, str] = {}
    for row in rows:
        if not isinstance(row, Mapping) or not row.get("role") or not row.get("table"):
            continue
        role = str(row["role"])
        by_role[role] = row
        role_by_table[str(row["table"]).lower()] = role
    return by_role, role_by_table


def _operator_path(kind: str, ordinal: int) -> str:
    return f"query/{kind}/{ordinal:03d}"


def _candidate_id(artifact: str, family: FaultFamily, mechanism: str, paths: tuple[str, ...]) -> str:
    payload = "|".join((artifact, family.value, mechanism, *paths)).encode("utf-8")
    return "C5-" + hashlib.sha256(payload).hexdigest()[:24].upper()


def _family(
    family: FaultFamily,
    status: str,
    detection: bool,
    diagnosis: bool,
    intervention: bool,
    *reasons: str,
) -> FamilyCapability:
    return FamilyCapability(family, status, detection, diagnosis, intervention, tuple(dict.fromkeys(reasons)))


def _conjuncts(expression: exp.Expression | None) -> list[exp.Expression]:
    if expression is None:
        return []
    if isinstance(expression, exp.And):
        return _conjuncts(expression.left) + _conjuncts(expression.right)
    return [expression]


def _literal_eq(node: exp.Expression, *, column: str, qualifier: str, literal: str) -> bool:
    if not isinstance(node, exp.EQ):
        return False
    pairs = ((node.left, node.right), (node.right, node.left))
    for left, right in pairs:
        if (
            isinstance(left, exp.Column)
            and left.name.lower() == column.lower()
            and (not left.table or left.table.lower() == qualifier.lower())
            and isinstance(right, exp.Literal)
            and right.is_string
            and str(right.this) == literal
        ):
            return True
    return False


def _functions(tree: exp.Expression) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    all_functions: set[str] = set()
    volatile: set[str] = set()
    unsupported: set[str] = set()
    for node in tree.find_all(exp.Func):
        name = node.sql_name().upper()
        all_functions.add(name)
        if name in VOLATILE_OR_SIDE_EFFECTING:
            volatile.add(name)
        elif name not in SAFE_FUNCTIONS:
            unsupported.add(name)
    return tuple(sorted(all_functions)), tuple(sorted(volatile)), tuple(sorted(unsupported))


def _event_capability(
    artifact: str,
    family: FaultFamily,
    evidence: Mapping[str, Any] | None,
    relations: Mapping[str, Mapping[str, Any]],
) -> tuple[FamilyCapability, list[DiagnosisHypothesis]]:
    has_event_keys = bool(relations) and all(row.get("event_key_columns") for row in relations.values())
    evidence = evidence or {}
    bound = all(evidence.get(key) is True for key in (
        "authorized", "ledger_available", "observed_inventory_available", "complete",
        "provenance_bound", "snapshot_bound",
    ))
    count_key = "duplicate_count" if family is FaultFamily.F01_DUPLICATE_EVENTS else "missing_count"
    mechanism = "DUPLICATE_EVENT_KEY_MULTIPLICITY" if family is FaultFamily.F01_DUPLICATE_EVENTS else "MISSING_EXPECTED_EVENT_KEY"
    if not has_event_keys:
        return _family(family, "ABSTAIN_UNSUPPORTED", False, False, False, "EVENT_KEYS_NOT_DECLARED"), []
    if not bound:
        return _family(
            family, "DIAGNOSED_UNVERIFIED", True, False, False,
            "AUTHORIZED_COMPLETE_BOUND_LEDGER_REQUIRED",
        ), []
    count = evidence.get(count_key, 0)
    if not isinstance(count, int) or count < 0:
        return _family(family, "ABSTAIN_UNSUPPORTED", False, False, False, "INVALID_EVENT_EVIDENCE_COUNT"), []
    capability = _family(
        family,
        "SUPPORTED_DIAGNOSIS" if count else "SUPPORTED_CLEAN_CONTROL",
        True,
        bool(count),
        False,
        "AUTHORIZED_LEDGER_AND_ACTUAL_INVENTORY_BOUND",
        "SOURCE_REPAIR_NOT_AUTHORIZED",
    )
    if not count:
        return capability, []
    roles = tuple(sorted(relations))
    objects = tuple(str(relations[role]["table"]) for role in roles)
    paths = ("event_inventory/authorized_keys",)
    return capability, [DiagnosisHypothesis(
        _candidate_id(artifact, family, mechanism, paths), family, mechanism, paths,
        roles, objects, "DIAGNOSED_UNVERIFIED", False,
        ("EVENT_KEY_DELTA_OBSERVED", "NO_VALUE_OR_END_TO_END_ORIGIN_CLAIM"),
    )]


def analyze_capabilities(
    sql: str,
    contract: Mapping[str, Any],
    *,
    event_evidence: Mapping[str, Any] | None = None,
) -> CapabilityReport:
    """Inspect one public SQL/contract pair and derive typed hypotheses.

    ``event_evidence`` is a capability summary from an authorised broker lane,
    not a caller-supplied gold label.  The function never infers missing values
    or authorises a source repair.
    """

    try:
        tree = sqlglot.parse_one(sql, read="postgres")
        artifact = canonical_sql_identity(sql, contract)
    except Exception:
        families = tuple(
            _family(family, "ABSTAIN_UNSUPPORTED", False, False, False, "POSTGRES_PARSE_FAILED")
            for family in FaultFamily
        )
        return CapabilityReport("ABSTAIN", None, {"parse_ok": False}, families, (), ("POSTGRES_PARSE_FAILED",))

    relations, role_by_table = _relations(contract)
    alias_to_role: dict[str, str] = {}
    table_objects: dict[str, str] = {}
    unresolved_tables: list[str] = []
    for table in tree.find_all(exp.Table):
        role = role_by_table.get(table.name.lower())
        if role is None:
            unresolved_tables.append(table.name)
        else:
            alias_to_role[table.alias_or_name.lower()] = role
            table_objects[table.alias_or_name.lower()] = str(relations[role]["table"])

    joins = list(tree.find_all(exp.Join))
    groups = list(tree.find_all(exp.Group))
    wheres = list(tree.find_all(exp.Where))
    functions, volatile, unsupported = _functions(tree)
    output_aliases = {str(row.alias_or_name).lower() for row in tree.expressions if row.alias_or_name}
    unqualified = sorted({
        column.name for column in tree.find_all(exp.Column)
        if not column.table and len(relations) > 1 and column.name.lower() not in output_aliases
    })
    ast_features: dict[str, Any] = {
        "parse_ok": True,
        "query_root": tree.key,
        "relation_count": len(list(tree.find_all(exp.Table))),
        "resolved_relation_roles": sorted(set(alias_to_role.values())),
        "unresolved_tables": sorted(set(unresolved_tables)),
        "join_count": len(joins),
        "join_sides": [str(join.args.get("side") or "INNER").upper() for join in joins],
        "group_count": len(groups),
        "predicate_count": sum(len(_conjuncts(where.this)) for where in wheres),
        "functions": list(functions),
        "volatile_functions": list(volatile),
        "unsupported_functions": list(unsupported),
        "has_cte": any(True for _ in tree.find_all(exp.CTE)),
        "has_subquery": any(True for _ in tree.find_all(exp.Subquery)),
        "unqualified_columns_in_multirelation_query": unqualified,
    }

    global_abstain: list[str] = []
    if volatile:
        global_abstain.append("VOLATILE_OR_SIDE_EFFECTING_FUNCTION")
    if unsupported:
        global_abstain.append("FUNCTION_OUTSIDE_ALLOWLIST")
    if unresolved_tables:
        global_abstain.append("UNRESOLVED_RELATION")
    if unqualified:
        global_abstain.append("UNQUALIFIED_COLUMN_AMBIGUITY")

    families: list[FamilyCapability] = []
    hypotheses: list[DiagnosisHypothesis] = []
    for family in (FaultFamily.F01_DUPLICATE_EVENTS, FaultFamily.F02_MISSING_EVENTS):
        capability, rows = _event_capability(artifact, family, event_evidence, relations)
        families.append(capability)
        hypotheses.extend(rows)

    # F03: diagnose the composite only when at least two distinct declared
    # child roles are joined and supply aggregate inputs.
    join_roles: list[str] = []
    join_paths: list[str] = []
    for ordinal, join in enumerate(joins):
        if isinstance(join.this, exp.Table):
            role = alias_to_role.get(join.this.alias_or_name.lower())
            if role:
                join_roles.append(role)
                join_paths.append(_operator_path("join", ordinal))
    aggregate_roles: set[str] = set()
    for aggregate in tree.find_all(exp.AggFunc):
        for column in aggregate.find_all(exp.Column):
            role = alias_to_role.get(column.table.lower()) if column.table else None
            if role:
                aggregate_roles.add(role)
    child_roles = {
        role for role, row in relations.items()
        if str(row.get("kind", "")).upper() == "CHILD"
    }
    involved_children = tuple(sorted(set(join_roles) & child_roles & aggregate_roles))
    if len(involved_children) >= 2 and not global_abstain:
        f03 = _family(
            FaultFamily.F03_JOIN_FANOUT, "SUPPORTED_DIAGNOSIS", True, True, False,
            "MULTIPLE_DECLARED_CHILD_AGGREGATES", "SAFE_REPAIR_REQUIRES_SEPARATE_OPERATOR_PROOF",
        )
        paths = tuple(path for path, role in zip(join_paths, join_roles) if role in involved_children)
        objects = tuple(str(relations[role]["table"]) for role in involved_children)
        hypotheses.append(DiagnosisHypothesis(
            _candidate_id(artifact, FaultFamily.F03_JOIN_FANOUT, "JOIN_INTERACTION_FANOUT", paths),
            FaultFamily.F03_JOIN_FANOUT, "JOIN_INTERACTION_FANOUT", paths,
            involved_children, objects, "DIAGNOSED_UNVERIFIED", False,
            ("COMPOSITE_OPERATOR_LOCALIZED", "NO_ASSERTION_THAT_ALL_JOINS_ARE_FAULTY"),
        ))
    elif joins:
        f03 = _family(
            FaultFamily.F03_JOIN_FANOUT, "DIAGNOSED_UNVERIFIED", True, False, False,
            *(tuple(global_abstain) or ("COMPOSITE_CHILD_AGGREGATE_PRECONDITION_NOT_PROVEN",)),
        )
    else:
        f03 = _family(FaultFamily.F03_JOIN_FANOUT, "SUPPORTED_CLEAN_CONTROL", True, False, False, "NO_JOIN_OPERATOR")
    families.append(f03)

    # F04: compare the public contract's parent status scope with the SQL
    # predicate.  Other business predicates remain visible but unmodified.
    parents = [role for role, row in relations.items() if str(row.get("kind", "")).upper() == "PARENT"]
    status_column = contract.get("status_column")
    eligible_status = contract.get("eligible_status")
    where_nodes = _conjuncts(wheres[0].this) if len(wheres) == 1 else []
    if len(parents) == 1 and status_column and eligible_status is not None and len(wheres) == 1:
        parent_aliases = [alias for alias, role in alias_to_role.items() if role == parents[0]]
        matches = bool(parent_aliases) and any(
            _literal_eq(node, column=str(status_column), qualifier=parent_aliases[0], literal=str(eligible_status))
            for node in where_nodes
        )
        status_predicates = [
            node for node in where_nodes
            if any(isinstance(column, exp.Column) and column.name.lower() == str(status_column).lower()
                   for column in node.find_all(exp.Column))
        ]
        if matches and not global_abstain:
            f04 = _family(FaultFamily.F04_FILTER, "SUPPORTED_CLEAN_CONTROL", True, False, False, "CONTRACT_SCOPE_PREDICATE_PRESENT")
        elif status_predicates and not global_abstain:
            f04 = _family(FaultFamily.F04_FILTER, "SUPPORTED_DIAGNOSIS", True, True, False, "CONTRACT_SCOPE_PREDICATE_MISMATCH")
            paths = (_operator_path("where", 0),)
            hypotheses.append(DiagnosisHypothesis(
                _candidate_id(artifact, FaultFamily.F04_FILTER, "FILTER_SCOPE_MISMATCH", paths),
                FaultFamily.F04_FILTER, "FILTER_SCOPE_MISMATCH", paths, (parents[0],),
                (str(relations[parents[0]]["table"]),), "DIAGNOSED_UNVERIFIED", False,
                ("EXACT_PARENT_STATUS_OPERATOR_LOCALIZED", "UNRELATED_FILTERS_PRESERVED"),
            ))
        else:
            f04 = _family(
                FaultFamily.F04_FILTER, "DIAGNOSED_UNVERIFIED", True, False, False,
                *(tuple(global_abstain) or ("REQUIRED_SCOPE_PREDICATE_NOT_SAFELY_LOCALIZED",)),
            )
    else:
        f04 = _family(FaultFamily.F04_FILTER, "ABSTAIN_UNSUPPORTED", False, False, False, "FILTER_CONTRACT_INCOMPLETE_OR_QUERY_COMPLEX")
    families.append(f04)

    # F05: map declared cohort grain.  Exact expression identity is used only
    # for this public contract comparison; no rewrite is produced here.
    expected_grain: exp.Expression | None = None
    if len(parents) == 1:
        parent_aliases = [alias for alias, role in alias_to_role.items() if role == parents[0]]
        if parent_aliases and contract.get("cohort_date_column"):
            period = str(contract.get("cohort_period", "MONTH")).upper()
            format_value = {"MONTH": "YYYY-MM", "YEAR": "YYYY"}.get(period)
            if format_value:
                expected_grain = sqlglot.parse_one(
                    f"SELECT 1 GROUP BY to_char({parent_aliases[0]}.{contract['cohort_date_column']},'{format_value}')",
                    read="postgres",
                ).args["group"].expressions[0]
    actual_group = groups[0].expressions if len(groups) == 1 else []
    exact_grain = bool(expected_grain is not None and len(actual_group) == 1 and actual_group[0] == expected_grain)
    if exact_grain and not global_abstain:
        f05 = _family(FaultFamily.F05_GRAIN_AGGREGATION, "SUPPORTED_CLEAN_CONTROL", True, False, False, "DECLARED_GRAIN_PRESENT")
    elif expected_grain is not None and actual_group and not global_abstain:
        f05 = _family(FaultFamily.F05_GRAIN_AGGREGATION, "SUPPORTED_DIAGNOSIS", True, True, False, "DECLARED_GRAIN_MISMATCH")
        paths = (_operator_path("group", 0),)
        hypotheses.append(DiagnosisHypothesis(
            _candidate_id(artifact, FaultFamily.F05_GRAIN_AGGREGATION, "GRAIN_MISMATCH", paths),
            FaultFamily.F05_GRAIN_AGGREGATION, "GRAIN_MISMATCH", paths, tuple(parents),
            tuple(str(relations[role]["table"]) for role in parents), "DIAGNOSED_UNVERIFIED", False,
            ("GROUP_OPERATOR_LOCALIZED", "NULL_AND_MULTIPLICITY_REWRITE_NOT_PROVEN"),
        ))
    else:
        f05 = _family(
            FaultFamily.F05_GRAIN_AGGREGATION, "ABSTAIN_UNSUPPORTED", False, False, False,
            *(tuple(global_abstain) or ("GRAIN_CONTRACT_OR_GROUP_NOT_SAFELY_RESOLVED",)),
        )
    families.append(f05)

    return CapabilityReport(
        "SUPPORTED_WITH_ABSTENTIONS" if global_abstain else "ANALYZED",
        artifact,
        ast_features,
        tuple(families),
        tuple(sorted(hypotheses, key=lambda row: (row.family.value, row.candidate_id))),
        tuple(dict.fromkeys(global_abstain)),
    )
