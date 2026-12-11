"""Public incident validation and outcome-blind candidate generation.

Only an observed query, a versioned semantic contract, a broker-owned source
reference, a symptom, and explicitly authorized evidence declarations enter
this module.  No answer-bearing path or private benchmark field is accepted.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from hashlib import sha256
import json
import re
from typing import Any, Iterable, Mapping

import sqlglot
from sqlglot import exp

from research.bcrv_v5.identity import canonical_sql_identity
from research.remediation_v2_core.contracts import validate_contract
from research.remediation_v2_core.ir import build_typed_ir


_ID = re.compile(r"^[A-Za-z_][A-Za-z0-9_.:-]{0,127}$")
_FORBIDDEN_RECURSIVE_KEYS = {
    "gold", "gold_label", "label", "private_label", "fault_family",
    "correct_sql", "reference_sql", "repair_sql", "inverse_patch",
    "pristine_sql", "expected_verdict", "generator_seed", "fixture_name",
    "selected_candidate", "answer", "hidden_answer",
}
_ALLOWED_TOP_KEYS = {
    "incident_id", "source", "observed_sql", "contract", "symptom",
    "authorized_evidence", "registration",
}
_ALLOWED_FAMILIES = {"F01", "F02", "F03", "F04", "F05"}


class PublicInputError(ValueError):
    """The public incident is unsafe, malformed, or answer-bearing."""


def _canonical(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str
    ).encode("ascii")


def digest(value: Any) -> str:
    return sha256(_canonical(value)).hexdigest()


def _walk_keys(value: Any, prefix: str = "") -> Iterable[str]:
    if isinstance(value, Mapping):
        for key, item in value.items():
            text = str(key).lower()
            yield f"{prefix}.{text}" if prefix else text
            yield from _walk_keys(item, f"{prefix}.{text}" if prefix else text)
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            yield from _walk_keys(item, f"{prefix}[{index}]")


def _identifier(value: Any, field: str) -> str:
    text = str(value or "")
    if not _ID.fullmatch(text):
        raise PublicInputError(f"{field}:INVALID_IDENTIFIER")
    return text


def _parse_single_select(statement: str) -> exp.Expression:
    try:
        parsed = sqlglot.parse(statement, read="postgres")
    except Exception as exc:  # sqlglot exposes several parse subclasses
        raise PublicInputError("OBSERVED_SQL_PARSE_ERROR") from exc
    if len(parsed) != 1 or parsed[0].find(exp.Select) is None:
        raise PublicInputError("EXACTLY_ONE_SELECT_REQUIRED")
    tree = parsed[0]
    if any(isinstance(node, (exp.Insert, exp.Update, exp.Delete, exp.Create, exp.Drop, exp.Command)) for node in tree.walk()):
        raise PublicInputError("OBSERVED_SQL_MUST_BE_READ_ONLY")
    if any(isinstance(node, exp.Anonymous) and node.name.upper() in {"PG_SLEEP", "DBLINK", "LO_IMPORT", "LO_EXPORT"} for node in tree.walk()):
        raise PublicInputError("UNSAFE_FUNCTION")
    return tree


@dataclass(frozen=True)
class PublicIncident:
    incident_id: str
    connector_id: str
    snapshot_id: str
    snapshot_digest: str
    catalog_digest: str
    contract_digest: str
    observed_sql: str
    observed_ast_digest: str
    contract: Mapping[str, Any]
    symptom: Mapping[str, Any]
    authorized_evidence: Mapping[str, Any]
    registration: Mapping[str, Any]

    def public_dict(self) -> dict[str, Any]:
        return asdict(self)


def validate_public_incident(value: Mapping[str, Any]) -> PublicIncident:
    """Validate one registration without accepting hidden answer material."""

    if not isinstance(value, Mapping) or set(value) - _ALLOWED_TOP_KEYS:
        raise PublicInputError("PUBLIC_INCIDENT_FIELDS_INVALID")
    paths = list(_walk_keys(value))
    bad = sorted({path for path in paths if path.rsplit(".", 1)[-1] in _FORBIDDEN_RECURSIVE_KEYS})
    if bad:
        raise PublicInputError("FORBIDDEN_ANSWER_FIELD:" + ",".join(bad))
    incident_id = _identifier(value.get("incident_id"), "incident_id")
    source = value.get("source")
    if not isinstance(source, Mapping):
        raise PublicInputError("SOURCE_REQUIRED")
    required_source = {"connector_id", "snapshot_id", "snapshot_digest", "catalog_digest", "source_type"}
    if set(source) != required_source:
        raise PublicInputError("SOURCE_FIELDS_INVALID")
    connector_id = _identifier(source.get("connector_id"), "connector_id")
    snapshot_id = _identifier(source.get("snapshot_id"), "snapshot_id")
    for name in ("snapshot_digest", "catalog_digest"):
        item = str(source.get(name, ""))
        if not re.fullmatch(r"[0-9a-f]{64}", item):
            raise PublicInputError(f"{name}:SHA256_REQUIRED")
    if str(source.get("source_type")) not in {"SYNTHETIC_LOCAL", "AUTHORIZED_LOCAL"}:
        raise PublicInputError("SOURCE_TYPE_NOT_ALLOWED")
    observed_sql = str(value.get("observed_sql", ""))
    tree = _parse_single_select(observed_sql)
    contract = value.get("contract")
    if not isinstance(contract, Mapping):
        raise PublicInputError("CONTRACT_REQUIRED")
    validate_contract(contract)
    ir = build_typed_ir(observed_sql, contract)
    if ir.statement_type != "SELECT":
        raise PublicInputError("SELECT_STATEMENT_REQUIRED")
    symptom = value.get("symptom")
    if not isinstance(symptom, Mapping) or set(symptom) != {
        "target_metric", "state", "observed_result_digest", "authorized_expected_result"
    }:
        raise PublicInputError("SYMPTOM_FIELDS_INVALID")
    if str(symptom.get("state")) not in {
        "TARGET_DISCREPANT", "TARGET_CLEAN_OTHER_DISCREPANCY",
        "NO_OBSERVED_DISCREPANCY_IN_SCOPE", "UNKNOWN",
    }:
        raise PublicInputError("SYMPTOM_STATE_INVALID")
    observed_result_digest = str(symptom.get("observed_result_digest", ""))
    if not re.fullmatch(r"[0-9a-f]{64}", observed_result_digest):
        raise PublicInputError("OBSERVED_RESULT_DIGEST_INVALID")
    expected = symptom.get("authorized_expected_result")
    if expected is not None:
        if not isinstance(expected, Mapping) or set(expected) != {
            "reference_id", "provenance", "columns", "rows", "digest"
        }:
            raise PublicInputError("AUTHORIZED_EXPECTED_RESULT_INVALID")
        if str(expected.get("provenance")) not in {
            "BUSINESS_CONTRACT_RECONCILIATION", "INDEPENDENT_CONTROL_CALCULATION"
        }:
            raise PublicInputError("EXPECTED_RESULT_PROVENANCE_INVALID")
        if expected.get("digest") != digest({"columns": expected.get("columns"), "rows": expected.get("rows")}):
            raise PublicInputError("EXPECTED_RESULT_DIGEST_INVALID")
    evidence = value.get("authorized_evidence", {})
    if not isinstance(evidence, Mapping):
        raise PublicInputError("AUTHORIZED_EVIDENCE_INVALID")
    registration = value.get("registration", {})
    if not isinstance(registration, Mapping) or set(registration) != {
        "plan_id", "contract_version", "registered_at_utc", "allowed_families"
    }:
        raise PublicInputError("REGISTRATION_INVALID")
    allowed = registration.get("allowed_families")
    if not isinstance(allowed, list) or not allowed or not set(map(str, allowed)) <= _ALLOWED_FAMILIES:
        raise PublicInputError("ALLOWED_FAMILIES_INVALID")
    _identifier(registration.get("plan_id"), "plan_id")
    return PublicIncident(
        incident_id=incident_id,
        connector_id=connector_id,
        snapshot_id=snapshot_id,
        snapshot_digest=str(source["snapshot_digest"]),
        catalog_digest=str(source["catalog_digest"]),
        contract_digest=digest(contract),
        observed_sql=tree.sql(dialect="postgres"),
        observed_ast_digest=canonical_sql_identity(observed_sql, contract),
        contract=dict(contract),
        symptom=dict(symptom),
        authorized_evidence=dict(evidence),
        registration=dict(registration),
    )


def _root_select(tree: exp.Expression) -> exp.Select:
    if isinstance(tree, exp.Select):
        return tree
    selected = tree.find(exp.Select)
    if selected is None:
        raise PublicInputError("SELECT_REQUIRED")
    return selected


def _normalized_predicate(node: exp.Expression) -> str:
    # SQLGlot canonicalizes operator spelling, quoting and parenthesis.  We do
    # not attempt general logical equivalence; unsupported forms stay UNKNOWN.
    return node.copy().sql(dialect="postgres", normalize=True, pretty=False)


def predicate_inventory(statement: str) -> tuple[str, ...]:
    tree = _parse_single_select(statement)
    root = _root_select(tree)
    where = root.args.get("where")
    if where is None:
        return ()

    def split(node: exp.Expression) -> list[exp.Expression]:
        if isinstance(node, exp.And):
            return split(node.left) + split(node.right)
        return [node]

    return tuple(sorted(_normalized_predicate(node) for node in split(where.this)))


def group_inventory(statement: str) -> tuple[str, ...]:
    tree = _parse_single_select(statement)
    root = _root_select(tree)
    group = root.args.get("group")
    if group is None:
        return ()
    return tuple(sorted(node.copy().sql(dialect="postgres", normalize=True, pretty=False) for node in group.expressions))


def _column_origins(
    statement: str,
    contract: Mapping[str, Any],
    expression: exp.Expression,
) -> tuple[list[str], list[str], list[str]]:
    """Resolve scoped column occurrences against visible SQL and contract.

    Object identity includes the physical relation, relation occurrence/alias,
    and column.  An unresolved or ambiguous column is retained explicitly; it
    is never guessed from the candidate family or a private answer.
    """

    tree = _parse_single_select(statement)
    relation_by_table = validate_contract(contract).relation_by_table
    alias_rows: dict[str, tuple[str, str]] = {}
    table_occurrences: dict[str, int] = {}
    for table in tree.find_all(exp.Table):
        table_name = table.name.lower()
        alias = table.alias_or_name.lower()
        relation = relation_by_table.get(table_name)
        if relation is None:
            continue
        table_occurrences[table_name] = table_occurrences.get(table_name, 0) + 1
        alias_rows[alias] = (relation.table, relation.role)

    objects: set[str] = set()
    roles: set[str] = set()
    unresolved: set[str] = set()
    for column in expression.find_all(exp.Column):
        column_name = column.name.lower()
        qualifier = column.table.lower() if column.table else ""
        if qualifier and qualifier in alias_rows:
            table_name, role = alias_rows[qualifier]
            objects.add(f"{table_name}@{qualifier}.{column_name}")
            roles.add(role)
            continue
        if not qualifier and len(alias_rows) == 1:
            alias, (table_name, role) = next(iter(alias_rows.items()))
            objects.add(f"{table_name}@{alias}.{column_name}")
            roles.add(role)
            continue
        unresolved.add(column.sql(dialect="postgres", normalize=True, pretty=False))
    return sorted(objects), sorted(roles), sorted(unresolved)


def _candidate(incident: PublicIncident, family: str, mechanism: str, operator_path: str,
               objects: Iterable[str], roles: Iterable[str], details: Mapping[str, Any], score: int) -> dict[str, Any]:
    identity = {
        "incident_public_digest": digest({
            "connector": incident.connector_id,
            "snapshot": incident.snapshot_digest,
            "ast": incident.observed_ast_digest,
            "contract": incident.contract_digest,
        }),
        "family": family,
        "mechanism": mechanism,
        "operator_path": operator_path,
        "resolved_objects": sorted(set(map(str, objects))),
        "relation_roles": sorted(set(map(str, roles))),
        "details": dict(details),
    }
    return {
        "candidate_id": "IE1-C-" + digest(identity)[:32].upper(),
        **identity,
        "technical_score": int(score),
        "evidence_state": "UNKNOWN",
    }


def derive_public_candidates(value: PublicIncident | Mapping[str, Any]) -> list[dict[str, Any]]:
    """Generate candidates only from the visible AST, graph and contract."""

    incident = value if isinstance(value, PublicIncident) else validate_public_incident(value)
    allowed = set(map(str, incident.registration["allowed_families"]))
    contract = incident.contract
    validated = validate_contract(contract)
    ir = build_typed_ir(incident.observed_sql, contract)
    rows: list[dict[str, Any]] = []
    evidence_roles = incident.authorized_evidence.get("role_inventories", [])
    declared_evidence = {
        str(item.get("role")): item for item in evidence_roles if isinstance(item, Mapping)
    }

    if "F01" in allowed or "F02" in allowed:
        for relation in validated.relations:
            if not relation.event_key_columns:
                continue
            evidence = declared_evidence.get(relation.role, {})
            common = {
                "table": relation.table,
                "key_columns": list(relation.event_key_columns),
                "evidence_declaration_id": evidence.get("declaration_id"),
            }
            if "F01" in allowed:
                rows.append(_candidate(
                    incident, "F01", "DUPLICATE_EVENT_KEY_MULTIPLICITY",
                    f"inventory/{relation.role}", [relation.table], [relation.role],
                    common, 78 if evidence else 38,
                ))
            if "F02" in allowed:
                rows.append(_candidate(
                    incident, "F02", "MISSING_EXPECTED_EVENT_KEY",
                    f"inventory/{relation.role}", [relation.table], [relation.role],
                    common, 78 if evidence else 38,
                ))

    if "F03" in allowed and len(ir.joins) >= 2:
        objects = sorted({origin.table for join in ir.joins for pair in join.key_pairs for origin in pair})
        roles = sorted({origin.role for join in ir.joins for pair in join.key_pairs for origin in pair})
        unresolved = sorted({item for join in ir.joins for item in join.unresolved_predicates})
        rows.append(_candidate(
            incident, "F03", "JOIN_INTERACTION_FANOUT",
            "query/join-interaction/" + digest([join.path for join in ir.joins])[:16],
            objects, roles,
            {
                "join_paths": [join.path for join in ir.joins],
                "join_types": [join.join_type for join in ir.joins],
                "key_pairs": [
                    [f"{left.role}.{left.column}", f"{right.role}.{right.column}"]
                    for join in ir.joins for left, right in join.key_pairs
                ],
                "unresolved_predicates": unresolved,
            },
            84 if all(join.key_pairs for join in ir.joins) and not unresolved else 34,
        ))

    if "F04" in allowed:
        observed = predicate_inventory(incident.observed_sql)
        required = contract.get("required_predicates", [])
        if not isinstance(required, list):
            raise PublicInputError("CONTRACT_REQUIRED_PREDICATES_INVALID")
        for index, declaration in enumerate(required):
            if not isinstance(declaration, Mapping) or set(declaration) != {"predicate_sql", "scope", "policy_id"}:
                raise PublicInputError("CONTRACT_REQUIRED_PREDICATE_INVALID")
            try:
                parsed = sqlglot.parse_one(str(declaration["predicate_sql"]), read="postgres", into=exp.Condition)
            except Exception as exc:
                raise PublicInputError("CONTRACT_REQUIRED_PREDICATE_PARSE_ERROR") from exc
            normalized = _normalized_predicate(parsed)
            resolved_objects, resolved_roles, unresolved_columns = _column_origins(
                incident.observed_sql, contract, parsed,
            )
            rows.append(_candidate(
                incident, "F04", "FILTER_SCOPE_MISMATCH", f"query/root/where/{index:03d}",
                resolved_objects, resolved_roles,
                {
                    "policy_id": declaration["policy_id"],
                    "required_predicate": normalized,
                    "observed_predicates": list(observed),
                    "predicate_present": normalized in observed,
                    "resolved_column_origins": resolved_objects,
                    "unresolved_columns": unresolved_columns,
                },
                (92 if normalized not in observed else 18) - (20 if unresolved_columns else 0),
            ))

    if "F05" in allowed:
        required_group = contract.get("required_group_by", [])
        if not isinstance(required_group, list):
            raise PublicInputError("CONTRACT_REQUIRED_GROUP_INVALID")
        normalized_required = []
        for item in required_group:
            try:
                expression = sqlglot.parse_one(str(item), read="postgres", into=exp.Condition)
            except Exception as exc:
                raise PublicInputError("CONTRACT_REQUIRED_GROUP_PARSE_ERROR") from exc
            normalized_required.append(expression.sql(dialect="postgres", normalize=True, pretty=False))
        group_expressions = [
            sqlglot.parse_one(str(item), read="postgres", into=exp.Condition)
            for item in required_group
        ]
        group_objects: set[str] = set()
        group_roles: set[str] = set()
        group_unresolved: set[str] = set()
        for expression in group_expressions:
            objects, roles, unresolved = _column_origins(
                incident.observed_sql, contract, expression,
            )
            group_objects.update(objects)
            group_roles.update(roles)
            group_unresolved.update(unresolved)
        observed_group = group_inventory(incident.observed_sql)
        rows.append(_candidate(
            incident, "F05", "GRAIN_MISMATCH", "query/root/group",
            sorted(group_objects), sorted(group_roles),
            {
                "required_group_by": sorted(normalized_required),
                "observed_group_by": list(observed_group),
                "group_matches": sorted(normalized_required) == list(observed_group),
                "resolved_column_origins": sorted(group_objects),
                "unresolved_columns": sorted(group_unresolved),
            },
            (91 if sorted(normalized_required) != list(observed_group) else 16)
            - (20 if group_unresolved else 0),
        ))

    unique = {row["candidate_id"]: row for row in rows}

    def portable_tie_break(row: Mapping[str, Any]) -> str:
        """Break equal technical scores without source/snapshot identity.

        ``candidate_id`` intentionally binds the source snapshot.  Using it as
        a P0 tie-break made equivalent candidate pools change order across
        execution backends.  The portable identity below contains only the
        observable causal hypothesis; the snapshot-bound ID remains the
        execution and receipt key.
        """

        return digest({
            "family": row["family"],
            "mechanism": row["mechanism"],
            "operator_path": row["operator_path"],
            "resolved_objects": row["resolved_objects"],
            "relation_roles": row["relation_roles"],
            "details": row["details"],
        })

    return sorted(
        unique.values(),
        key=lambda row: (-row["technical_score"], portable_tie_break(row)),
    )
