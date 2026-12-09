"""Versioned, dialect-pinned structural identity for public SQL artifacts.

The v4 identity was based on SQL text rendered back by SQLGlot.  Rendering is
useful for display, but is the wrong persistence boundary: an equivalent AST
may be rendered differently after library-internal transforms.  v5 serializes
the parsed AST itself into a small typed JSON document.

Normalised by this identity:

* whitespace, keyword case and comments;
* aliases and physical schema names for relations declared by public contract;
* CTE names and their references; and
* the two PostgreSQL spellings ``x IS NOT NULL`` and ``NOT x IS NULL`` (they
  parse to the same AST in the pinned dialect).

Deliberately retained as distinct:

* literal values, null tests and boolean structure;
* predicate placement (notably ``ON`` versus ``WHERE`` for outer joins);
* join side/kind/order, grouping grain and aggregate/function choice; and
* quoted identifiers whose case is semantically significant.

No SQL canonical string is used as an input to the digest.
"""
from __future__ import annotations

import copy
from decimal import Decimal
from enum import Enum
import hashlib
import json
from typing import Any, Mapping

import sqlglot
from sqlglot import exp


AST_IDENTITY_VERSION = "BCRV5-AST-1"
POSTGRES_DIALECT = "postgres"


class StructuralIdentityError(ValueError):
    """Raised when a public SQL artifact cannot be structurally identified."""


def _relations(contract: Mapping[str, Any] | None) -> list[Mapping[str, Any]]:
    if not isinstance(contract, Mapping):
        return []
    rows = contract.get("relations", [])
    if not isinstance(rows, list):
        return []
    return [row for row in rows if isinstance(row, Mapping)]


def _identifier(value: str) -> exp.Identifier:
    return exp.Identifier(this=value, quoted=False)


def _normalise_relation_names(tree: exp.Expression, contract: Mapping[str, Any] | None) -> None:
    """Normalise only names justified by the public contract and AST scopes.

    The transformation is local to a deep copy.  It never mutates a contract,
    a caller-owned AST or SQLGlot global state.
    """

    role_by_table = {
        str(row["table"]).lower(): str(row["role"]).lower()
        for row in _relations(contract)
        if row.get("table") and row.get("role")
    }

    cte_name_map: dict[str, str] = {}
    for index, cte in enumerate(tree.find_all(exp.CTE)):
        old_name = cte.alias
        if not old_name:
            continue
        canonical = f"cte_{index:03d}"
        cte_name_map[old_name.lower()] = canonical
        alias = cte.args.get("alias")
        if isinstance(alias, exp.TableAlias):
            alias.set("this", _identifier(canonical))

    qualifier_map: dict[str, str] = {}
    role_occurrences: dict[str, int] = {}
    unresolved_occurrences = 0
    for table in tree.find_all(exp.Table):
        old_table = table.name
        old_qualifier = table.alias_or_name
        if old_table.lower() in cte_name_map:
            logical = cte_name_map[old_table.lower()]
        elif old_table.lower() in role_by_table:
            logical = f"relation_{role_by_table[old_table.lower()]}"
        else:
            # Unknown public relations retain their identifier.  This prevents
            # two undeclared physical objects from colliding.
            logical = old_table.lower()

        ordinal = role_occurrences.get(logical, 0)
        role_occurrences[logical] = ordinal + 1
        if logical.startswith(("relation_", "cte_")):
            canonical_alias = f"alias_{logical}_{ordinal:02d}"
        else:
            canonical_alias = f"alias_unresolved_{unresolved_occurrences:02d}"
            unresolved_occurrences += 1

        qualifier_map[old_qualifier.lower()] = canonical_alias
        table.set("this", _identifier(logical))
        if logical.startswith("relation_"):
            table.set("db", _identifier("logical_schema"))
            table.set("catalog", None)
        elif logical.startswith("cte_"):
            table.set("db", None)
            table.set("catalog", None)
        table.set("alias", exp.TableAlias(this=_identifier(canonical_alias)))

    for column in tree.find_all(exp.Column):
        qualifier = column.table
        if qualifier and qualifier.lower() in qualifier_map:
            column.set("table", _identifier(qualifier_map[qualifier.lower()]))


def _normalise_equivalent_predicates(tree: exp.Expression) -> exp.Expression:
    """Collapse parser-distinct PostgreSQL spellings with identical meaning."""

    def rewrite(node: exp.Expression) -> exp.Expression:
        if isinstance(node, exp.Not):
            child = node.this
            if isinstance(child, exp.Paren):
                child = child.this
            if isinstance(child, exp.Is) and not child.args.get("negate"):
                replacement = copy.deepcopy(child)
                replacement.set("negate", True)
                return replacement
        return node

    return tree.transform(rewrite, copy=False)


def _typed_scalar(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        return {"float": repr(value)}
    if isinstance(value, Decimal):
        return {"decimal": str(value)}
    if isinstance(value, Enum):
        return {
            "enum_type": f"{type(value).__module__}.{type(value).__qualname__}",
            "value": _canonical_value(value.value),
        }
    raise StructuralIdentityError(f"UNSUPPORTED_AST_SCALAR:{type(value).__name__}")


def _canonical_value(value: Any) -> Any:
    if isinstance(value, exp.Identifier):
        raw = str(value.this)
        quoted = bool(value.args.get("quoted"))
        return {"node": "identifier", "quoted": quoted, "value": raw if quoted else raw.lower()}
    if isinstance(value, exp.Literal):
        return {
            "node": "literal",
            "literal_type": "string" if value.is_string else "number",
            "value": str(value.this),
        }
    if isinstance(value, exp.Expression):
        args = {
            key: _canonical_value(value.args[key])
            for key in sorted(value.args)
            if value.args[key] is not None
        }
        return {"node": value.key, "args": args}
    if isinstance(value, list):
        return [_canonical_value(row) for row in value]
    if isinstance(value, tuple):
        return [_canonical_value(row) for row in value]
    return _typed_scalar(value)


def canonical_ast_document(sql: str, contract: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Return the deterministic structural document used for SQL identity."""

    if not isinstance(sql, str) or not sql.strip():
        raise StructuralIdentityError("EMPTY_SQL")
    try:
        parsed = sqlglot.parse(sql, read=POSTGRES_DIALECT)
    except Exception as exc:  # sqlglot exposes several version-specific subclasses
        raise StructuralIdentityError("POSTGRES_PARSE_FAILED") from exc
    if len(parsed) != 1:
        raise StructuralIdentityError("EXACTLY_ONE_STATEMENT_REQUIRED")
    tree = copy.deepcopy(parsed[0])
    tree = _normalise_equivalent_predicates(tree)
    _normalise_relation_names(tree, contract)
    return {
        "identity_version": AST_IDENTITY_VERSION,
        "dialect": POSTGRES_DIALECT,
        "ast": _canonical_value(tree),
    }


def _json_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def canonical_sql_identity(sql: str, contract: Mapping[str, Any] | None = None) -> str:
    """Hash the canonical AST document without rendering SQL back to text."""

    return hashlib.sha256(_json_bytes(canonical_ast_document(sql, contract))).hexdigest()


def canonical_contract_identity(contract: Mapping[str, Any]) -> str:
    """Bind the exact public contract using deterministic typed JSON.

    Lists retain their order because relation/metric order can affect a plan.
    Mapping order does not affect the digest.
    """

    if not isinstance(contract, Mapping):
        raise StructuralIdentityError("CONTRACT_MUST_BE_MAPPING")
    document = {"identity_version": "BCRV5-CONTRACT-1", "contract": contract}
    return hashlib.sha256(_json_bytes(document)).hexdigest()
