"""Authorized execution of CEPE typed extraction plans."""

from __future__ import annotations

import json
import re
from time import perf_counter
from typing import Any, Mapping

from .extraction import ClosureCertificate, ExtractionPlan, ExtractionResult
from .identity import digest


_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _identifier(value: str) -> str:
    if not _IDENTIFIER.fullmatch(str(value)):
        raise ValueError("EXTRACTION_IDENTIFIER_INVALID")
    return '"' + str(value).replace('"', '""') + '"'


def _catalog_on_session(adapter: Any, session: Any) -> Mapping[str, Any]:
    method = getattr(adapter, "_catalog", None)
    if not callable(method):
        raise RuntimeError("SESSION_BOUND_CATALOG_UNAVAILABLE")
    return method(session.connection)


def _qualified_table(catalog: Mapping[str, Any], table: str) -> tuple[str, str]:
    matches = [
        (str(row.get("schema")), str(row.get("table")))
        for row in catalog.get("tables", [])
        if str(row.get("table")).lower() == str(table).lower()
    ]
    if len(matches) != 1:
        raise ValueError("EXTRACTION_RELATION_RESOLUTION_NOT_UNIQUE:" + str(table))
    return matches[0]


def _literal(value: str) -> str:
    return "'" + str(value).replace("'", "''") + "'"


def _where(keys: tuple[str, ...], seeds: tuple[tuple[str, ...], ...]) -> str:
    if not seeds:
        return ""
    applicable = [seed for seed in seeds if len(seed) == len(keys)]
    if not keys or not applicable:
        return ""
    clauses = []
    for seed in applicable:
        clauses.append("(" + " AND ".join(
            f"{_identifier(column)}={_literal(value)}" for column, value in zip(keys, seed)
        ) + ")")
    return " WHERE " + " OR ".join(clauses)


def execute_typed_extraction(
    adapter: Any, session: Any, plan: ExtractionPlan, *,
    contract: Mapping[str, Any], authorized_evidence: Mapping[str, Any] | None = None,
    ledger: Any | None = None, workstream: str = "B",
) -> ExtractionResult:
    if session.adapter is not adapter:
        raise RuntimeError("EXTRACTION_SESSION_ADAPTER_SUBSTITUTED")
    registration_digest = str(session.source_attestation.get("snapshot_digest", ""))
    if registration_digest and registration_digest != plan.source_snapshot:
        raise RuntimeError("EXTRACTION_SOURCE_SNAPSHOT_MISMATCH")
    if digest(contract) != plan.contract_commitment_sha256:
        raise RuntimeError("EXTRACTION_CONTRACT_MISMATCH")
    started = perf_counter()
    catalog = _catalog_on_session(adapter, session)
    extracted: dict[str, tuple[Mapping[str, Any], ...]] = {}
    validation: list[dict[str, Any]] = []
    rows_read = 0
    sql_attempts = 0

    def execute(statement: str, *, stage: str, category: str) -> Any:
        nonlocal sql_attempts
        sql_attempts += 1
        operation = lambda: adapter.execute_readonly(session, statement)
        if ledger is None:
            return operation()
        return ledger.dispatch(
            operation, workstream=workstream,
            backend=adapter.capabilities.execution_backend,
            source_id=adapter.connector_id, snapshot_id=plan.source_snapshot,
            policy_id=plan.policy_id, stage=stage, category=category,
            statement=statement,
        )

    unresolved: list[str] = []
    for relation in plan.relations:
        schema, table = _qualified_table(catalog, relation.table)
        columns = tuple(relation.columns)
        if not columns:
            unresolved.append("PROJECTION_EMPTY:" + relation.role)
            continue
        predicate = _where(relation.key_columns, plan.seed_business_keys)
        count_sql = f"SELECT COUNT(*) AS row_count FROM {_identifier(schema)}.{_identifier(table)}{predicate}"
        count_result = execute(count_sql, stage="CLOSURE_COUNT", category="EXTRACTION")
        expected_count = int(count_result.rows[0][0])
        validation.append({
            "obligation": "SOURCE_BOUND_RELATION_COUNT", "relation": relation.role,
            "query_commitment_sha256": count_result.compiled_plan_sha256,
            "source_row_count": expected_count,
        })
        if rows_read + expected_count > plan.limits.max_rows:
            unresolved.append("ROW_LIMIT:" + relation.role)
            continue
        select_sql = (
            "SELECT " + ",".join(_identifier(column) for column in columns)
            + f" FROM {_identifier(schema)}.{_identifier(table)}" + predicate
        )
        result = execute(select_sql, stage="EXTRACT_RELATION", category="EXTRACTION")
        rows = tuple({column: value for column, value in zip(result.columns, row)} for row in result.rows)
        if len(rows) != expected_count:
            unresolved.append("RELATION_COUNT_MISMATCH:" + relation.role)
        extracted[relation.role] = rows
        rows_read += len(rows)
        validation.append({
            "obligation": "COMPLETE_RELATION_ROWS", "relation": relation.role,
            "query_commitment_sha256": result.compiled_plan_sha256,
            "result_sha256": result.result_sha256, "extracted_row_count": len(rows),
            "bag_semantics": "NO_DISTINCT_NO_DEDUPLICATION",
        })

    declared_roles = {str(row.get("role")) for row in contract.get("relations", [])}
    observed_roles = set(extracted)
    join_status = "PASS" if declared_roles.issubset(observed_roles) else "FAIL"
    if join_status != "PASS":
        unresolved.append("JOIN_RELATION_COVERAGE")
    grain_columns = {
        part.split(".")[-1].strip('"').lower()
        for expression in plan.aggregation_grain for part in [expression]
    }
    projected = {column.lower() for relation in plan.relations for column in relation.columns}
    grain_status = "PASS" if grain_columns.issubset(projected) else "FAIL"
    if grain_status != "PASS":
        unresolved.append("AGGREGATION_GRAIN")

    protected: dict[str, str] = {}
    metrics = {str(row.get("metric_id")): row for row in contract.get("metrics", [])}
    for obligation in plan.protected_obligations:
        metric = metrics.get(obligation)
        roles = set() if metric is None else set(map(str, metric.get("source_roles", [])))
        columns = set() if metric is None else set(map(str.lower, metric.get("sources", [])))
        status = "PASS" if metric and roles.issubset(observed_roles) and columns.issubset(projected) else "FAIL"
        protected[obligation] = status
        if status != "PASS":
            unresolved.append("PROTECTED_CONSTRAINT:" + obligation)

    alternatives = {
        item: ("EXCLUDED_WITH_EVIDENCE" if declared_roles.issubset(observed_roles) else "UNKNOWN")
        for item in plan.alternative_candidate_commitments
    }
    unresolved.extend("ALTERNATIVE:" + key for key, value in alternatives.items() if value == "UNKNOWN")

    inventories = (authorized_evidence or {}).get("role_inventories", [])
    missing_status = (
        "PASS" if inventories and all(row.get("complete") is True for row in inventories)
        else "NOT_APPLICABLE" if not inventories else "UNKNOWN"
    )
    if missing_status == "UNKNOWN":
        unresolved.append("MISSING_KEY_EVIDENCE")

    data_document = {
        role: [dict(row) for row in rows]
        for role, rows in sorted(extracted.items())
    }
    data_bytes = len(json.dumps(data_document, sort_keys=True, separators=(",", ":"), default=str).encode())
    if data_bytes > plan.limits.max_bytes:
        unresolved.append("BYTE_LIMIT")
    if sql_attempts > plan.limits.max_sql_attempts - plan.limits.minimum_cleanup_reserve:
        unresolved.append("SQL_ATTEMPT_LIMIT")
    certificate = ClosureCertificate(
        schema_version="datasentinel-cepe-closure-certificate-1.0.0",
        source_snapshot=plan.source_snapshot, incident_id=plan.incident_id,
        contract_commitment_sha256=plan.contract_commitment_sha256,
        extraction_plan_sha256=plan.plan_commitment_sha256,
        extracted_data_commitment_sha256=digest(data_document),
        extracted_relation_rows={key: len(value) for key, value in sorted(extracted.items())},
        business_key_closure="PASS" if not any(value.startswith("RELATION_COUNT") for value in unresolved) else "FAIL",
        join_closure=join_status, grain_closure=grain_status,
        duplicate_multiplicity_preserved="PASS" if not any(value.startswith("RELATION_COUNT") for value in unresolved) else "FAIL",
        missing_key_evidence=missing_status,
        protected_constraint_coverage=protected,
        alternative_coverage=alternatives,
        unresolved_obligations=tuple(sorted(set(unresolved))),
        scope="FULL_ELIGIBLE_SCOPE" if not plan.seed_business_keys else "OBSERVABLE_BUSINESS_KEY_SCOPE",
        validation_evidence=tuple(validation),
    )
    return ExtractionResult(
        plan=plan, relations=extracted, source_rows_read=rows_read,
        rows_materialized=sum(map(len, extracted.values())), extracted_bytes=data_bytes,
        sql_attempts=sql_attempts, wall_ms=(perf_counter() - started) * 1000,
        certificate=certificate,
    )
