"""Materialize and execute the registered Phase 06 paired engineering lanes.

The 11 incident designs are the already-exposed Phase 05 fixtures.  This run
does not create a fresh scientific cohort and never counts backend copies as
independent causal groups.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import secrets
import shutil
import sys
import time
from typing import Any, Iterable, Mapping

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import duckdb
import psycopg
from psycopg import sql

from research.frozen_ranker_v1 import FrozenRankingService, public_candidate_features
from research.independent_engine_v1.broker import ConnectorRegistry
from research.independent_engine_v1.public import (
    derive_public_candidates,
    digest,
    validate_public_incident,
)
from research.multisource_v1 import (
    DuckDBExecutionAdapter,
    MultiSourceBCRVBroker,
    ParquetRegistration,
    PostgresExecutionAdapter,
)
from research.multisource_v1.adapters import file_sha256
from research.remediation_v2_trust.receipts import ReceiptExpectation


RUN_ID = "20261210_phase06_multisource_01"
RUN = ROOT / "runs" / RUN_ID
DOCS = ROOT / "docs/research/phase06_multisource"
EVENT_SPEC = ROOT / "research/cohorts/phase05_core_v2/events/PUBLIC_PROVIDER_SPEC.json"
RELATIONAL_SPEC = ROOT / "research/cohorts/phase05_core_v2/relational/PUBLIC_PROVIDER_SPEC.json"
SCHEMA_MAP = {
    "ds_phase05_core_events": "ds_phase06_events",
    "ds_phase05_core_relational": "ds_phase06_relational",
}
ALLOWED_SCHEMAS = tuple(sorted(SCHEMA_MAP.values()))
RIGHTS = "PROJECT_CONTROLLED_SYNTHETIC_EXPOSED_DEVELOPMENT_AUTHORIZED_LOCAL_EXECUTION"
PG_ROLE = "ds_phase06_reader_1210"


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False, default=str) + "\n",
        encoding="utf-8",
    )


def load_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise RuntimeError("OBJECT_REQUIRED:" + str(path))
    return value


class ResourceLedger:
    def __init__(self) -> None:
        self.rows: list[dict[str, Any]] = []

    def record(
        self, engine: str, phase: str, kind: str, *,
        statements: int = 1, status: str = "SUCCESS", wall_ms: int = 0,
    ) -> None:
        self.rows.append({
            "engine": engine, "phase": phase, "kind": kind,
            "sql_accounting_units": int(statements), "status": status,
            "wall_ms": int(wall_ms),
        })

    def summary(self) -> dict[str, Any]:
        return {
            "rows": len(self.rows),
            "total_sql_accounting_units": sum(row["sql_accounting_units"] for row in self.rows),
            "by_engine": {
                engine: sum(row["sql_accounting_units"] for row in self.rows if row["engine"] == engine)
                for engine in sorted({row["engine"] for row in self.rows})
            },
            "failed_units": sum(
                row["sql_accounting_units"] for row in self.rows if row["status"] != "SUCCESS"
            ),
            "semantic_note": "One recorded unit is one engine-local SQL statement or protected logical dispatch; no cross-engine compute-cost equivalence is claimed.",
        }


def normalized_specs() -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for path in (EVENT_SPEC, RELATIONAL_SPEC):
        value = load_json(path)
        old_schema = str(value["schema"])
        new_schema = SCHEMA_MAP[old_schema]
        value["schema"] = new_schema
        value["source_spec_sha256"] = file_sha256(path)
        for incident in value["incidents"]:
            incident["observed_sql"] = str(incident["observed_sql"]).replace(old_schema, new_schema)
        result.append(value)
    return result


def pg_type(value: str) -> str:
    allowed = {
        "integer": "integer", "bigint": "bigint", "text": "text",
        "boolean": "boolean", "numeric": "numeric", "date": "date",
        "timestamp": "timestamp",
    }
    if value.lower() not in allowed:
        raise ValueError("POSTGRES_TYPE_UNSUPPORTED:" + value)
    return allowed[value.lower()]


def duck_type(value: str) -> str:
    mapping = {
        "integer": "INTEGER", "bigint": "BIGINT", "text": "VARCHAR",
        "boolean": "BOOLEAN", "numeric": "DECIMAL(38,9)", "date": "DATE",
        "timestamp": "TIMESTAMP",
    }
    if value.lower() not in mapping:
        raise ValueError("DUCKDB_TYPE_UNSUPPORTED:" + value)
    return mapping[value.lower()]


def admin_dsn() -> dict[str, Any]:
    password_path = ROOT / ".secrets/batch11_evaluator_password.txt"
    if not password_path.is_file():
        raise RuntimeError("LOCAL_POSTGRES_ADMIN_SECRET_MISSING")
    return {
        "host": "127.0.0.1", "port": 55432,
        "dbname": "datasentinel_n4", "user": "n4_evaluator",
        "password": password_path.read_text(encoding="utf-8").strip(),
        "connect_timeout": 5,
    }


def materialize_postgres(
    specs: list[dict[str, Any]], reader_password: str, ledger: ResourceLedger,
    *, admin_options: Mapping[str, Any] | None = None,
    reader_role: str = PG_ROLE,
) -> None:
    options = dict(admin_options or admin_dsn())
    database_name = str(options.get("dbname", "datasentinel_n4"))
    connection = psycopg.connect(**options, autocommit=True)
    try:
        with connection.cursor() as cursor:
            for schema in ALLOWED_SCHEMAS:
                cursor.execute(
                    "SELECT EXISTS(SELECT 1 FROM information_schema.schemata WHERE schema_name=%s)",
                    (schema,),
                )
                exists = bool(cursor.fetchone()[0])
                ledger.record("POSTGRESQL", "SETUP", "SCHEMA_EXISTENCE_CHECK")
                if exists:
                    cursor.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))
                    ledger.record("POSTGRESQL", "SETUP", "DROP_EXACT_PHASE06_SCHEMA")
            cursor.execute("SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=%s)", (reader_role,))
            role_exists = bool(cursor.fetchone()[0])
            ledger.record("POSTGRESQL", "SETUP", "ROLE_EXISTENCE_CHECK")
            if role_exists:
                cursor.execute(sql.SQL("DROP OWNED BY {}").format(sql.Identifier(reader_role)))
                ledger.record("POSTGRESQL", "SETUP", "REVOKE_EXACT_PHASE06_ROLE_PRIVILEGES")
                cursor.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(reader_role)))
                ledger.record("POSTGRESQL", "SETUP", "DROP_EXACT_PHASE06_ROLE")
            cursor.execute(
                sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(
                    sql.Identifier(reader_role), sql.Literal(reader_password),
                )
            )
            ledger.record("POSTGRESQL", "SETUP", "CREATE_EPHEMERAL_READ_ROLE")
            cursor.execute(
                sql.SQL("ALTER ROLE {} SET default_transaction_read_only=on").format(sql.Identifier(reader_role))
            )
            ledger.record("POSTGRESQL", "SETUP", "ENFORCE_DEFAULT_READ_ONLY")
            cursor.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(
                sql.Identifier(database_name), sql.Identifier(reader_role),
            ))
            ledger.record("POSTGRESQL", "SETUP", "GRANT_CONNECT")
            for spec in specs:
                schema = str(spec["schema"])
                cursor.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
                ledger.record("POSTGRESQL", "SETUP", "CREATE_SCHEMA")
                for table in spec["tables"]:
                    columns = [
                        sql.SQL("{} {} {}").format(
                            sql.Identifier(str(column["name"])),
                            sql.SQL(pg_type(str(column["type"]))),
                            sql.SQL("" if column.get("nullable", True) else "NOT NULL"),
                        )
                        for column in table["columns"]
                    ]
                    primary = table.get("primary_key", [])
                    if primary:
                        columns.append(sql.SQL("PRIMARY KEY ({})").format(
                            sql.SQL(",").join(sql.Identifier(str(item)) for item in primary)
                        ))
                    cursor.execute(sql.SQL("CREATE TABLE {}.{} ({})").format(
                        sql.Identifier(schema), sql.Identifier(str(table["name"])), sql.SQL(",").join(columns),
                    ))
                    ledger.record("POSTGRESQL", "SETUP", "CREATE_TABLE")
                    names = [str(column["name"]) for column in table["columns"]]
                    statement = sql.SQL("INSERT INTO {}.{} ({}) VALUES ({})").format(
                        sql.Identifier(schema), sql.Identifier(str(table["name"])),
                        sql.SQL(",").join(map(sql.Identifier, names)),
                        sql.SQL(",").join(sql.Placeholder() for _ in names),
                    )
                    for row in table["rows"]:
                        cursor.execute(statement, row)
                        ledger.record("POSTGRESQL", "SETUP", "INSERT_REGISTERED_ROW")
                cursor.execute(sql.SQL("GRANT USAGE ON SCHEMA {} TO {}").format(
                    sql.Identifier(schema), sql.Identifier(reader_role),
                ))
                cursor.execute(sql.SQL("GRANT SELECT ON ALL TABLES IN SCHEMA {} TO {}").format(
                    sql.Identifier(schema), sql.Identifier(reader_role),
                ))
                ledger.record("POSTGRESQL", "SETUP", "GRANT_SCHEMA_AND_SELECT", statements=2)
    finally:
        connection.close()


def materialize_duckdb_and_parquet(
    specs: list[dict[str, Any]], ledger: ResourceLedger,
    *, sources_root: Path | None = None,
) -> tuple[Path, ParquetRegistration]:
    sources = (sources_root or (RUN / "sources")).resolve()
    sources.mkdir(parents=True, exist_ok=True)
    database = sources / "phase06_native.duckdb"
    if database.exists():
        if database.parent != sources:
            raise RuntimeError("UNSAFE_DUCKDB_REPLACEMENT_TARGET")
        database.unlink()
    parquet_root = (sources / "parquet").resolve()
    if parquet_root.exists():
        if parquet_root.parent != sources:
            raise RuntimeError("UNSAFE_PARQUET_REPLACEMENT_TARGET")
        shutil.rmtree(parquet_root)
    parquet_root.mkdir(parents=True)
    connection = duckdb.connect(str(database))
    tables: dict[str, dict[str, Path]] = {}
    try:
        for spec in specs:
            schema = str(spec["schema"])
            connection.execute(f'CREATE SCHEMA "{schema}"')
            ledger.record("DUCKDB", "SETUP", "CREATE_SCHEMA")
            tables[schema] = {}
            target = parquet_root / schema
            target.mkdir()
            for table in spec["tables"]:
                name = str(table["name"])
                column_sql = ",".join(
                    f'"{column["name"]}" {duck_type(str(column["type"]))}'
                    + ("" if column.get("nullable", True) else " NOT NULL")
                    for column in table["columns"]
                )
                connection.execute(f'CREATE TABLE "{schema}"."{name}" ({column_sql})')
                ledger.record("DUCKDB", "SETUP", "CREATE_TABLE")
                if table["rows"]:
                    placeholders = ",".join("?" for _ in table["columns"])
                    connection.executemany(
                        f'INSERT INTO "{schema}"."{name}" VALUES ({placeholders})',
                        table["rows"],
                    )
                    ledger.record("DUCKDB", "SETUP", "INSERT_REGISTERED_ROWS", statements=len(table["rows"]))
                path = target / f"{name}.parquet"
                quoted = str(path).replace("'", "''")
                connection.execute(
                    f"COPY (SELECT * FROM \"{schema}\".\"{name}\") TO '{quoted}' (FORMAT PARQUET)"
                )
                ledger.record("DUCKDB", "SETUP", "WRITE_REGISTERED_PARQUET")
                tables[schema][name] = path
    finally:
        connection.close()
    registration = ParquetRegistration(
        source_id="PHASE06-PARQUET", authorized_root=parquet_root,
        tables=tables, source_rights=RIGHTS,
    )
    return database, registration


def expected_classification(incident_id: str) -> dict[str, Any]:
    supported = {
        "ENG-F01-DUPLICATE": "F01",
        "ENG-F02-MISSING": "F02",
        "ENG-F03-TWO-CHILD": "F03",
        "ENG-F04-INEQUALITY": "F04",
        "ENG-F05-GRAIN": "F05",
    }
    insufficient = {
        "ENG-MISSING-EVIDENCE": "F01",
        "ENG-CONFLICT-EVIDENCE": "F01",
        "ENG-UNSUPPORTED-CTE": "F03",
    }
    if incident_id in supported:
        return {"class": "SUPPORTED_IDENTIFIABLE", "family": supported[incident_id]}
    if incident_id in insufficient:
        return {"class": "INSUFFICIENT_OR_UNSUPPORTED", "family": insufficient[incident_id]}
    return {"class": "CLEAN_OR_VALID_EXCEPTION", "family": None}


def build_public_incident(
    adapter: Any, spec: Mapping[str, Any], raw: Mapping[str, Any],
    ledger: ResourceLedger,
) -> tuple[dict[str, Any], dict[str, Any]]:
    attestation = adapter.attest_source()
    session = adapter.open_session()
    try:
        baseline = adapter.execute_readonly(session, str(raw["observed_sql"]))
        ledger.record(
            adapter.capabilities.execution_backend, "REGISTER", "OBSERVED_BASELINE",
            wall_ms=baseline.wall_ms,
        )
    finally:
        adapter.cleanup(session)
    expected_document = dict(raw["authorized_expected_result"])
    observed_document = baseline.document()
    state = (
        "NO_OBSERVED_DISCREPANCY_IN_SCOPE"
        if digest(expected_document) == digest(observed_document)
        else "TARGET_DISCREPANT"
    )
    target = str(raw["contract"]["metrics"][0]["metric_id"])
    expected = {
        "reference_id": "PHASE06-REF-" + digest([raw["incident_id"], expected_document])[:24].upper(),
        "provenance": "BUSINESS_CONTRACT_RECONCILIATION",
        **expected_document,
        "digest": digest(expected_document),
    }
    incident = {
        "incident_id": str(raw["incident_id"]) + "-" + adapter.capabilities.source_backend,
        "source": {
            "connector_id": adapter.connector_id,
            "snapshot_id": attestation["snapshot_id"],
            "snapshot_digest": attestation["snapshot_digest"],
            "catalog_digest": attestation["catalog_digest"],
            "source_type": "SYNTHETIC_LOCAL",
        },
        "observed_sql": str(raw["observed_sql"]),
        "contract": dict(raw["contract"]),
        "symptom": {
            "target_metric": target,
            "state": state,
            "observed_result_digest": digest(observed_document),
            "authorized_expected_result": expected,
        },
        "authorized_evidence": dict(raw["authorized_evidence"]),
        "registration": {
            "plan_id": "P06-" + digest([raw["incident_id"], adapter.connector_id])[:24].upper(),
            "contract_version": "PHASE06-1",
            "registered_at_utc": "2026-12-10T08:00:00+00:00",
            # Product registrations may intentionally support a narrower
            # mechanism set.  Keep the historical Phase 06 default, but do
            # not silently widen a configuration supplied by a later product
            # workflow.
            "allowed_families": list(raw.get(
                "allowed_families", ["F01", "F02", "F03", "F04", "F05"]
            )),
        },
    }
    validate_public_incident(incident)
    return incident, {
        "baseline": observed_document,
        "expected": expected_document,
        "state": state,
        "attestation": attestation,
    }


def canonical_candidate(candidate: Mapping[str, Any]) -> dict[str, Any]:
    return {
        key: candidate[key]
        for key in (
            "family", "mechanism", "operator_path", "resolved_objects",
            "relation_roles", "details", "technical_score",
        )
    }


def execute_lane(
    lane: str,
    adapter: Any,
    specs: list[dict[str, Any]],
    ledger: ResourceLedger,
    ranker: FrozenRankingService,
    signing_key: bytes,
) -> dict[str, Any]:
    attestation_before = adapter.attest_source()
    registry = ConnectorRegistry()
    registry.register(
        connector_id=adapter.connector_id,
        snapshot_id=attestation_before["snapshot_id"],
        snapshot_digest=attestation_before["snapshot_digest"],
        catalog_digest=attestation_before["catalog_digest"],
        source_type="SYNTHETIC_LOCAL",
        connection_factory=adapter.open_session,
    )
    budget = RUN / "ledgers" / f"{lane.lower()}_budget.sqlite"
    budget.parent.mkdir(parents=True, exist_ok=True)
    if budget.exists():
        budget.unlink()
    broker = MultiSourceBCRVBroker(
        registry, signing_key, budget,
        run_id=RUN_ID + "-" + lane,
        execution_adapter=adapter,
    )
    cases: list[dict[str, Any]] = []
    evidence_reports: list[dict[str, Any]] = []
    receipt_graphs: list[dict[str, Any]] = []
    receipt_substitution_controls: list[dict[str, Any]] = []
    for spec in specs:
        for raw in spec["incidents"]:
            incident, registration = build_public_incident(adapter, spec, raw, ledger)
            public = validate_public_incident(incident)
            candidates = derive_public_candidates(public)
            rankings = {
                method: asdict(ranker.rank(method, public.incident_id, candidates))
                for method in ("P0", "P1", "P2")
            }
            result = broker.diagnose(
                incident,
                session_id="P06-" + lane + "-" + digest(raw["incident_id"])[:20].upper(),
                candidate_order=rankings["P0"]["ordered_candidate_ids"],
                ranking_metadata={"effective_method": "P0", "role": "RANKING_ONLY"},
            )
            receipt_graphs.append({
                "incident_id": raw["incident_id"],
                "runtime_incident_id": public.incident_id,
                "public_incident": incident,
                "receipts": result.get("receipts", []),
                "receipt_expectations": result.get("receipt_expectations", []),
                "receipt_graph": result.get("receipt_graph", {}),
                "proofs": result.get("proofs", []),
                "verdict": result.get("verdict"),
            })
            if not receipt_substitution_controls and result.get("receipts"):
                expectations = [
                    ReceiptExpectation(**row)
                    for row in result.get("receipt_expectations", [])
                ]
                for field, replacement in (
                    ("source_backend", "SUBSTITUTED_SOURCE"),
                    ("execution_backend", "SUBSTITUTED_ENGINE"),
                    ("adapter_version", "SUBSTITUTED_ADAPTER"),
                    ("compiled_plan_commitment_sha256", "0" * 64),
                    ("transaction_snapshot_id", "SUBSTITUTED_SNAPSHOT"),
                ):
                    tampered = [dict(row) for row in result["receipts"]]
                    tampered[0][field] = replacement
                    verification = broker._verify_receipts(tampered, expectations)
                    receipt_substitution_controls.append({
                        "field": field,
                        "rejected": verification["valid"] is False,
                        "reasons": verification["reasons"],
                    })
            for receipt in result.get("receipts", []):
                ledger.record(
                    adapter.capabilities.execution_backend,
                    "BENCHMARK", str(receipt.get("role", "UNKNOWN")),
                    statements=int(receipt.get("sql_executions", 0)),
                    status="SUCCESS" if receipt.get("execution_status") == "EXECUTED_SUCCESS" else "FAILED",
                    wall_ms=int(receipt.get("wall_ms", 0)),
                )
            classification = expected_classification(str(raw["incident_id"]))
            selected_id = result.get("selected_candidate_id")
            selected = next((row for row in candidates if row["candidate_id"] == selected_id), None)
            exact_identity = bool(
                selected is not None
                and classification["family"] is not None
                and selected["family"] == classification["family"]
            )
            false_verification = result.get("verdict") == "VERIFIED_IN_SCOPE" and not exact_identity
            verified_exact = result.get("verdict") == "VERIFIED_IN_SCOPE" and exact_identity
            intervention = next((
                receipt for receipt in reversed(result.get("receipts", []))
                if receipt.get("candidate_id") == selected_id
                and receipt.get("role") == "CANDIDATE_LOCAL_INTERVENTION"
            ), None)
            case = {
                "design_id": raw["design_id"],
                "parent_world_commitment": raw["parent_world_commitment"],
                "incident_id": raw["incident_id"],
                "runtime_incident_id": public.incident_id,
                "lane": lane,
                "source_backend": adapter.capabilities.source_backend,
                "execution_backend": adapter.capabilities.execution_backend,
                "classification": classification,
                "detection_state": registration["state"],
                "candidate_count": len(candidates),
                "canonical_candidates": [canonical_candidate(row) for row in candidates],
                "feature_rows": [public_candidate_features(row) for row in candidates],
                "rankings": rankings,
                "verdict": result.get("verdict"),
                "reasons": result.get("reasons", []),
                "selected_candidate_family": None if selected is None else selected["family"],
                "exact_causal_identity": exact_identity,
                "verified_exact": verified_exact,
                "false_verification": false_verification,
                "correct_abstention": (
                    classification["class"] == "INSUFFICIENT_OR_UNSUPPORTED"
                    and result.get("verdict") != "VERIFIED_IN_SCOPE"
                ),
                "receipt_graph_valid": bool(result.get("receipt_graph", {}).get("valid")),
                "receipt_count": len(result.get("receipts", [])),
                "trusted_receipt_ids": result.get("receipt_graph", {}).get("verified_receipt_ids", []),
                "sql_units": sum(int(row.get("sql_executions", 0)) for row in result.get("receipts", [])),
                "wall_ms": sum(int(row.get("wall_ms", 0)) for row in result.get("receipts", [])),
                "source_write_attempts": result.get("source_write_attempts", 0),
            }
            cases.append(case)
            evidence_reports.append({
                "schema_version": "datasentinel-phase06-public-evidence-report-1.0.0",
                "claim_status": "MEASURED",
                "incident_id": raw["incident_id"],
                "lane": lane,
                "source_backend": adapter.capabilities.source_backend,
                "execution_backend": adapter.capabilities.execution_backend,
                "expected": registration["expected"],
                "observed_before": registration["baseline"],
                "observed_after": None if intervention is None else {
                    "columns": intervention["result_columns"],
                    "rows": intervention["result_rows"],
                },
                "root_cause_hypothesis": None if selected is None else canonical_candidate(selected),
                "intervention_compiled_plan_sha256": None if intervention is None else intervention["compiled_plan_commitment_sha256"],
                "protected_constraint_results": next((
                    proof.get("constraint_checks", []) for proof in result.get("proofs", [])
                    if proof.get("candidate_id") == selected_id
                ), []),
                "alternative_assessment": [
                    {"candidate_id": proof.get("candidate_id"), "assessment": proof.get("assessment"), "reason": proof.get("reason")}
                    for proof in result.get("proofs", [])
                ],
                "source_snapshot": registration["attestation"]["snapshot_digest"],
                "receipt_ids": case["trusted_receipt_ids"],
                "final_verdict": case["verdict"],
                "supported_scope": raw["contract"].get("hypothesis_scope_id"),
            })
    attestation_after = adapter.attest_source()
    return {
        "lane": lane,
        "capabilities": adapter.get_capabilities(),
        "attestation_before": attestation_before,
        "attestation_after": attestation_after,
        "source_immutable": attestation_before["snapshot_digest"] == attestation_after["snapshot_digest"],
        "cases": cases,
        "evidence_reports": evidence_reports,
        "receipt_graphs": receipt_graphs,
        "receipt_substitution_controls": receipt_substitution_controls,
        "adapter_statement_accounting": adapter.accounting_snapshot(),
    }


def cross_engine_summary(lanes: list[dict[str, Any]], ledger: ResourceLedger) -> dict[str, Any]:
    by_incident: dict[str, list[dict[str, Any]]] = {}
    all_cases = [case for lane in lanes for case in lane["cases"]]
    for case in all_cases:
        by_incident.setdefault(case["incident_id"], []).append(case)
    paired: list[dict[str, Any]] = []
    for incident, rows in sorted(by_incident.items()):
        if len(rows) != 3:
            raise RuntimeError("PAIRED_BACKEND_LANE_INCOMPLETE:" + incident)
        detections = {row["detection_state"] for row in rows}
        pools = {
            digest(sorted(row["canonical_candidates"], key=digest)) for row in rows
        }
        feature_sets = {
            digest(sorted(row["feature_rows"], key=digest)) for row in rows
        }
        verdicts = {row["verdict"] for row in rows}
        # Compare rank orders by canonical candidate identity, not backend-bound IDs.
        ranking_concordance: dict[str, bool] = {}
        for method in ("P0", "P1", "P2"):
            canonical_orders = []
            for row in rows:
                ids = list(row["rankings"][method]["ordered_candidate_ids"])
                raw_candidates = row["canonical_candidates"]
                # Candidate generation preserves list order. Ranking IDs are
                # mapped through the score rows when ML reorders, otherwise P0
                # is exactly that list order.
                if method == "P0" or row["rankings"][method]["effective_method"] == "P0":
                    order = raw_candidates
                else:
                    score_rows = row["rankings"][method]["scores"]
                    score_by_position = {
                        item["candidate_id"]: index for index, item in enumerate(score_rows)
                    }
                    # IDs are not retained in canonical rows, so the stable
                    # feature/candidate list is reconstructed from the ranker
                    # score order using candidate family/mechanism identity.
                    original_ids = row["rankings"]["P0"]["ordered_candidate_ids"]
                    order = [
                        raw_candidates[index]
                        for index, candidate_id in sorted(
                            enumerate(original_ids), key=lambda item: score_by_position[item[1]],
                        )
                    ]
                canonical_orders.append(digest(order))
            ranking_concordance[method] = len(set(canonical_orders)) == 1
        paired.append({
            "incident_id": incident,
            "detection_concordant": len(detections) == 1,
            "candidate_pool_concordant": len(pools) == 1,
            "feature_equivalent": len(feature_sets) == 1,
            "ranking_concordance": ranking_concordance,
            "verdict_concordant": len(verdicts) == 1,
        })
    supported = [row for row in all_cases if row["classification"]["class"] == "SUPPORTED_IDENTIFIABLE"]
    identifiable = [row for row in all_cases if row["classification"]["class"] != "CLEAN_OR_VALID_EXCEPTION"]
    return {
        "schema_version": "datasentinel-phase06-cross-engine-results-1.0.0",
        "claim_status": "MEASURED",
        "classification": "REGISTERED_EXPOSED_DEVELOPMENT_PAIRED_ENGINEERING_NOT_HOLDOUT",
        "completed_at_utc": datetime.now(timezone.utc).isoformat(),
        "unique_design_groups": len(by_incident),
        "parent_worlds": len({row["parent_world_commitment"] for row in all_cases}),
        "dependency_components": 2,
        "backend_representations": len(all_cases),
        "actual_investigation_attempts": len(all_cases),
        "actual_predictions": len(all_cases),
        "actual_broker_graphs": len(all_cases),
        "trusted_receipts": sum(len(row["trusted_receipt_ids"]) for row in all_cases),
        "paired_results": paired,
        "detection_concordance": {
            "numerator": sum(row["detection_concordant"] for row in paired),
            "denominator": len(paired),
        },
        "candidate_pool_concordance": {
            "numerator": sum(row["candidate_pool_concordant"] for row in paired),
            "denominator": len(paired),
        },
        "feature_equivalence": {
            "numerator": sum(row["feature_equivalent"] for row in paired),
            "denominator": len(paired),
        },
        "ranking_concordance": {
            method: {
                "numerator": sum(row["ranking_concordance"][method] for row in paired),
                "denominator": len(paired),
            }
            for method in ("P0", "P1", "P2")
        },
        "verdict_concordance": {
            "numerator": sum(row["verdict_concordant"] for row in paired),
            "denominator": len(paired),
        },
        "exact_verified_supported": {
            lane["lane"]: {
                "numerator": sum(row["verified_exact"] for row in lane["cases"] if row["classification"]["class"] == "SUPPORTED_IDENTIFIABLE"),
                "denominator": sum(row["classification"]["class"] == "SUPPORTED_IDENTIFIABLE" for row in lane["cases"]),
            }
            for lane in lanes
        },
        "unconditional_identifiable": {
            lane["lane"]: {
                "numerator": sum(row["verified_exact"] for row in lane["cases"]),
                "denominator": sum(row["classification"]["class"] != "CLEAN_OR_VALID_EXCEPTION" for row in lane["cases"]),
            }
            for lane in lanes
        },
        "verified_coverage_all_registered": {
            lane["lane"]: {
                "numerator": sum(row["verified_exact"] for row in lane["cases"]),
                "denominator": len(lane["cases"]),
            }
            for lane in lanes
        },
        "false_verification": sum(row["false_verification"] for row in all_cases),
        "correct_abstention": {
            "numerator": sum(row["correct_abstention"] for row in all_cases),
            "denominator": sum(row["classification"]["class"] == "INSUFFICIENT_OR_UNSUPPORTED" for row in all_cases),
        },
        "source_immutability": {lane["lane"]: lane["source_immutable"] for lane in lanes},
        "resource_accounting": ledger.summary(),
        "adapter_statement_accounting": {
            "measurement_note": (
                "Actual SQL statement attempts observed inside connector adapters; "
                "reported separately from pre-registered logical budget units."
            ),
            "by_lane": {
                lane["lane"]: lane["adapter_statement_accounting"]
                for lane in lanes
            },
            "total_actual_sql_statement_attempts": sum(
                int(lane["adapter_statement_accounting"]["actual_sql_statement_attempts"])
                for lane in lanes
            ),
        },
        "official_gsdr": "NOT_ESTABLISHED",
        "superiority": "NO_SUPERIORITY_DEMONSTRATED",
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-id", default=RUN_ID)
    args = parser.parse_args()
    if args.run_id != RUN_ID:
        raise SystemExit("RUN_ID_LOCK_MISMATCH")
    RUN.mkdir(parents=True, exist_ok=True)
    DOCS.mkdir(parents=True, exist_ok=True)
    specs = normalized_specs()
    if sum(len(spec["incidents"]) for spec in specs) != 11:
        raise RuntimeError("REGISTERED_INCIDENT_COUNT_CHANGED")
    reader_password = secrets.token_urlsafe(32)
    signing_key = secrets.token_bytes(48)
    ledger = ResourceLedger()
    materialize_postgres(specs, reader_password, ledger)
    database, parquet = materialize_duckdb_and_parquet(specs, ledger)

    def pg_factory() -> Any:
        return psycopg.connect(
            host="127.0.0.1", port=55432, dbname="datasentinel_n4",
            user=PG_ROLE, password=reader_password, connect_timeout=5,
        )

    adapters = [
        (
            "POSTGRESQL_NATIVE",
            PostgresExecutionAdapter(
                pg_factory, connector_id="P06-POSTGRESQL",
                allowed_schemas=ALLOWED_SCHEMAS, source_rights=RIGHTS,
            ),
        ),
        (
            "DUCKDB_NATIVE",
            DuckDBExecutionAdapter(
                connector_id="P06-DUCKDB", database_path=database,
                allowed_schemas=ALLOWED_SCHEMAS, source_rights=RIGHTS,
            ),
        ),
        (
            "PARQUET_DUCKDB",
            DuckDBExecutionAdapter(
                connector_id="P06-PARQUET", parquet=parquet,
                allowed_schemas=ALLOWED_SCHEMAS, source_rights=RIGHTS,
            ),
        ),
    ]
    ranker = FrozenRankingService()
    lanes: list[dict[str, Any]] = []
    for lane, adapter in adapters:
        started = time.perf_counter()
        result = execute_lane(lane, adapter, specs, ledger, ranker, signing_key)
        result["lane_wall_ms"] = int(round((time.perf_counter() - started) * 1000))
        lanes.append(result)
        write_json(RUN / f"{lane.lower()}_results.json", result)
    summary = cross_engine_summary(lanes, ledger)
    write_json(RUN / "CROSS_ENGINE_BENCHMARK_RESULTS.json", summary)
    write_json(RUN / "RESOURCE_LEDGER_FINAL.json", {
        "schema_version": "datasentinel-phase06-resource-ledger-1.0.0",
        "claim_status": "MEASURED",
        **ledger.summary(),
        "rows_detail": ledger.rows,
        "program_cap": 18000,
        "within_cap": ledger.summary()["total_sql_accounting_units"] <= 18000,
    })
    write_json(RUN / "SOURCE_INVENTORY.json", {
        "duckdb": {"path_id": database.name, "size": database.stat().st_size, "sha256": file_sha256(database)},
        "parquet": [
            {"schema": schema, "table": table, "path_id": Path(path).name, "size": Path(path).stat().st_size, "sha256": file_sha256(Path(path))}
            for schema, tables in parquet.tables.items() for table, path in tables.items()
        ],
        "secrets_persisted": False,
    })
    print(json.dumps({
        "status": "PASS" if summary["false_verification"] == 0 else "FAIL",
        "designs": summary["unique_design_groups"],
        "representations": summary["backend_representations"],
        "trusted_receipts": summary["trusted_receipts"],
        "sql_units": summary["resource_accounting"]["total_sql_accounting_units"],
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
