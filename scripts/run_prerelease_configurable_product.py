"""Exercise the locked configurable product lane on real local PostgreSQL.

This is exposed synthetic product acceptance, not a benchmark, pilot, or model
experiment.  Public calls contain only a registration handle; SQL and the
ephemeral read-only credential stay on the trusted local side.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import secrets
import time
from typing import Any, Mapping

import psycopg
from psycopg import sql

from research.full_scope_v1.pg_boundary import connect
from research.prerelease_v2.impact import ReportMeasurementSpec, measure_downstream_impact
from research.prerelease_v2.registration import (
    EXCEPTION_ISSUER,
    REFERENCE_ISSUER,
    ConnectorRegistration,
    SelectPlan,
    approve_exception,
    approve_reference,
    live_scan,
    load_allowlisted_registration,
    validate_catalog,
    validate_contract_definition,
    validate_public_registration_request,
    validate_select_plan,
)
from research.prerelease_v2.typed_detection import cohort_digest, digest


ROOT = Path(__file__).resolve().parents[1]
RUN_ID = "20261207_prerelease_research_product_ssiic_closure_v2_01"
REG_ROOT = ROOT / "mvp/registrations/prerelease_v2"
OUT = ROOT / "runs" / RUN_ID / "CONFIGURABLE_PRODUCT_POSTGRES_ACCEPTANCE.json"
ROLE = "prc2_product_reader_1207"
AUTHORITY_KEY = sha256(b"PRC2_LOCAL_REFERENCE_AUTHORITY_ACCEPTANCE_KEY").digest()


def _db_options() -> dict[str, Any]:
    password_path = Path(os.environ.get(
        "DS_FULL_SCOPE_DB_PASSWORD_FILE",
        str(ROOT / ".secrets/batch11_evaluator_password.txt"),
    ))
    return {
        "host": os.environ.get("DS_FULL_SCOPE_DB_HOST", "127.0.0.1"),
        "port": int(os.environ.get("DS_FULL_SCOPE_DB_PORT", "55432")),
        "dbname": os.environ.get("DS_FULL_SCOPE_DB_NAME", "datasentinel_n4"),
        "user": os.environ.get("DS_FULL_SCOPE_DB_USER", "n4_evaluator"),
        "password": password_path.read_text(encoding="utf-8").strip(),
        "connect_timeout": 5,
    }


def _reader_options(password: str) -> dict[str, Any]:
    value = _db_options()
    value.update({"user": ROLE, "password": password})
    return value


def _execute_plan(connection: psycopg.Connection[Any], plan: SelectPlan) -> tuple[dict[str, Any], int]:
    with connection.cursor() as cursor:
        cursor.execute(sql.SQL("SET LOCAL statement_timeout = {}").format(sql.Literal(plan.timeout_ms)))
        cursor.execute(plan.statement)
        columns = [str(item.name) for item in cursor.description or ()]
        rows = [list(item) for item in cursor.fetchall()]
    return {"columns": columns, "rows": rows}, 2


def _observed_catalog(connection: psycopg.Connection[Any], expected: Mapping[str, Any]) -> tuple[dict[str, Any], int]:
    schema = str(expected["schema"])
    tables = expected["tables"]
    observed: dict[str, Any] = {"schema": schema, "tables": {}}
    statements = 0
    with connection.cursor() as cursor:
        for table in tables:
            cursor.execute(
                "SELECT column_name,data_type FROM information_schema.columns "
                "WHERE table_schema=%s AND table_name=%s ORDER BY ordinal_position",
                (schema, table),
            )
            statements += 1
            columns = {str(row[0]): str(row[1]) for row in cursor.fetchall()}
            cursor.execute(
                "SELECT a.attname FROM pg_index i "
                "JOIN pg_class c ON c.oid=i.indrelid "
                "JOIN pg_namespace n ON n.oid=c.relnamespace "
                "JOIN unnest(i.indkey) WITH ORDINALITY AS k(attnum,ord) ON TRUE "
                "JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum=k.attnum "
                "WHERE n.nspname=%s AND c.relname=%s AND i.indisprimary ORDER BY k.ord",
                (schema, table),
            )
            statements += 1
            keys = [str(row[0]) for row in cursor.fetchall()]
            cursor.execute(sql.SQL("SELECT COUNT(*)::bigint FROM {}.{}").format(
                sql.Identifier(schema), sql.Identifier(table),
            ))
            statements += 1
            count = int(cursor.fetchone()[0])
            observed["tables"][table] = {
                "columns": columns, "key_columns": keys, "row_count": count,
            }
    return observed, statements


def _load_validate(path: Path, connection: psycopg.Connection[Any]) -> tuple[dict[str, Any], ConnectorRegistration, Any, dict[str, SelectPlan], dict[str, Any], int]:
    raw = load_allowlisted_registration(path, REG_ROOT)
    validate_public_registration_request({"registration_id": raw["registration_id"]})
    connector = ConnectorRegistration.from_mapping(raw["connector"])
    actual_catalog, sql_count = _observed_catalog(connection, raw["catalog"])
    catalog = validate_catalog(connector, raw["catalog"], actual_catalog)
    contract = validate_contract_definition(raw["contract"], connector)
    plans = {
        str(row["plan_id"]): validate_select_plan(row, connector, contract, catalog)
        for row in raw["plans"]
    }
    commitment = digest({
        "registration_id": raw["registration_id"],
        "connector": connector.public_dict(),
        "catalog": catalog["catalog_commitment_sha256"],
        "contract": contract.commitment_sha256,
        "plans": {name: plan.query_digest for name, plan in sorted(plans.items())},
    })
    return raw, connector, contract, plans, {"commitment": commitment, "catalog": catalog}, sql_count


def _scan(
    connection: psycopg.Connection[Any], connector: ConnectorRegistration,
    contract: Any, plans: Mapping[str, SelectPlan], registration_commitment: str,
    *, stale_reference: bool = False, valid_exception: bool = False,
) -> tuple[dict[str, Any], int]:
    connection.rollback()
    observed_plan = plans[contract.observed_plan_id]
    reference_plan = plans[contract.reference_plan_id]
    statements = 0
    with connection.cursor() as cursor:
        cursor.execute("BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        statements += 1
        cursor.execute("SELECT pg_current_snapshot()::text")
        statements += 1
        snapshot_id = str(cursor.fetchone()[0])
    reference_document, used = _execute_plan(connection, reference_plan)
    statements += used
    observed_document, used = _execute_plan(connection, observed_plan)
    statements += used
    reference_snapshot = "PRC2-STALE-SNAPSHOT" if stale_reference else snapshot_id
    now = datetime.now(timezone.utc)
    reference = approve_reference({
        "reference_id": "PRC2-REF-" + sha256(
            f"{connector.connector_id}:{snapshot_id}:{stale_reference}".encode()
        ).hexdigest()[:20].upper(),
        "issuer": REFERENCE_ISSUER,
        "authorization_id": "PRC2-AUTH-LOCAL",
        "connector_id": connector.connector_id,
        "snapshot_id": reference_snapshot,
        "contract_id": contract.contract_id,
        "contract_version": contract.version,
        "plan_id": reference_plan.plan_id,
        "issued_at_utc": (now - timedelta(minutes=1)).isoformat(),
        "expires_at_utc": (now + timedelta(hours=1)).isoformat(),
        "reference_document": reference_document,
    }, AUTHORITY_KEY)
    exception = None
    if valid_exception:
        exception = approve_exception({
            "exception_id": "PRC2-EXCEPTION-AUTH-01",
            "issuer": EXCEPTION_ISSUER,
            "authorization_id": "PRC2-EXCEPTION-AUTHORITY-01",
            "policy_id": "PRC2-POLICY-" + contract.target_metric_id.upper(),
            "connector_id": connector.connector_id,
            "snapshot_id": snapshot_id,
            "contract_id": contract.contract_id,
            "contract_version": contract.version,
            "metric_id": contract.target_metric_id,
            "cohort_digest": cohort_digest(
                observed_document, contract.result_key_columns,
            ),
            "issued_at_utc": (now - timedelta(minutes=1)).isoformat(),
            "expires_at_utc": (now + timedelta(hours=1)).isoformat(),
        }, AUTHORITY_KEY)

    def executor(plan: SelectPlan) -> Mapping[str, Any]:
        document = observed_document
        return {
            "plan_id": plan.plan_id,
            "query_digest": plan.query_digest,
            "snapshot_id": snapshot_id,
            "receipt_id": "PRC2-RCPT-" + sha256(
                f"{plan.plan_id}:{snapshot_id}:{digest(document)}".encode()
            ).hexdigest()[:24].upper(),
            "document": document,
        }

    result = live_scan(
        registration_commitment_sha256=registration_commitment,
        connector=connector, contract=contract, observed_plan=observed_plan,
        reference_record=reference, reference_authority_key=AUTHORITY_KEY,
        reference_authorization_id="PRC2-AUTH-LOCAL", executor=executor, now=now,
        exception_record=exception,
        exception_authority_key=AUTHORITY_KEY if exception is not None else None,
        exception_authorization_id=(
            "PRC2-EXCEPTION-AUTHORITY-01" if exception is not None else None
        ),
    )
    connection.rollback()
    statements += 1
    return {
        **result.public_dict(),
        "reference_id": reference["reference_id"],
        "reference_issuer": reference["issuer"],
        "reference_authorization_id": reference["authorization_id"],
        "reference_content_commitment_sha256": reference["content_commitment_sha256"],
        "reference_approval_hmac_present": bool(reference["approval_hmac_sha256"]),
    }, statements


def _mutate(admin: psycopg.Connection[Any], statement: str, params: tuple[Any, ...] = ()) -> int:
    with admin.cursor() as cursor:
        cursor.execute(statement, params)
    admin.commit()
    return 1


def main() -> int:
    started = time.perf_counter()
    password = secrets.token_urlsafe(32)
    sql_count = 0
    worlds: list[dict[str, Any]] = []
    registrations: list[dict[str, Any]] = []
    write_denial: dict[str, Any] = {"attempted": False, "denied": False}
    impact: dict[str, Any] = {"status": "NOT_MEASURED"}
    admin = connect(ROOT)
    try:
        with admin.cursor() as cursor:
            cursor.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(ROLE)))
            cursor.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier("prc2_product_service")))
            cursor.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier("prc2_product_event")))
            cursor.execute(sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(sql.Identifier(ROLE), sql.Literal(password)))
            sql_count += 4
            for schema in ("prc2_product_service", "prc2_product_event"):
                cursor.execute(sql.SQL("CREATE SCHEMA {} AUTHORIZATION CURRENT_USER").format(sql.Identifier(schema)))
                sql_count += 1
            cursor.execute("CREATE TABLE prc2_product_service.service_metrics(account_id text NOT NULL,ticket_id text NOT NULL,labor_hours bigint NOT NULL,parts_cost bigint NOT NULL,sla_minutes bigint NOT NULL,PRIMARY KEY(account_id,ticket_id))")
            cursor.execute("CREATE TABLE prc2_product_service.service_reference(LIKE prc2_product_service.service_metrics INCLUDING ALL)")
            for table in ("finance_current", "finance_counterfactual", "sla_current", "sla_counterfactual"):
                cursor.execute(sql.SQL("CREATE TABLE prc2_product_service.{}(account_id text NOT NULL,ticket_id text NOT NULL,metric_value bigint NOT NULL,PRIMARY KEY(account_id,ticket_id))").format(sql.Identifier(table)))
            cursor.execute("CREATE TABLE prc2_product_event.invoice_events(row_id integer PRIMARY KEY,event_key text NOT NULL,vendor text NOT NULL,amount bigint NOT NULL,tax bigint NOT NULL)")
            cursor.execute("CREATE TABLE prc2_product_event.invoice_reference(LIKE prc2_product_event.invoice_events INCLUDING ALL)")
            sql_count += 8
            cursor.execute("INSERT INTO prc2_product_service.service_reference VALUES('A-1','T-1',5,100,30)")
            cursor.execute("INSERT INTO prc2_product_service.service_metrics VALUES('A-1','T-1',10,100,30)")
            cursor.execute("INSERT INTO prc2_product_service.finance_current VALUES('A-1','T-1',100)")
            cursor.execute("INSERT INTO prc2_product_service.finance_counterfactual VALUES('A-1','T-1',80)")
            cursor.execute("INSERT INTO prc2_product_service.sla_current VALUES('A-1','T-1',30)")
            cursor.execute("INSERT INTO prc2_product_service.sla_counterfactual VALUES('A-1','T-1',30)")
            reference_rows = [(1, "INV-1", "V-A", 40, 4), (2, "INV-2", "V-A", 60, 6), (3, "INV-3", "V-B", 30, 3)]
            cursor.executemany("INSERT INTO prc2_product_event.invoice_reference VALUES(%s,%s,%s,%s,%s)", reference_rows)
            cursor.executemany("INSERT INTO prc2_product_event.invoice_events VALUES(%s,%s,%s,%s,%s)", reference_rows + [(4, "INV-1", "V-A", 40, 4)])
            sql_count += 6 + len(reference_rows) + len(reference_rows) + 1
            for schema in ("prc2_product_service", "prc2_product_event"):
                cursor.execute(sql.SQL("GRANT USAGE ON SCHEMA {} TO {}").format(sql.Identifier(schema), sql.Identifier(ROLE)))
                cursor.execute(sql.SQL("GRANT SELECT ON ALL TABLES IN SCHEMA {} TO {}").format(sql.Identifier(schema), sql.Identifier(ROLE)))
                sql_count += 2
        admin.commit()

        reader = psycopg.connect(**_reader_options(password))
        try:
            for filename in ("service_composite.json", "invoice_event.json"):
                raw, connector, contract, plans, attestation, used = _load_validate(REG_ROOT / filename, reader)
                sql_count += used
                registrations.append({
                    "registration_id": raw["registration_id"],
                    "connector": connector.public_dict(),
                    "contract_id": contract.contract_id,
                    "contract_version": contract.version,
                    "registration_commitment_sha256": attestation["commitment"],
                    "catalog_commitment_sha256": attestation["catalog"]["catalog_commitment_sha256"],
                    "plan_ids": sorted(plans),
                    "public_request_fields": ["registration_id"],
                    "sql_or_credentials_accepted_from_public": False,
                })
                if raw["registration_id"] == "PRC2-REG-SERVICE":
                    service = (connector, contract, plans, attestation["commitment"])
                else:
                    event = (connector, contract, plans, attestation["commitment"])

            result, used = _scan(reader, *service)
            sql_count += used
            worlds.append({"world_id": "PRC2-CONFIG-COMPOSITE-DISCREPANT", **result})
            sql_count += _mutate(admin, "UPDATE prc2_product_service.service_metrics SET labor_hours=5,parts_cost=100,sla_minutes=30")
            result, used = _scan(reader, *service)
            sql_count += used
            worlds.append({"world_id": "PRC2-CONFIG-COMPOSITE-CLEAN", **result})
            sql_count += _mutate(admin, "UPDATE prc2_product_service.service_metrics SET labor_hours=5,parts_cost=101,sla_minutes=30")
            result, used = _scan(reader, *service)
            sql_count += used
            worlds.append({"world_id": "PRC2-CONFIG-COMPOSITE-PROTECTED-ONLY", **result})

            result, used = _scan(reader, *event)
            sql_count += used
            worlds.append({"world_id": "PRC2-CONFIG-EVENT-DISCREPANT", **result})
            result, used = _scan(reader, *event, valid_exception=True)
            sql_count += used
            worlds.append({"world_id": "PRC2-CONFIG-EVENT-CLEAN-EXCEPTION", **result})
            sql_count += _mutate(admin, "DELETE FROM prc2_product_event.invoice_events WHERE row_id=4")
            result, used = _scan(reader, *event, stale_reference=True)
            sql_count += used
            worlds.append({"world_id": "PRC2-CONFIG-EVENT-INSUFFICIENT", **result})

            service_plans = service[2]
            specs = [
                ReportMeasurementSpec(
                    "FINANCE-REPORT", service_plans["PRC2-FINANCE-BASE"],
                    service_plans["PRC2-FINANCE-AFTER"],
                    ("account_id", "ticket_id"), ("metric_value",), "cents",
                ),
                ReportMeasurementSpec(
                    "SLA-REPORT", service_plans["PRC2-SLA-BASE"],
                    service_plans["PRC2-SLA-AFTER"],
                    ("account_id", "ticket_id"), ("metric_value",), "minutes",
                ),
            ]
            with reader.cursor() as cursor:
                cursor.execute("BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                cursor.execute("SELECT pg_current_snapshot()::text")
                snapshot = str(cursor.fetchone()[0])
                sql_count += 2

            def impact_executor(plan: SelectPlan, role: str) -> Mapping[str, Any]:
                nonlocal sql_count
                document, used_sql = _execute_plan(reader, plan)
                sql_count += used_sql
                return {
                    "plan_id": plan.plan_id, "query_digest": plan.query_digest,
                    "snapshot_id": snapshot,
                    "receipt_id": "PRC2-IMPACT-" + sha256(
                        f"{plan.plan_id}:{snapshot}:{digest(document)}".encode()
                    ).hexdigest()[:24].upper(),
                    "role": role, "document": document,
                }

            impact = measure_downstream_impact(specs, impact_executor)
            reader.rollback()
            sql_count += 1

            write_denial["attempted"] = True
            try:
                with reader.cursor() as cursor:
                    cursor.execute("UPDATE prc2_product_service.service_metrics SET labor_hours=999")
                reader.commit()
                write_denial["error"] = "UNEXPECTED_WRITE_SUCCESS"
            except psycopg.Error as exc:
                reader.rollback()
                write_denial.update({
                    "denied": True,
                    "sqlstate": exc.sqlstate,
                    "reason_class": type(exc).__name__,
                })
            sql_count += 1
        finally:
            reader.close()

        expected_states = {
            "PRC2-CONFIG-COMPOSITE-DISCREPANT": "TARGET_DISCREPANT",
            "PRC2-CONFIG-COMPOSITE-CLEAN": "CLEAN",
            "PRC2-CONFIG-COMPOSITE-PROTECTED-ONLY": "PROTECTED_ONLY_DISCREPANCY",
            "PRC2-CONFIG-EVENT-DISCREPANT": "TARGET_DISCREPANT",
            "PRC2-CONFIG-EVENT-CLEAN-EXCEPTION": "VALID_EXCEPTION",
            "PRC2-CONFIG-EVENT-INSUFFICIENT": "UNKNOWN_STALE",
        }
        state_matches = sum(
            row["detection"]["state"] == expected_states[row["world_id"]]
            for row in worlds
        )
        artifact = {
            "schema_version": "datasentinel-prerelease-configurable-product-acceptance-1.0.0",
            "claim_status": "MEASURED",
            "run_id": RUN_ID,
            "scope": "EXPOSED_SYNTHETIC_LOCAL_PRODUCT_ACCEPTANCE_NOT_BENCHMARK_OR_PILOT",
            "registrations": registrations,
            "worlds": worlds,
            "world_denominator": len(worlds),
            "expected_state_match_numerator": state_matches,
            "expected_state_match_denominator": len(worlds),
            "impact": impact,
            "write_access_negative_test": write_denial,
            "sql_executions_including_setup_catalog_scan_failures_cleanup": sql_count + 5,
            "product_public_sql_endpoint": False,
            "product_public_credential_endpoint": False,
            "reference_approval_server_side": True,
            "model_fit_or_update_count": 0,
            "n6_product_enabled": False,
            "diagnosis_broker_status": "NOT_YET_WIRED_CONFIGURABLE_CORE_ONLY",
            "rc_status": {
                "RC04": "PASS_IN_EXPOSED_CONFIGURABLE_SCOPE" if state_matches == len(worlds) else "FAIL",
                "RC05": "PASS_IN_LOCAL_SERVER_AUTHORITY_SCOPE",
                "RC06": "PASS_CORE_AND_POSTGRES_REGISTRATION",
                "RC07": "PARTIAL_LIVE_SCAN_PASS_BROKER_DIAGNOSIS_NOT_WIRED",
                "RC08": "PASS_IN_EXPOSED_CONFIGURABLE_SCOPE" if impact.get("status") == "PASS_IN_SCOPE" else "FAIL",
                "RC15": "PARTIAL_LOCAL_ONLY",
            },
            "wall_ms": round((time.perf_counter() - started) * 1000, 3),
        }
        OUT.parent.mkdir(parents=True, exist_ok=True)
        OUT.write_text(json.dumps(artifact, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps({
            "states": f"{state_matches}/{len(worlds)}", "impact": impact.get("status"),
            "write_denied": write_denial["denied"], "sql": artifact["sql_executions_including_setup_catalog_scan_failures_cleanup"],
        }, sort_keys=True))
        return 0 if state_matches == len(worlds) and impact.get("status") == "PASS_IN_SCOPE" and write_denial["denied"] else 1
    finally:
        try:
            with admin.cursor() as cursor:
                cursor.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier("prc2_product_service")))
                cursor.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier("prc2_product_event")))
                cursor.execute(sql.SQL("DROP OWNED BY {}").format(sql.Identifier(ROLE)))
                cursor.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(ROLE)))
            admin.commit()
        finally:
            admin.close()


if __name__ == "__main__":
    raise SystemExit(main())
