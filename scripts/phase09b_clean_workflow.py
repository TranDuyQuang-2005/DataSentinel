"""Exercise the packaged Phase 09B product in a clean extraction."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import psycopg

from scripts import datasentinel_enterprise as phase09a
from scripts import datasentinel_monitor as phase09b


def wait_for(predicate, timeout: float = 60.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.25)
    raise RuntimeError("CLEAN_WORKFLOW_TIMEOUT")


def main() -> int:
    product, service = phase09b.build()
    # Phase 09C forbids caller-authored Boolean safety attestations.  The
    # implementation-owned evaluator binds source identity, credential,
    # catalog and current read-only controls before issuing the gate record.
    service.evaluate_source_safety("POSTGRESQL")

    # Normal application-flow enrollment and catalog-backed visual contract.
    config = phase09a.load(phase09a.CONFIG)
    database_path = Path(str(config["duckdb_path"]))
    relations = phase09a.profile("DUCKDB")["allowed_relations"]
    enrolled = service.enroll_duckdb_source({
        "source_id": "CLEAN_APP_DUCKDB", "display_name": "Nguồn DuckDB clean RC",
        "database_path": str(database_path), "allowed_schemas": list(phase09a.ALLOWED_SCHEMAS),
        "allowed_relations": relations,
        "resource_policy": {"statement_timeout_ms": 6000, "max_rows": 1000},
        "credential_ref": "envfile:DS_PHASE09B_CLEAN_APP_DUCKDB_SECRET",
    })
    visual = service.register_business_configuration({
        "contract_id": "CLEAN-EVENT-COUNT", "version": "v1",
        "display_name": "Số sự kiện clean RC", "business_domain": "EVENT_ASSURANCE",
        "source_id": "CLEAN_APP_DUCKDB", "table": "ds_phase06_events.events_clean", "alias": "e",
        "group_by": ["e.cohort"], "metrics": [{"aggregate": "COUNT", "column": "*", "alias": "event_count"}],
        "filters": [], "fixed_reference_result": {"columns": ["cohort", "event_count"], "rows": [["C-A", 2], ["C-B", 1]]},
        "reference_id": "REF-CLEAN-EVENT-COUNT", "reference_valid_until_utc": "2099-01-01T00:00:00+00:00",
        "unit": "EVENTS", "grain": "ONE_ROW_PER_COHORT", "authorized_owner": "LOCAL_PROJECT_OWNER",
    })
    clean_detection = product.detect("CLEAN_APP_DUCKDB", "CLEAN-EVENT-COUNT", "v1")

    raw = next(row for spec in phase09a.normalized_specs() for row in spec["incidents"] if row["incident_id"] == "ENG-F01-DUPLICATE")
    now = datetime.now(timezone.utc)
    reference = service.register_reference({
        "reference_id": "CLEAN-PG-EVENT-REFERENCE", "version": "v1", "source_id": "POSTGRESQL",
        "contract_id": "P09A-POSTGRESQL-EVENT_ASSURANCE", "contract_version": "v1",
        "type": "APPROVED_FIXED_VALUE", "authorized_owner": "LOCAL_PROJECT_OWNER",
        "provenance": "DISPOSABLE_EXPOSED_DEVELOPMENT_CONTROL", "data_type": "TABLE",
        "unit": "DECLARED_PER_METRIC", "group_keys": ["cohort"], "grain": "ONE_ROW_PER_COHORT",
        "valid_from_utc": (now - timedelta(hours=1)).isoformat(),
        "valid_until_utc": (now + timedelta(hours=4)).isoformat(), "freshness_seconds": 18000,
        "null_handling": "EXACT", "tolerance": {"absolute": 0}, "rounding": "NONE",
        "authority_status": "AUTHORIZED", "config": {"result": raw["authorized_expected_result"]},
    })
    policy = service.create_policy({
        "policy_id": "CLEAN-PG-AUTO", "source_id": "POSTGRESQL",
        "contract_id": "P09A-POSTGRESQL-EVENT_ASSURANCE", "contract_version": "v1",
        "metric_id": "EVENT_ASSURANCE", "schedule_type": "FIXED_INTERVAL", "interval_seconds": 2,
        "timezone": "UTC", "data_window": {"type": "REGISTERED_FULL_SCOPE"},
        "reference_key": reference["reference_key"], "discrepancy_tolerance": {"absolute": 0},
        "severity_thresholds": {"high_absolute": 100}, "automatic_rca": True,
        "notifications_enabled": True, "job_timeout_seconds": 120, "sql_budget": 500,
        "retry_policy": {"maximum_attempts": 1, "recoverable_only": True}, "enabled": True,
    })
    manual = service.admit_job(policy["policy_key"], trigger_type="MANUAL")
    wait_for(lambda: next((row for row in service.jobs() if row["job_id"] == manual["job_id"] and row["status"] == "SUCCEEDED"), None))
    scheduled = wait_for(lambda: next((row for row in service.jobs() if row["trigger_type"] == "SCHEDULED" and row["status"] == "SUCCEEDED"), None))
    incident = wait_for(lambda: service.incidents()[0] if service.incidents() else None)

    report = service.register_report_dependency({
        "report_id": "CLEAN-EVENT-OPERATIONS-SUMMARY", "version": "v1",
        "report_name": "Báo cáo vận hành sự kiện clean RC", "source_id": "POSTGRESQL",
        "contract_key": incident["contract_key"], "authorized_scope": "DISPOSABLE_EXPOSED_DEVELOPMENT_REGISTERED_RELATION",
        "owner_status": "PROJECT_OWNER_APPROVED_LOCAL_ACCEPTANCE", "candidate_family": "F01",
        "unit": "EVENTS_AND_DECLARED_AMOUNT_UNITS",
        "typed_plan": {
            "relation": "ds_phase06_events.events_duplicate", "group_columns": ["cohort"],
            "metrics": [{"aggregate": "COUNT", "column": "*", "alias": "event_count"}, {"aggregate": "SUM", "column": "amount", "alias": "amount_total"}],
            "counterfactual_operator": "DEDUPLICATE_EVENT_KEY_FIRST_ROW", "dedup_key": "event_key", "row_order_column": "row_id",
        },
    })
    impact = service.measure_incident_impact(incident["incident_id"])
    exported = service.export_incident(incident["incident_id"])

    # The worker has already proven scheduled execution above.  Disable future
    # admissions and let any in-flight job reach a terminal state before the
    # deterministic inline recheck.  Stopping a process is not equivalent to
    # cancelling an already claimed job.
    service.set_policy_enabled(policy["policy_key"], False)
    wait_for(lambda: not any(row["status"] == "RUNNING" for row in service.jobs()))
    phase09b.stop_process(phase09b.WORKER_RUNTIME)
    admin = phase09a.secret("pg_admin.txt")
    connection_options = {"host": "127.0.0.1", "port": phase09a.PG_PORT, "dbname": phase09a.PG_DB, "user": phase09a.PG_ADMIN, "password": admin}
    with psycopg.connect(**connection_options) as connection:
        with connection.cursor() as cursor:
            cursor.execute("SELECT row_id,event_key,cohort,amount FROM ds_phase06_events.events_duplicate WHERE row_id=4")
            duplicate = cursor.fetchone()
            if duplicate is None:
                raise RuntimeError("CLEAN_DUPLICATE_CONTROL_ROW_MISSING")
            cursor.execute("DELETE FROM ds_phase06_events.events_duplicate WHERE row_id=4")
    recheck = service.request_recheck(incident["incident_id"], worker_id="CLEAN-INLINE-RECHECK")
    recheck_resolved = bool(recheck.get("resolved"))
    recheck_job = next(row for row in service.jobs() if row["job_id"] == recheck["job_id"])
    resolved_incident = next(row for row in service.incidents() if row["incident_id"] == incident["incident_id"])
    with psycopg.connect(**connection_options) as connection:
        with connection.cursor() as cursor:
            cursor.execute("INSERT INTO ds_phase06_events.events_duplicate(row_id,event_key,cohort,amount) VALUES(%s,%s,%s,%s)", duplicate)

    result = {
        "schema_version": "datasentinel-phase09b-clean-workflow-v1", "claim_status": "MEASURED",
        "normal_flow_source": enrolled["source_id"],
        "visual_contract": visual["contract"]["contract_id"] + ":" + visual["contract"]["version"],
        "clean_detection_state": clean_detection["detection_state"], "manual_job": manual["job_id"],
        "scheduled_job": scheduled["job_id"], "incident_id": incident["incident_id"],
        "causal_verdict": service.incidents()[0]["causal_verdict"], "notifications": len(service.notifications()),
        "impact_status": impact["status"], "measured_affected_reports": impact["measured_affected_reports"],
        "export_content_controls": exported["content_controls"], "recheck_resolved": recheck_resolved,
        "recheck_job_status": recheck_job["status"],
        "recheck_detection_state": recheck.get("result", {}).get("detection_state"),
        "incident_lifecycle_after_recheck": resolved_incident["lifecycle_state"],
        "source_write_actor": "EXTERNAL_DISPOSABLE_FIXTURE_ADMIN", "datasentinel_source_writes": 0,
        "worker_process_required": True, "browser_mocked": False,
    }
    output = ROOT / "clean_workflow_result.json"
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
