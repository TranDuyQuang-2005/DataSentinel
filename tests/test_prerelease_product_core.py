from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

import pytest

from research.prerelease_v2.impact import (
    ImpactEvidenceError,
    ReportMeasurementSpec,
    measure_downstream_impact,
)
from research.prerelease_v2.registration import (
    CatalogValidationError,
    ConnectorRegistration,
    PlanValidationError,
    REFERENCE_ISSUER,
    EXCEPTION_ISSUER,
    ReferenceValidationError,
    RegistrationError,
    approve_reference,
    approve_exception,
    live_scan,
    load_allowlisted_registration,
    validate_catalog,
    validate_contract_definition,
    validate_public_registration_request,
    validate_reference_record,
    validate_exception_record,
    validate_select_plan,
)
from research.prerelease_v2.typed_detection import (
    DetectionState,
    VerifiedExceptionBinding,
    classify_detection,
    cohort_digest,
)
from scripts.run_unified_live_product_acceptance import SqlCounter, _cleanup


NOW = datetime(2026, 12, 7, 4, 0, tzinfo=timezone.utc)
AUTHORITY_KEY = b"R" * 32


class _CleanupCursor:
    def __init__(self, roles: set[str]) -> None:
        self.roles = roles
        self._exists = False

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def execute(self, statement, params=None):
        text = str(statement)
        if "SELECT EXISTS" in text:
            self._exists = str(params[0]) in self.roles
        elif "DROP ROLE" in text and "ulcp_event_reader_1207" in text:
            self.roles.discard("ulcp_event_reader_1207")
        elif "DROP ROLE" in text and "ulcp_service_reader_1207" in text:
            self.roles.discard("ulcp_service_reader_1207")
        return self

    def fetchone(self):
        return (self._exists,)


class _CleanupConnection:
    def __init__(self, roles: set[str]) -> None:
        self.roles = roles
        self.commits = 0

    def cursor(self):
        return _CleanupCursor(self.roles)

    def rollback(self):
        return None

    def commit(self):
        self.commits += 1


def test_demo_cleanup_is_idempotent_when_ephemeral_roles_are_already_absent() -> None:
    connection = _CleanupConnection(set())
    counter = SqlCounter()
    _cleanup(connection, counter)
    _cleanup(connection, counter)
    assert connection.commits == 2
    assert counter.failed == 0


def detection_contract() -> dict:
    return {
        "contract_id": "PRC2-SERVICE-CONTRACT",
        "contract_version": "V1",
        "target_metric_id": "labor",
        "protected_metric_ids": ["parts"],
        "result_key_columns": ["account_id", "ticket_id"],
        "metrics": [
            {
                "metric_id": "labor", "result_column": "labor_hours",
                "unit": "hours", "comparison": {"absolute_tolerance": 0},
            },
            {
                "metric_id": "parts", "result_column": "parts_cost",
                "unit": "cents", "comparison": {"absolute_tolerance": 0},
            },
            {
                "metric_id": "sla", "result_column": "sla_minutes",
                "unit": "minutes", "comparison": {"absolute_tolerance": 1},
            },
        ],
    }


def document(labor: int = 5, parts: int = 100, sla: int = 30) -> dict:
    return {
        "columns": ["account_id", "ticket_id", "labor_hours", "parts_cost", "sla_minutes"],
        "rows": [["A-1", "T-1", labor, parts, sla]],
    }


def connector() -> ConnectorRegistration:
    return ConnectorRegistration.from_mapping({
        "connector_id": "PRC2-CONNECTOR-A",
        "source_type": "SYNTHETIC_LOCAL",
        "schema": "prc2_product_a",
        "credential_ref": "PRC2-READONLY-A",
        "read_only": True,
    })


def expected_catalog() -> dict:
    return {
        "schema": "prc2_product_a",
        "tables": {
            "service_cards": {
                "columns": {"account_id": "text", "ticket_id": "text", "active": "boolean"},
                "key_columns": ["account_id", "ticket_id"],
                "cardinality": {"min": 1, "max": 100},
            },
            "service_metrics": {
                "columns": {
                    "account_id": "text", "ticket_id": "text", "labor_hours": "bigint",
                    "parts_cost": "bigint", "sla_minutes": "bigint",
                },
                "key_columns": ["account_id", "ticket_id"],
                "cardinality": {"min": 1, "max": 100},
            },
        },
    }


def observed_catalog() -> dict:
    return {
        "schema": "prc2_product_a",
        "tables": {
            "service_cards": {
                "columns": {"account_id": "text", "ticket_id": "text", "active": "boolean"},
                "key_columns": ["account_id", "ticket_id"], "row_count": 1,
            },
            "service_metrics": {
                "columns": {
                    "account_id": "text", "ticket_id": "text", "labor_hours": "bigint",
                    "parts_cost": "bigint", "sla_minutes": "bigint",
                },
                "key_columns": ["account_id", "ticket_id"], "row_count": 1,
            },
        },
    }


def contract_mapping() -> dict:
    return {
        "contract_id": "PRC2-SERVICE-CONTRACT",
        "version": "V1",
        "connector_id": "PRC2-CONNECTOR-A",
        "target_metric_id": "labor",
        "protected_metric_ids": ["parts"],
        "result_key_columns": ["account_id", "ticket_id"],
        "metrics": detection_contract()["metrics"],
        "observed_plan_id": "PRC2-OBSERVED-A",
        "reference_plan_id": "PRC2-REFERENCE-A",
        "report_plan_ids": ["PRC2-REPORT-A-BASE", "PRC2-REPORT-B-BASE"],
    }


def plan_mapping(
    plan_id: str = "PRC2-OBSERVED-A", role: str = "OBSERVED",
    statement: str | None = None,
) -> dict:
    return {
        "plan_id": plan_id,
        "role": role,
        "connector_id": "PRC2-CONNECTOR-A",
        "contract_id": "PRC2-SERVICE-CONTRACT",
        "contract_version": "V1",
        "statement": statement or (
            "SELECT m.account_id, m.ticket_id, m.labor_hours, m.parts_cost, m.sla_minutes "
            "FROM prc2_product_a.service_metrics AS m ORDER BY m.account_id, m.ticket_id"
        ),
        "result_columns": ["account_id", "ticket_id", "labor_hours", "parts_cost", "sla_minutes"],
        "max_rows": 100,
        "timeout_ms": 1000,
    }


def validated_core():
    conn = connector()
    catalog = validate_catalog(conn, expected_catalog(), observed_catalog())
    contract = validate_contract_definition(contract_mapping(), conn)
    plan = validate_select_plan(plan_mapping(), conn, contract, catalog)
    return conn, catalog, contract, plan


def reference_record(snapshot_id: str = "SNAPSHOT-001", document_value: dict | None = None) -> dict:
    return approve_reference({
        "reference_id": "PRC2-REF-A",
        "issuer": REFERENCE_ISSUER,
        "authorization_id": "PRC2-AUTH-A",
        "connector_id": "PRC2-CONNECTOR-A",
        "snapshot_id": snapshot_id,
        "contract_id": "PRC2-SERVICE-CONTRACT",
        "contract_version": "V1",
        "plan_id": "PRC2-REFERENCE-A",
        "issued_at_utc": (NOW - timedelta(minutes=5)).isoformat(),
        "expires_at_utc": (NOW + timedelta(minutes=30)).isoformat(),
        "reference_document": document_value or document(),
    }, AUTHORITY_KEY)


def test_detection_uses_contract_metric_identity_not_composite_key_position() -> None:
    result = classify_detection(
        document(labor=10), document(), detection_contract(),
        snapshot_matches=True, reference_authorized=True,
    )
    assert result.state is DetectionState.TARGET_DISCREPANT
    assert result.target_metric_id == "labor"
    assert result.target_result_column == "labor_hours"
    assert result.target_result_column != "ticket_id"


@pytest.mark.parametrize(
    ("observed", "state"),
    [
        (document(parts=101), DetectionState.PROTECTED_ONLY_DISCREPANCY),
        (document(sla=33), DetectionState.OTHER_KPI_DISCREPANCY),
        (document(sla=31), DetectionState.CLEAN),  # declared tolerance is one minute
        (document(), DetectionState.CLEAN),
    ],
)
def test_detection_separates_target_protected_other_and_clean(observed: dict, state: DetectionState) -> None:
    result = classify_detection(
        observed, document(), detection_contract(),
        snapshot_matches=True, reference_authorized=True,
    )
    assert result.state is state


def test_detection_valid_exception_and_stale_are_explicit() -> None:
    exception_binding = VerifiedExceptionBinding(
        evidence_id="EXCEPTION-POLICY-01",
        issuer=EXCEPTION_ISSUER,
        authorization_id="EXCEPTION-AUTH-01",
        policy_id="POLICY-LABOR-01",
        contract_id="PRC2-SERVICE-CONTRACT",
        contract_version="V1",
        metric_id="labor",
        cohort_digest=cohort_digest(
            document(labor=9), ("account_id", "ticket_id"),
        ),
        snapshot_id="SNAPSHOT-001",
    )
    exception = classify_detection(
        document(labor=9), document(), detection_contract(),
        snapshot_matches=True, reference_authorized=True,
        snapshot_id="SNAPSHOT-001", exception_binding=exception_binding,
    )
    stale = classify_detection(
        document(), document(), detection_contract(),
        snapshot_matches=False, reference_authorized=True,
    )
    assert exception.state is DetectionState.VALID_EXCEPTION
    assert exception.exception_evidence_id == "EXCEPTION-POLICY-01"
    assert stale.state is DetectionState.UNKNOWN_STALE


def test_detection_exception_is_metric_local_and_cannot_mask_unrelated_discrepancy() -> None:
    observed = document(labor=9, parts=101, sla=33)
    binding = VerifiedExceptionBinding(
        evidence_id="EXCEPTION-POLICY-02",
        issuer=EXCEPTION_ISSUER,
        authorization_id="EXCEPTION-AUTH-01",
        policy_id="POLICY-LABOR-01",
        contract_id="PRC2-SERVICE-CONTRACT",
        contract_version="V1",
        metric_id="labor",
        cohort_digest=cohort_digest(observed, ("account_id", "ticket_id")),
        snapshot_id="SNAPSHOT-001",
    )
    result = classify_detection(
        observed, document(), detection_contract(), snapshot_matches=True,
        reference_authorized=True, snapshot_id="SNAPSHOT-001",
        exception_binding=binding,
    )
    assert result.state is DetectionState.PROTECTED_ONLY_DISCREPANCY
    assert result.valid_exception is True
    assert result.protected_discrepant_metric_ids == ("parts",)
    assert result.other_discrepant_metric_ids == ("sla",)


def test_signed_exception_binds_authority_metric_cohort_snapshot_and_contract() -> None:
    observed = document(labor=9)
    value = approve_exception({
        "exception_id": "EXCEPTION-POLICY-03",
        "issuer": EXCEPTION_ISSUER,
        "authorization_id": "EXCEPTION-AUTH-01",
        "policy_id": "POLICY-LABOR-01",
        "connector_id": "PRC2-CONNECTOR-A",
        "snapshot_id": "SNAPSHOT-001",
        "contract_id": "PRC2-SERVICE-CONTRACT",
        "contract_version": "V1",
        "metric_id": "labor",
        "cohort_digest": cohort_digest(observed, ("account_id", "ticket_id")),
        "issued_at_utc": (NOW - timedelta(minutes=5)).isoformat(),
        "expires_at_utc": (NOW + timedelta(minutes=30)).isoformat(),
    }, AUTHORITY_KEY)
    expected = {
        "issuer": EXCEPTION_ISSUER,
        "authorization_id": "EXCEPTION-AUTH-01",
        "connector_id": "PRC2-CONNECTOR-A",
        "snapshot_id": "SNAPSHOT-001",
        "contract_id": "PRC2-SERVICE-CONTRACT",
        "contract_version": "V1",
        "cohort_digest": cohort_digest(observed, ("account_id", "ticket_id")),
    }
    binding = validate_exception_record(value, AUTHORITY_KEY, expected, now=NOW)
    assert binding.metric_id == "labor"
    forged = dict(value)
    forged["metric_id"] = "parts"
    with pytest.raises(ValueError, match="HMAC_INVALID"):
        validate_exception_record(forged, AUTHORITY_KEY, expected, now=NOW)


def test_catalog_validates_types_keys_and_cardinality() -> None:
    valid = validate_catalog(connector(), expected_catalog(), observed_catalog())
    assert valid["schema"] == "prc2_product_a"
    wrong_type = observed_catalog()
    wrong_type["tables"]["service_metrics"]["columns"]["parts_cost"] = "text"
    with pytest.raises(CatalogValidationError, match="COLUMN_TYPE_MISMATCH"):
        validate_catalog(connector(), expected_catalog(), wrong_type)
    wrong_count = observed_catalog()
    wrong_count["tables"]["service_metrics"]["row_count"] = 1000
    with pytest.raises(CatalogValidationError, match="CARDINALITY_OUT_OF_RANGE"):
        validate_catalog(connector(), expected_catalog(), wrong_count)


def test_registered_select_is_catalog_bound_and_unsafe_forms_fail_closed() -> None:
    conn, catalog, contract, plan = validated_core()
    assert plan.tables == ("service_metrics",)
    assert plan.role == "OBSERVED"
    cross_schema = plan_mapping(statement=(
        "SELECT m.account_id, m.ticket_id, m.labor_hours, m.parts_cost, m.sla_minutes "
        "FROM other_schema.service_metrics AS m"
    ))
    with pytest.raises(PlanValidationError, match="OUTSIDE_REGISTERED_CATALOG"):
        validate_select_plan(cross_schema, conn, contract, catalog)
    unsafe = plan_mapping(
        statement="SELECT pg_sleep(1) AS account_id, 'T' AS ticket_id, 1 AS labor_hours, 1 AS parts_cost, 1 AS sla_minutes FROM prc2_product_a.service_metrics AS m"
    )
    with pytest.raises(PlanValidationError, match="UNSAFE_FUNCTION"):
        validate_select_plan(unsafe, conn, contract, catalog)
    with pytest.raises(PlanValidationError, match="EXACTLY_ONE"):
        validate_select_plan(
            plan_mapping(statement=(
                "SELECT m.account_id, m.ticket_id, m.labor_hours, m.parts_cost, m.sla_minutes FROM prc2_product_a.service_metrics m; "
                "SELECT m.account_id, m.ticket_id, m.labor_hours, m.parts_cost, m.sla_minutes FROM prc2_product_a.service_metrics m"
            )), conn, contract, catalog,
        )


def test_public_registration_request_cannot_carry_sql_or_credentials() -> None:
    assert validate_public_registration_request({"registration_id": "PRC2-REG-A"}) == "PRC2-REG-A"
    with pytest.raises(RegistrationError, match="FIELDS_INVALID"):
        validate_public_registration_request({
            "registration_id": "PRC2-REG-A", "sql": "SELECT 1",
        })
    with pytest.raises(RegistrationError, match="FIELDS_INVALID"):
        validate_public_registration_request({
            "registration_id": "PRC2-REG-A", "password": "not-a-real-password",
        })


def test_local_registration_file_is_allowlisted_and_secret_free(tmp_path: Path) -> None:
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    value = {"registration_id": "PRC2-REG-A", "plans": [{"statement": "SELECT 1"}]}
    path = allowed / "registration.json"
    path.write_text(json.dumps(value), encoding="utf-8")
    assert load_allowlisted_registration(path, allowed) == value
    secret = allowed / "secret.json"
    secret.write_text(json.dumps({"password": "x"}), encoding="utf-8")
    with pytest.raises(RegistrationError, match="SECRET_OR_GOLD"):
        load_allowlisted_registration(secret, allowed)
    outside = tmp_path / "outside.json"
    outside.write_text("{}", encoding="utf-8")
    with pytest.raises(RegistrationError, match="OUTSIDE_ALLOWLIST"):
        load_allowlisted_registration(outside, allowed)


def test_reference_record_binds_authority_content_snapshot_contract_and_expiry() -> None:
    record = reference_record()
    expected = {
        "issuer": REFERENCE_ISSUER,
        "authorization_id": "PRC2-AUTH-A",
        "connector_id": "PRC2-CONNECTOR-A",
        "snapshot_id": "SNAPSHOT-001",
        "contract_id": "PRC2-SERVICE-CONTRACT",
        "contract_version": "V1",
        "plan_id": "PRC2-REFERENCE-A",
    }
    assert validate_reference_record(record, AUTHORITY_KEY, expected, now=NOW)["reference_id"] == "PRC2-REF-A"
    forged = json.loads(json.dumps(record))
    forged["reference_document"]["rows"][0][2] = 999
    with pytest.raises(ReferenceValidationError, match="HMAC_INVALID"):
        validate_reference_record(forged, AUTHORITY_KEY, expected, now=NOW)
    with pytest.raises(ReferenceValidationError, match="SNAPSHOT_MISMATCH"):
        validate_reference_record(record, AUTHORITY_KEY, {**expected, "snapshot_id": "SNAPSHOT-002"}, now=NOW)
    with pytest.raises(ReferenceValidationError, match="EXPIRED"):
        validate_reference_record(record, AUTHORITY_KEY, expected, now=NOW + timedelta(hours=1))


def test_live_scan_creates_deterministic_incident_from_commitments() -> None:
    conn, _catalog, contract, plan = validated_core()
    record = reference_record()

    def executor(_plan):
        return {
            "plan_id": plan.plan_id, "query_digest": plan.query_digest,
            "snapshot_id": "SNAPSHOT-001", "receipt_id": "RECEIPT-OBS-001",
            "document": document(labor=10),
        }

    first = live_scan(
        registration_commitment_sha256="a" * 64,
        connector=conn, contract=contract, observed_plan=plan,
        reference_record=record, reference_authority_key=AUTHORITY_KEY,
        reference_authorization_id="PRC2-AUTH-A", executor=executor, now=NOW,
    )
    second = live_scan(
        registration_commitment_sha256="a" * 64,
        connector=conn, contract=contract, observed_plan=plan,
        reference_record=record, reference_authority_key=AUTHORITY_KEY,
        reference_authorization_id="PRC2-AUTH-A", executor=executor, now=NOW,
    )
    assert first.incident_id == second.incident_id
    assert first.detection.state is DetectionState.TARGET_DISCREPANT
    assert first.observation_receipt_id == "RECEIPT-OBS-001"


def test_live_scan_stale_reference_is_unknown_not_a_verdict() -> None:
    conn, _catalog, contract, plan = validated_core()
    stale_record = reference_record(snapshot_id="SNAPSHOT-OLD")

    def executor(_plan):
        return {
            "plan_id": plan.plan_id, "query_digest": plan.query_digest,
            "snapshot_id": "SNAPSHOT-NEW", "receipt_id": "RECEIPT-OBS-STALE",
            "document": document(),
        }

    result = live_scan(
        registration_commitment_sha256="b" * 64,
        connector=conn, contract=contract, observed_plan=plan,
        reference_record=stale_record, reference_authority_key=AUTHORITY_KEY,
        reference_authorization_id="PRC2-AUTH-A", executor=executor, now=NOW,
    )
    assert result.detection.state is DetectionState.UNKNOWN_STALE
    assert result.detection.snapshot_matches is False


def report_plan(plan_id: str, role: str, table: str, metric_alias: str = "amount"):
    conn, catalog, contract, _ = validated_core()
    statement = (
        f"SELECT m.account_id, m.ticket_id, m.{metric_alias} AS metric_value "
        f"FROM prc2_product_a.{table} AS m ORDER BY m.account_id, m.ticket_id"
    )
    # The product catalog used above intentionally has only service_metrics.
    # Use the existing metric column so this remains a pure plan-identity test.
    statement = statement.replace(f"m.{metric_alias}", "m.parts_cost").replace(
        f"prc2_product_a.{table}", "prc2_product_a.service_metrics"
    )
    return validate_select_plan({
        **plan_mapping(plan_id=plan_id, role=role, statement=statement),
        "result_columns": ["account_id", "ticket_id", "metric_value"],
    }, conn, contract, catalog)


def test_impact_executes_distinct_queries_and_preserves_unaffected_control() -> None:
    a_base = report_plan("REPORT-A-BASE", "REPORT_BASELINE", "service_metrics", "parts_cost")
    a_after = replace(
        report_plan("REPORT-A-AFTER", "REPORT_COUNTERFACTUAL", "service_metrics", "parts_cost"),
        statement=report_plan("REPORT-A-AFTER-X", "REPORT_COUNTERFACTUAL", "service_metrics", "parts_cost").statement + " ",
        query_digest="1" * 64,
    )
    b_base = replace(report_plan("REPORT-B-BASE", "REPORT_BASELINE", "service_metrics", "parts_cost"), query_digest="2" * 64)
    b_after = replace(report_plan("REPORT-B-AFTER", "REPORT_COUNTERFACTUAL", "service_metrics", "parts_cost"), query_digest="3" * 64)
    specs = [
        ReportMeasurementSpec("REPORT-A", a_base, a_after, ("account_id", "ticket_id"), ("metric_value",), "cents"),
        ReportMeasurementSpec("REPORT-B", b_base, b_after, ("account_id", "ticket_id"), ("metric_value",), "cents"),
    ]
    calls: list[str] = []

    def executor(plan, role):
        calls.append(plan.plan_id)
        value = 100
        if plan.plan_id == "REPORT-A-AFTER":
            value = 80
        return {
            "plan_id": plan.plan_id, "query_digest": plan.query_digest,
            "snapshot_id": "SNAPSHOT-IMPACT-1",
            "receipt_id": "RECEIPT-" + plan.plan_id,
            "role": role,
            "document": {
                "columns": ["account_id", "ticket_id", "metric_value"],
                "rows": [["A-1", "T-1", value]],
            },
        }

    result = measure_downstream_impact(specs, executor)
    assert result["status"] == "PASS_IN_SCOPE"
    assert result["affected_reports"] == ["REPORT-A"]
    assert result["unaffected_reports"] == ["REPORT-B"]
    assert len(calls) == 4
    assert result["measurements"][0]["deltas"][0]["delta"] == "-20"


def test_impact_rejects_cloned_query_evidence_and_marks_unsupported_not_measured() -> None:
    baseline = report_plan("REPORT-C-BASE", "REPORT_BASELINE", "service_metrics", "parts_cost")
    counterfactual = replace(
        report_plan("REPORT-C-AFTER", "REPORT_COUNTERFACTUAL", "service_metrics", "parts_cost"),
        query_digest="4" * 64,
    )
    clone = replace(baseline, plan_id="REPORT-D-BASE")
    with pytest.raises(ImpactEvidenceError, match="CLONED_REPORT_BASELINE"):
        measure_downstream_impact([
            ReportMeasurementSpec("REPORT-C", baseline, counterfactual, ("account_id", "ticket_id"), ("metric_value",), "cents"),
            ReportMeasurementSpec("REPORT-D", clone, replace(counterfactual, plan_id="REPORT-D-AFTER", query_digest="5" * 64), ("account_id", "ticket_id"), ("metric_value",), "cents"),
        ], lambda _plan, _role: {})
    result = measure_downstream_impact([
        ReportMeasurementSpec(
            "REPORT-UNSUPPORTED", baseline, None, ("account_id", "ticket_id"),
            ("metric_value",), "cents", "SAFE_COUNTERFACTUAL_COMPILER_UNSUPPORTED",
        )
    ], lambda _plan, _role: pytest.fail("unsupported report must not execute"))
    assert result["status"] == "NOT_MEASURED"
    assert result["measurement_complete"] is False
