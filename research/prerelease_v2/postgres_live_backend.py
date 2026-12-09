"""Trusted PostgreSQL boundaries for :mod:`prerelease_v2.live_product`.

The public workflow supplies opaque registration/incident/method handles.  SQL,
credentials, reference documents, signing keys, and PostgreSQL connections stay
inside this adapter.  Registrations are read only from an allowlisted local
directory and every source observation is made in a repeatable-read, read-only
transaction after catalog and role checks.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from psycopg import sql

from research.frozen_ranker_v1 import FrozenRankingService, RankingResult
from research.independent_engine_v1.broker import (
    ConnectorRegistry,
    IndependentEngineBroker,
)
from research.independent_engine_v1.public import (
    derive_public_candidates,
    digest as engine_digest,
    validate_public_incident,
)
from research.remediation_v2_core.contracts import validate_contract

from .impact import ReportMeasurementSpec, measure_downstream_impact
from .live_product import LiveProductDependencies
from .registration import (
    ConnectorRegistration,
    ContractDefinition,
    EXCEPTION_ISSUER,
    REFERENCE_ISSUER,
    SelectPlan,
    live_scan,
    load_allowlisted_registration,
    validate_catalog,
    validate_contract_definition,
    validate_public_registration_request,
    validate_reference_record,
    validate_select_plan,
    ReferenceValidationError,
)
from .typed_detection import cohort_digest, digest, document_digest


class PostgresLiveBackendError(ValueError):
    """The trusted boundary could not produce safely bound live evidence."""


ReferenceAuthority = Callable[
    [str, Mapping[str, str], datetime], Mapping[str, Any]
]
ExceptionAuthority = Callable[
    [str, Mapping[str, str], datetime], Mapping[str, Any] | None
]
ImpactPlanProvider = Callable[[str], Sequence[Mapping[str, Any]]]
ConnectionFactory = Callable[[], Any]
BrokerFactory = Callable[..., Any]


@dataclass(frozen=True)
class TrustedReferenceAuthority:
    """Private signing key plus an issuer that never sees observed source rows."""

    authority_key: bytes
    issuer: ReferenceAuthority

    def __post_init__(self) -> None:
        if not isinstance(self.authority_key, bytes) or len(self.authority_key) < 32:
            raise PostgresLiveBackendError("REFERENCE_AUTHORITY_KEY_MIN_32_BYTES")
        if not callable(self.issuer):
            raise PostgresLiveBackendError("REFERENCE_AUTHORITY_ISSUER_REQUIRED")

    def __call__(
        self, registration_id: str, binding: Mapping[str, str], now: datetime
    ) -> Mapping[str, Any]:
        return self.issuer(registration_id, binding, now)


@dataclass(frozen=True)
class TrustedExceptionAuthority:
    """Optional private authority for a metric-local authorized exception."""

    authority_key: bytes
    issuer: ExceptionAuthority

    def __post_init__(self) -> None:
        if not isinstance(self.authority_key, bytes) or len(self.authority_key) < 32:
            raise PostgresLiveBackendError("EXCEPTION_AUTHORITY_KEY_MIN_32_BYTES")
        if not callable(self.issuer):
            raise PostgresLiveBackendError("EXCEPTION_AUTHORITY_ISSUER_REQUIRED")

    def __call__(
        self, registration_id: str, binding: Mapping[str, str], now: datetime
    ) -> Mapping[str, Any] | None:
        return self.issuer(registration_id, binding, now)


@dataclass(frozen=True)
class PreparedRegistration:
    registration_id: str
    raw: Mapping[str, Any]
    connector: ConnectorRegistration
    catalog: Mapping[str, Any]
    detection_contract: ContractDefinition
    observed_plan: SelectPlan
    engine_contract: Mapping[str, Any]
    allowed_families: tuple[str, ...]
    registration_commitment_sha256: str


@dataclass(frozen=True)
class SourceCapture:
    prepared: PreparedRegistration
    source_role: str
    transaction_snapshot_commitment_sha256: str
    source_snapshot_id: str
    source_snapshot_commitment_sha256: str
    observation: Mapping[str, Any]
    role_evidence_commitment_sha256: str


@dataclass(frozen=True)
class PrivateObservation:
    capture: SourceCapture
    reference_record: Mapping[str, Any]
    scan_output: Mapping[str, Any]


def _plain(value: Any) -> Any:
    if isinstance(value, Decimal):
        return int(value) if value == value.to_integral_value() else format(
            value.normalize(), "f"
        )
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, tuple):
        return [_plain(item) for item in value]
    if isinstance(value, list):
        return [_plain(item) for item in value]
    return value


def _required_registration_shape(value: Mapping[str, Any]) -> None:
    expected = {
        "registration_id", "connector", "catalog", "detection_contract",
        "observed_plan", "engine_contract", "authorized_evidence",
        "allowed_families",
    }
    if (
        not isinstance(value, Mapping)
        or not expected <= set(value)
        or set(value) - expected - {"impact_reports"}
    ):
        raise PostgresLiveBackendError("LIVE_REGISTRATION_FIELDS_INVALID")
    if "impact_reports" in value and not isinstance(value["impact_reports"], list):
        raise PostgresLiveBackendError("LIVE_IMPACT_REPORTS_INVALID")
    families = value["allowed_families"]
    if (
        not isinstance(families, list)
        or not families
        or not set(map(str, families)) <= {"F01", "F02", "F03", "F04", "F05"}
    ):
        raise PostgresLiveBackendError("LIVE_ALLOWED_FAMILIES_INVALID")
    if not isinstance(value["authorized_evidence"], Mapping):
        raise PostgresLiveBackendError("LIVE_AUTHORIZED_EVIDENCE_INVALID")
    validate_contract(value["engine_contract"])


class PostgresLiveBackend:
    """Dependency provider for the canonical persisted live workflow.

    ``connection_factories`` is keyed by the broker-private ``credential_ref``
    stored in allowlisted JSON.  Neither the mapping nor its keys are returned
    by a public callback.  The reference authority receives only an identity
    binding and must return a separately approved record; it never receives the
    observed rows, which prevents a no-op "reference equals observation" oracle.
    """

    def __init__(
        self,
        registration_root: str | Path,
        connection_factories: Mapping[str, ConnectionFactory],
        reference_authority: TrustedReferenceAuthority,
        broker_signing_key: bytes,
        broker_budget_path: str | Path,
        *,
        exception_authority: TrustedExceptionAuthority | None = None,
        ranking_service: FrozenRankingService | None = None,
        impact_plan_provider: ImpactPlanProvider | None = None,
        broker_factory: BrokerFactory = IndependentEngineBroker,
        run_id: str = "20261207_unified_live_product_common_pool_closure_01",
        now: Callable[[], datetime] | None = None,
    ) -> None:
        self.registration_root = Path(registration_root).resolve()
        if not self.registration_root.is_dir():
            raise PostgresLiveBackendError("REGISTRATION_ROOT_INVALID")
        if not isinstance(connection_factories, Mapping) or not all(
            isinstance(key, str) and callable(factory)
            for key, factory in connection_factories.items()
        ):
            raise PostgresLiveBackendError("CONNECTION_FACTORY_REGISTRY_INVALID")
        if not isinstance(reference_authority, TrustedReferenceAuthority):
            raise PostgresLiveBackendError("REFERENCE_AUTHORITY_REQUIRED")
        if not isinstance(broker_signing_key, bytes) or len(broker_signing_key) < 32:
            raise PostgresLiveBackendError("BROKER_SIGNING_KEY_MIN_32_BYTES")
        self.connection_factories = dict(connection_factories)
        self.reference_authority = reference_authority
        if exception_authority is not None and not isinstance(
            exception_authority, TrustedExceptionAuthority
        ):
            raise PostgresLiveBackendError("EXCEPTION_AUTHORITY_INVALID")
        self.exception_authority = exception_authority
        self.broker_signing_key = broker_signing_key
        self.broker_budget_path = Path(broker_budget_path)
        self.ranking_service = ranking_service or FrozenRankingService()
        self.impact_plan_provider = impact_plan_provider
        self.broker_factory = broker_factory
        self.run_id = str(run_id)
        self.now = now or (lambda: datetime.now(timezone.utc))
        self._raw = self._load_registrations()
        self._private_observations: dict[str, PrivateObservation] = {}

    def dependencies(self) -> LiveProductDependencies:
        """Return the six trusted callbacks consumed by the state machine."""

        return LiveProductDependencies(
            register_catalog=self.register_catalog,
            scan=self.scan,
            reobserve=self.reobserve,
            generate_candidates=self.generate_candidates,
            broker_diagnose=self.broker_diagnose,
            measure_impact=self.measure_impact,
        )

    def _load_registrations(self) -> dict[str, dict[str, Any]]:
        result: dict[str, dict[str, Any]] = {}
        for path in sorted(self.registration_root.glob("*.json")):
            value = load_allowlisted_registration(path, self.registration_root)
            _required_registration_shape(value)
            registration_id = validate_public_registration_request({
                "registration_id": value["registration_id"]
            })
            if registration_id in result:
                raise PostgresLiveBackendError("REGISTRATION_ID_DUPLICATE")
            connector = ConnectorRegistration.from_mapping(value["connector"])
            if connector.credential_ref not in self.connection_factories:
                raise PostgresLiveBackendError(
                    "CONNECTION_FACTORY_MISSING:" + connector.credential_ref
                )
            result[registration_id] = dict(value)
        if not result:
            raise PostgresLiveBackendError("NO_ALLOWLISTED_REGISTRATIONS")
        return result

    def _raw_registration(self, registration_id: str) -> dict[str, Any]:
        registration_id = validate_public_registration_request({
            "registration_id": registration_id
        })
        try:
            return self._raw[registration_id]
        except KeyError as exc:
            raise PostgresLiveBackendError("REGISTRATION_NOT_ALLOWLISTED") from exc

    def _prepare(
        self, raw: Mapping[str, Any], observed_catalog: Mapping[str, Any]
    ) -> PreparedRegistration:
        connector = ConnectorRegistration.from_mapping(raw["connector"])
        catalog = validate_catalog(connector, raw["catalog"], observed_catalog)
        contract = validate_contract_definition(raw["detection_contract"], connector)
        observed_plan = validate_select_plan(
            raw["observed_plan"], connector, contract, catalog
        )
        if observed_plan.plan_id != contract.observed_plan_id:
            raise PostgresLiveBackendError("OBSERVED_PLAN_CONTRACT_MISMATCH")
        registration_id = str(raw["registration_id"])
        return PreparedRegistration(
            registration_id=registration_id,
            raw=dict(raw),
            connector=connector,
            catalog=catalog,
            detection_contract=contract,
            observed_plan=observed_plan,
            engine_contract=dict(raw["engine_contract"]),
            allowed_families=tuple(map(str, raw["allowed_families"])),
            registration_commitment_sha256=digest(raw),
        )

    @staticmethod
    def _execute_document(
        connection: Any, plan: SelectPlan
    ) -> dict[str, Any]:
        with connection.cursor() as cursor:
            cursor.execute(
                sql.SQL("SET LOCAL statement_timeout = {}").format(
                    sql.Literal(f"{int(plan.timeout_ms)}ms")
                )
            )
            cursor.execute(plan.statement)
            columns = [str(item.name) for item in cursor.description or ()]
            rows = [[_plain(item) for item in row] for row in cursor.fetchall()]
        if tuple(columns) != plan.result_columns:
            raise PostgresLiveBackendError("POSTGRES_RESULT_SCHEMA_MISMATCH")
        if len(rows) > plan.max_rows:
            raise PostgresLiveBackendError("POSTGRES_RESULT_ROW_CAP_EXCEEDED")
        return {"columns": columns, "rows": rows}

    @staticmethod
    def _catalog_and_content(
        connection: Any, connector: ConnectorRegistration,
        expected_catalog: Mapping[str, Any],
    ) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], str]:
        schema = connector.schema
        expected_tables = expected_catalog.get("tables", {})
        if not isinstance(expected_tables, Mapping) or not expected_tables:
            raise PostgresLiveBackendError("EXPECTED_CATALOG_TABLES_REQUIRED")
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT current_user,current_setting('transaction_read_only'),"
                "r.rolsuper,r.rolcreatedb,r.rolcreaterole,r.rolbypassrls "
                "FROM pg_roles AS r WHERE r.rolname=current_user"
            )
            role = cursor.fetchone()
            if not role or str(role[1]).lower() not in {"on", "true"}:
                raise PostgresLiveBackendError("SOURCE_TRANSACTION_NOT_READ_ONLY")
            if any(bool(value) for value in role[2:]):
                raise PostgresLiveBackendError("SOURCE_ROLE_PRIVILEGED")
            source_role = str(role[0])
            cursor.execute(
                "SELECT table_name,column_name,data_type,ordinal_position "
                "FROM information_schema.columns WHERE table_schema=%s "
                "ORDER BY table_name,ordinal_position",
                (schema,),
            )
            column_rows = cursor.fetchall()
            # information_schema hides constraint rows from a minimally
            # privileged SELECT-only role on some PostgreSQL versions.  The
            # read-only pg_catalog inventory is complete without granting
            # ownership or write privileges.
            cursor.execute(
                "SELECT c.relname,a.attname,k.ord "
                "FROM pg_index AS i "
                "JOIN pg_class AS c ON c.oid=i.indrelid "
                "JOIN pg_namespace AS n ON n.oid=c.relnamespace "
                "JOIN unnest(i.indkey) WITH ORDINALITY AS k(attnum,ord) ON TRUE "
                "JOIN pg_attribute AS a ON a.attrelid=c.oid AND a.attnum=k.attnum "
                "WHERE n.nspname=%s AND i.indisprimary "
                "ORDER BY c.relname,k.ord",
                (schema,),
            )
            key_rows = cursor.fetchall()
            cursor.execute(
                "SELECT has_schema_privilege(current_user,%s,'USAGE')", (schema,)
            )
            if cursor.fetchone() != (True,):
                raise PostgresLiveBackendError("SOURCE_SCHEMA_USAGE_DENIED")

            columns_by_table: dict[str, dict[str, str]] = {}
            for table, column, data_type, _ in column_rows:
                columns_by_table.setdefault(str(table), {})[str(column)] = str(data_type)
            keys_by_table: dict[str, list[str]] = {}
            for table, column, _ in key_rows:
                keys_by_table.setdefault(str(table), []).append(str(column))
            observed_tables: dict[str, Any] = {}
            content: dict[str, Any] = {}
            permission_rows: list[dict[str, Any]] = []
            for table, spec in expected_tables.items():
                table_name = str(table)
                qualified = f"{schema}.{table_name}"
                privileges: dict[str, bool] = {}
                for privilege in (
                    "SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE",
                    "REFERENCES", "TRIGGER",
                ):
                    cursor.execute(
                        "SELECT has_table_privilege(current_user,%s,%s)",
                        (qualified, privilege),
                    )
                    privileges[privilege] = bool(cursor.fetchone()[0])
                if not privileges["SELECT"] or any(
                    privileges[name] for name in privileges if name != "SELECT"
                ):
                    raise PostgresLiveBackendError(
                        "SOURCE_ROLE_NOT_SELECT_ONLY:" + table_name
                    )
                declared_columns = list(spec.get("columns", {}))
                declared_keys = list(spec.get("key_columns", []))
                query = sql.SQL("SELECT {} FROM {}.{} ORDER BY {}").format(
                    sql.SQL(",").join(map(sql.Identifier, declared_columns)),
                    sql.Identifier(schema), sql.Identifier(table_name),
                    sql.SQL(",").join(map(sql.Identifier, declared_keys)),
                )
                cursor.execute(query)
                rows = [[_plain(item) for item in row] for row in cursor.fetchall()]
                observed_tables[table_name] = {
                    "columns": columns_by_table.get(table_name, {}),
                    "key_columns": keys_by_table.get(table_name, []),
                    "row_count": len(rows),
                }
                content[table_name] = {
                    "columns": declared_columns,
                    "rows": rows,
                }
                permission_rows.append({
                    "table": table_name,
                    "select": True,
                    "write_privileges": False,
                })
        return (
            {"schema": schema, "tables": observed_tables},
            content,
            {"source_role": source_role, "tables": permission_rows},
            source_role,
        )

    def _in_source_snapshot(
        self,
        registration_id: str,
        operation: Callable[[Any, SourceCapture], Any] | None = None,
    ) -> tuple[SourceCapture, Any]:
        raw = self._raw_registration(registration_id)
        connector = ConnectorRegistration.from_mapping(raw["connector"])
        connection = self.connection_factories[connector.credential_ref]()
        try:
            try:
                connection.rollback()
            except Exception:
                pass
            with connection.cursor() as cursor:
                cursor.execute(
                    "BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY"
                )
                cursor.execute("SET LOCAL transaction_read_only=on")
                cursor.execute("SELECT txid_current_snapshot()::text")
                row = cursor.fetchone()
            if not row or not row[0]:
                raise PostgresLiveBackendError("TRANSACTION_SNAPSHOT_UNAVAILABLE")
            transaction_commitment = digest({
                "backend": "POSTGRESQL",
                "transaction_snapshot": str(row[0]),
                "registration_id": registration_id,
            })
            observed_catalog, content, role_evidence, source_role = (
                self._catalog_and_content(connection, connector, raw["catalog"])
            )
            prepared = self._prepare(raw, observed_catalog)
            catalog_commitment = str(prepared.catalog["catalog_commitment_sha256"])
            snapshot_commitment = digest({
                "catalog": catalog_commitment,
                "content": content,
            })
            snapshot_id = "ULCP-SNAPSHOT-" + snapshot_commitment[:32].upper()
            document = self._execute_document(connection, prepared.observed_plan)
            observation = {
                "plan_id": prepared.observed_plan.plan_id,
                "query_digest": prepared.observed_plan.query_digest,
                "snapshot_id": snapshot_id,
                "receipt_id": "ULCP-OBS-" + digest({
                    "plan": prepared.observed_plan.plan_id,
                    "snapshot": snapshot_commitment,
                    "document": document_digest(document),
                })[:32].upper(),
                "document": document,
            }
            capture = SourceCapture(
                prepared=prepared,
                source_role=source_role,
                transaction_snapshot_commitment_sha256=transaction_commitment,
                source_snapshot_id=snapshot_id,
                source_snapshot_commitment_sha256=snapshot_commitment,
                observation=observation,
                role_evidence_commitment_sha256=digest(role_evidence),
            )
            result = None if operation is None else operation(connection, capture)
            return capture, result
        finally:
            try:
                connection.rollback()
            finally:
                connection.close()

    def _ranking_compatibility(self) -> dict[str, Any]:
        status = self.ranking_service.status()
        result: dict[str, Any] = {}
        for method in ("P1", "P2"):
            row = status.get(method, {})
            available = row.get("available") is True
            result[method] = {
                "compatible": available,
                "model_sha256": row.get("model_sha256"),
                "reason": None if available else str(
                    row.get("error") or "MODEL_UNAVAILABLE"
                ),
            }
        return result

    def register_catalog(self, registration_id: str) -> Mapping[str, Any]:
        capture, _ = self._in_source_snapshot(registration_id)
        prepared = capture.prepared
        return {
            "registration_id": registration_id,
            "connector_id": prepared.connector.connector_id,
            "registration_commitment_sha256": (
                prepared.registration_commitment_sha256
            ),
            "catalog_commitment_sha256": str(
                prepared.catalog["catalog_commitment_sha256"]
            ),
            "contract_commitment_sha256": (
                prepared.detection_contract.commitment_sha256
            ),
            "method_compatibility": self._ranking_compatibility(),
            "source_role_read_only_verified": True,
            "source_role_evidence_commitment_sha256": (
                capture.role_evidence_commitment_sha256
            ),
        }

    def _reference(
        self, capture: SourceCapture, now: datetime
    ) -> Mapping[str, Any]:
        prepared = capture.prepared
        binding = {
            "issuer": REFERENCE_ISSUER,
            "authorization_id": "ULCP-REFERENCE-AUTHORITY",
            "connector_id": prepared.connector.connector_id,
            "snapshot_id": capture.source_snapshot_id,
            "contract_id": prepared.detection_contract.contract_id,
            "contract_version": prepared.detection_contract.version,
            "plan_id": prepared.detection_contract.reference_plan_id,
        }
        record = self.reference_authority(
            prepared.registration_id, binding, now
        )
        try:
            return validate_reference_record(
                record,
                self.reference_authority.authority_key,
                binding,
                now=now,
            )
        except ReferenceValidationError as exc:
            # Stale/expired reference is a typed detection outcome, not an
            # engine crash.  Signature, issuer and all non-time bindings still
            # fail here; live_scan repeats validation and emits UNKNOWN_STALE.
            if exc.code not in {
                "REFERENCE_SNAPSHOT_MISMATCH",
                "REFERENCE_EXPIRED_OR_NOT_YET_VALID",
            }:
                raise
            return dict(record)

    def _scan_capture(self, capture: SourceCapture) -> PrivateObservation:
        prepared = capture.prepared
        current = self.now().astimezone(timezone.utc)
        reference = self._reference(capture, current)
        authority_key = self.reference_authority.authority_key
        exception_record = None
        exception_key = None
        exception_authorization_id = None
        if self.exception_authority is not None:
            exception_binding = {
                "issuer": EXCEPTION_ISSUER,
                "authorization_id": "ULCP-EXCEPTION-AUTHORITY",
                "connector_id": prepared.connector.connector_id,
                "snapshot_id": capture.source_snapshot_id,
                "contract_id": prepared.detection_contract.contract_id,
                "contract_version": prepared.detection_contract.version,
                "metric_id": prepared.detection_contract.target_metric_id,
                "cohort_digest": cohort_digest(
                    capture.observation["document"],
                    prepared.detection_contract.result_key_columns,
                ),
            }
            exception_record = self.exception_authority(
                prepared.registration_id, exception_binding, current
            )
            if exception_record is not None:
                exception_key = self.exception_authority.authority_key
                exception_authorization_id = str(
                    exception_record.get("authorization_id", "")
                )
        result = live_scan(
            registration_commitment_sha256=(
                prepared.registration_commitment_sha256
            ),
            connector=prepared.connector,
            contract=prepared.detection_contract,
            observed_plan=prepared.observed_plan,
            reference_record=reference,
            reference_authority_key=authority_key,
            reference_authorization_id=str(reference["authorization_id"]),
            executor=lambda _plan: capture.observation,
            now=current,
            exception_record=exception_record,
            exception_authority_key=exception_key,
            exception_authorization_id=exception_authorization_id,
        )
        detection = result.detection.public_dict()
        observation_commitment = digest({
            "snapshot": capture.source_snapshot_commitment_sha256,
            "observed_plan": prepared.observed_plan.query_digest,
            "observed_document": detection.get("observed_digest"),
            "reference_document": reference.get("content_commitment_sha256"),
            "contract": prepared.detection_contract.commitment_sha256,
            "detection_state": detection.get("state"),
        })
        output = {
            "snapshot_commitment_sha256": (
                capture.source_snapshot_commitment_sha256
            ),
            "observation_commitment_sha256": observation_commitment,
            "transaction_snapshot_commitment_sha256": (
                capture.transaction_snapshot_commitment_sha256
            ),
            "catalog_commitment_sha256": str(
                prepared.catalog["catalog_commitment_sha256"]
            ),
            "contract_commitment_sha256": (
                prepared.detection_contract.commitment_sha256
            ),
            "source_role_evidence_commitment_sha256": (
                capture.role_evidence_commitment_sha256
            ),
            "source_snapshot_id": capture.source_snapshot_id,
            "detection": detection,
            "detection_state": detection["state"],
            "observed_plan_id": prepared.observed_plan.plan_id,
            "observed_query_commitment_sha256": prepared.observed_plan.query_digest,
            "observed_result_commitment_sha256": engine_digest(
                capture.observation["document"]
            ),
            "reference_id": reference["reference_id"],
            "reference_content_commitment_sha256": reference[
                "content_commitment_sha256"
            ],
            "reference_currently_authorized": (
                result.detection.reference_authorized
            ),
            "n6_enabled": False,
        }
        private = PrivateObservation(capture, reference, output)
        self._private_observations[observation_commitment] = private
        return private

    def scan(self, registration: Mapping[str, Any]) -> Mapping[str, Any]:
        registration_id = str(registration.get("registration_id", ""))
        capture, _ = self._in_source_snapshot(registration_id)
        if capture.prepared.registration_commitment_sha256 != registration.get(
            "registration_commitment_sha256"
        ):
            raise PostgresLiveBackendError("REGISTRATION_COMMITMENT_MISMATCH")
        return self._scan_capture(capture).scan_output

    def reobserve(
        self, registration: Mapping[str, Any], incident: Mapping[str, Any]
    ) -> Mapping[str, Any]:
        if registration.get("registration_id") != incident.get("registration_id"):
            raise PostgresLiveBackendError("REOBSERVATION_REGISTRATION_MISMATCH")
        return self.scan(registration)

    @staticmethod
    def _engine_state(detection_state: str) -> str:
        if detection_state == "TARGET_DISCREPANT":
            return "TARGET_DISCREPANT"
        if detection_state in {
            "PROTECTED_ONLY_DISCREPANCY", "OTHER_KPI_DISCREPANCY"
        }:
            return "TARGET_CLEAN_OTHER_DISCREPANCY"
        if detection_state in {"CLEAN", "VALID_EXCEPTION"}:
            return "NO_OBSERVED_DISCREPANCY_IN_SCOPE"
        return "UNKNOWN"

    def _private_for_scan(self, scan: Mapping[str, Any]) -> PrivateObservation:
        key = str(scan.get("observation_commitment_sha256", ""))
        private = self._private_observations.get(key)
        if private is None:
            registration_id = str(scan.get("registration_id", ""))
            if not registration_id:
                raise PostgresLiveBackendError(
                    "PRIVATE_OBSERVATION_REOBSERVATION_REQUIRED"
                )
            capture, _ = self._in_source_snapshot(registration_id)
            private = self._scan_capture(capture)
            if private.scan_output["observation_commitment_sha256"] != key:
                raise PostgresLiveBackendError("STALE_OBSERVATION_COMMITMENT")
        return private

    def _engine_incident(
        self,
        workflow_incident: Mapping[str, Any],
        *,
        include_reference: bool,
    ) -> dict[str, Any]:
        scan = workflow_incident["scan"]
        registration_id = str(workflow_incident["registration_id"])
        raw = self._raw_registration(registration_id)
        detection = scan["detection"]
        expected = None
        if include_reference:
            private = self._private_for_scan(scan)
            record = private.reference_record
            reference_document = record["reference_document"]
            expected = {
                "reference_id": record["reference_id"],
                "provenance": "BUSINESS_CONTRACT_RECONCILIATION",
                "columns": reference_document["columns"],
                "rows": reference_document["rows"],
                "digest": engine_digest(reference_document),
            }
        value = {
            "incident_id": str(workflow_incident["incident_id"]),
            "source": {
                "connector_id": raw["connector"]["connector_id"],
                "snapshot_id": scan["source_snapshot_id"],
                "snapshot_digest": scan["snapshot_commitment_sha256"],
                "catalog_digest": scan["catalog_commitment_sha256"],
                "source_type": raw["connector"]["source_type"],
            },
            "observed_sql": raw["observed_plan"]["statement"],
            "contract": raw["engine_contract"],
            "symptom": {
                "target_metric": raw["detection_contract"]["target_metric_id"],
                "state": self._engine_state(str(detection["state"])),
                "observed_result_digest": scan[
                    "observed_result_commitment_sha256"
                ],
                "authorized_expected_result": expected,
            },
            "authorized_evidence": raw["authorized_evidence"],
            "registration": {
                "plan_id": raw["observed_plan"]["plan_id"],
                "contract_version": raw["engine_contract"]["contract_id"],
                "registered_at_utc": "SERVER_ALLOWLISTED",
                "allowed_families": raw["allowed_families"],
            },
        }
        validate_public_incident(value)
        return value

    def generate_candidates(
        self, workflow_incident: Mapping[str, Any]
    ) -> Sequence[Mapping[str, Any]]:
        if str(workflow_incident["scan"]["detection"]["state"]) != "TARGET_DISCREPANT":
            return []
        public_incident = self._engine_incident(
            workflow_incident, include_reference=False
        )
        return derive_public_candidates(public_incident)

    @staticmethod
    def _ranking_dict(value: RankingResult) -> dict[str, Any]:
        return asdict(value)

    @staticmethod
    def _sanitize_proof(value: Mapping[str, Any]) -> dict[str, Any]:
        allowed = {
            "candidate_id", "assessment", "receipt_ids", "reason",
            "exact_identity", "candidate_local_edit",
            "unaffected_ast_paths_preserved", "target_was_discrepant",
            "target_recovered", "intervention_changed",
            "independent_reference", "protected_controls_passed",
            "upstream_evidence_complete", "all_alternatives_resolved",
            "declared_hypothesis_scope", "inventory_comparison",
            "compile_reason",
        }
        return {key: value[key] for key in allowed if key in value}

    @staticmethod
    def _sanitize_receipt(value: Mapping[str, Any]) -> dict[str, Any]:
        allowed = {
            "receipt_id", "action_id", "plan_id", "run_id", "session_id",
            "incident_id", "candidate_id", "contract_digest",
            "schema_digest", "cohort_digest", "metric_digest",
            "snapshot_digest", "template_digest", "query_digest",
            "ast_edit_digest", "role", "issuer", "execution_backend",
            "execution_status", "transaction_read_only",
            "transaction_isolation", "transaction_snapshot_id",
            "transaction_snapshot_digest", "transaction_scope",
            "issued_at_utc", "expires_at_utc", "result_columns",
            "result_row_count", "result_digest", "sql_executions", "wall_ms",
            "error_code", "parent_action_ids", "source_write_attempts",
            "signature_hmac_sha256",
        }
        return {key: value[key] for key in allowed if key in value}

    def broker_diagnose(
        self,
        workflow_incident: Mapping[str, Any],
        candidates: Sequence[Mapping[str, Any]],
        effective_method: str,
    ) -> Mapping[str, Any]:
        detection_state = str(workflow_incident["scan"]["detection"]["state"])
        terminal = {
            "CLEAN": "NO_OBSERVED_DISCREPANCY_IN_SCOPE",
            "VALID_EXCEPTION": "VALID_EXCEPTION",
            "PROTECTED_ONLY_DISCREPANCY": "TARGET_CLEAN_OTHER_DISCREPANCY",
            "OTHER_KPI_DISCREPANCY": "TARGET_CLEAN_OTHER_DISCREPANCY",
            "UNKNOWN_STALE": "UNKNOWN_STALE_REFERENCE",
        }
        if detection_state in terminal:
            if candidates:
                raise PostgresLiveBackendError("TERMINAL_STATE_CANDIDATES_FORBIDDEN")
            return {
                "status": "TERMINAL_DETECTION_DECISION",
                "verdict": terminal[detection_state],
                "reasons": ["TYPED_DETECTION_TERMINAL_STATE"],
                "proofs": [],
                "receipt_graph": {"valid": False, "reason": "NO_REPLAY_REQUIRED"},
                "receipts": [],
                "ranking_metadata": {
                    "requested_method": effective_method,
                    "effective_method": effective_method,
                    "ranker_can_set_verdict": False,
                },
                "verification_authority": "P0_BCRV_BROKER",
                "ranker_can_set_verdict": False,
                "source_write_attempts": 0,
                "candidate_count": 0,
                "raw_result_rows_exported": False,
            }
        public_incident = self._engine_incident(
            workflow_incident, include_reference=True
        )
        derived = derive_public_candidates(public_incident)
        derived_ids = [str(row["candidate_id"]) for row in derived]
        supplied_ids = [str(row["candidate_id"]) for row in candidates]
        if supplied_ids != derived_ids:
            raise PostgresLiveBackendError("CANDIDATE_COMMITMENT_MISMATCH")
        ranking = self.ranking_service.rank(
            effective_method,
            str(workflow_incident["incident_id"]),
            derived,
        )
        private = self._private_for_scan(workflow_incident["scan"])
        prepared = private.capture.prepared
        registry = ConnectorRegistry()
        registry.register(
            connector_id=prepared.connector.connector_id,
            snapshot_id=private.capture.source_snapshot_id,
            snapshot_digest=private.capture.source_snapshot_commitment_sha256,
            catalog_digest=str(prepared.catalog["catalog_commitment_sha256"]),
            source_type=prepared.connector.source_type,
            connection_factory=self.connection_factories[
                prepared.connector.credential_ref
            ],
        )
        broker = self.broker_factory(
            registry,
            self.broker_signing_key,
            self.broker_budget_path,
            run_id=self.run_id,
        )
        ranking_metadata = self._ranking_dict(ranking)
        session_id = "ULCP-BROKER-" + digest({
            "incident": workflow_incident["incident_id"],
            "observation": workflow_incident["scan"][
                "observation_commitment_sha256"
            ],
            "requested_method": ranking.requested_method,
        })[:24].upper()
        outcome = broker.diagnose(
            public_incident,
            session_id=session_id,
            candidate_order=ranking.ordered_candidate_ids,
            ranking_metadata=ranking_metadata,
        )
        return {
            "status": outcome.get("status"),
            "verdict": outcome.get("verdict"),
            "reasons": list(outcome.get("reasons", [])),
            "proofs": [
                self._sanitize_proof(row) for row in outcome.get("proofs", [])
            ],
            "receipt_graph": dict(outcome.get("receipt_graph", {})),
            "receipts": [
                self._sanitize_receipt(row)
                for row in outcome.get("receipts", [])
            ],
            "ranking_metadata": ranking_metadata,
            "verification_authority": "P0_BCRV_BROKER",
            "ranker_can_set_verdict": False,
            "source_write_attempts": outcome.get("source_write_attempts", 0),
            "candidate_count": len(derived),
            "raw_result_rows_exported": False,
        }

    def _impact_specs(
        self, capture: SourceCapture
    ) -> tuple[ReportMeasurementSpec, ...]:
        if self.impact_plan_provider is None:
            raw_specs = capture.prepared.raw.get("impact_reports", [])
        else:
            raw_specs = self.impact_plan_provider(
                capture.prepared.registration_id
            )
        if not isinstance(raw_specs, Sequence) or isinstance(raw_specs, (str, bytes)):
            raise PostgresLiveBackendError("IMPACT_PLAN_INVENTORY_INVALID")
        result: list[ReportMeasurementSpec] = []
        registered_ids = set(capture.prepared.detection_contract.report_plan_ids)
        for raw in raw_specs:
            if not isinstance(raw, Mapping):
                raise PostgresLiveBackendError("IMPACT_SPEC_INVALID")
            required = {
                "report_id", "baseline_plan", "counterfactual_plan",
                "key_columns", "metric_columns", "unit",
            }
            optional = {
                "unsupported_reason", "null_policy", "absolute_tolerance",
                "tolerance_unit",
            }
            if not required <= set(raw) or set(raw) - required - optional:
                raise PostgresLiveBackendError("IMPACT_SPEC_FIELDS_INVALID")
            baseline = validate_select_plan(
                raw["baseline_plan"], capture.prepared.connector,
                capture.prepared.detection_contract, capture.prepared.catalog,
            )
            counterfactual_raw = raw["counterfactual_plan"]
            counterfactual = None
            if counterfactual_raw is not None:
                counterfactual = validate_select_plan(
                    counterfactual_raw, capture.prepared.connector,
                    capture.prepared.detection_contract,
                    capture.prepared.catalog,
                )
            plan_ids = {baseline.plan_id}
            if counterfactual is not None:
                plan_ids.add(counterfactual.plan_id)
            if not plan_ids <= registered_ids:
                raise PostgresLiveBackendError(
                    "IMPACT_PLAN_NOT_DECLARED_BY_CONTRACT"
                )
            result.append(ReportMeasurementSpec(
                report_id=str(raw["report_id"]),
                baseline_plan=baseline,
                counterfactual_plan=counterfactual,
                key_columns=tuple(map(str, raw["key_columns"])),
                metric_columns=tuple(map(str, raw["metric_columns"])),
                unit=str(raw["unit"]),
                unsupported_reason=raw.get("unsupported_reason"),
                null_policy=str(raw.get("null_policy", "EXACT")),
                absolute_tolerance=raw.get("absolute_tolerance", 0),
                tolerance_unit=raw.get("tolerance_unit"),
            ))
        return tuple(result)

    def measure_impact(
        self, workflow_incident: Mapping[str, Any]
    ) -> Mapping[str, Any]:
        registration_id = str(workflow_incident["registration_id"])
        expected_snapshot = str(
            workflow_incident["scan"]["snapshot_commitment_sha256"]
        )

        def operation(connection: Any, capture: SourceCapture) -> Mapping[str, Any]:
            if capture.source_snapshot_commitment_sha256 != expected_snapshot:
                return {
                    "status": "NOT_MEASURED",
                    "reason": "STALE_IMPACT_SNAPSHOT",
                    "potential_reports": list(
                        capture.prepared.detection_contract.report_plan_ids
                    ),
                    "measured_affected_reports": [],
                    "measured_unaffected_reports": [],
                    "not_measured_reports": list(
                        capture.prepared.detection_contract.report_plan_ids
                    ),
                    "verdict_used_as_impact_evidence": False,
                }
            specs = self._impact_specs(capture)
            if not specs:
                potential = list(
                    capture.prepared.detection_contract.report_plan_ids
                )
                return {
                    "status": "NOT_MEASURED",
                    "reason": "REGISTERED_IMPACT_PLAN_SPEC_MISSING",
                    "potential_reports": potential,
                    "measured_affected_reports": [],
                    "measured_unaffected_reports": [],
                    "not_measured_reports": potential,
                    "verdict_used_as_impact_evidence": False,
                }

            def executor(plan: SelectPlan, role: str) -> Mapping[str, Any]:
                document = self._execute_document(connection, plan)
                return {
                    "plan_id": plan.plan_id,
                    "query_digest": plan.query_digest,
                    "snapshot_id": capture.source_snapshot_id,
                    "receipt_id": "ULCP-IMPACT-" + digest({
                        "plan": plan.plan_id,
                        "role": role,
                        "snapshot": capture.source_snapshot_commitment_sha256,
                        "document": document_digest(document),
                    })[:32].upper(),
                    "role": role,
                    "document": document,
                }

            return measure_downstream_impact(specs, executor)

        _, result = self._in_source_snapshot(registration_id, operation)
        return result
