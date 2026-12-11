"""Unified local product for authorized source and contract onboarding.

The module deliberately reuses the Phase 06 adapters and canonical BCRV
broker.  It owns configuration, lifecycle and durable product state; it is not
a second verifier and never accepts a caller-provided verdict or causal label.
"""

from __future__ import annotations

from dataclasses import asdict
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
import secrets
import sqlite3
from typing import Any, Mapping, Sequence

import sqlglot
from sqlglot import exp

from research.frozen_ranker_v1 import FrozenRankingService
from research.independent_engine_v1.broker import ConnectorRegistry
from research.independent_engine_v1.public import derive_public_candidates, digest, validate_public_incident
from research.multisource_v1 import MultiSourceBCRVBroker
from scripts.run_phase06_cross_engine import ResourceLedger, build_public_incident


ID = re.compile(r"^[A-Za-z_][A-Za-z0-9_.:-]{0,127}$")
SOURCE_STATES = {"DRAFT", "VALIDATING", "ACTIVE", "FAILED_VALIDATION", "STALE_CATALOG", "REVOKED", "DISABLED"}
BACKENDS = {"POSTGRESQL", "DUCKDB", "PARQUET"}
FORBIDDEN_KEYS = {"password", "secret", "token", "dsn", "connection_string", "gold", "label", "correct_cause", "expected_verdict"}


class ProductError(ValueError):
    pass


def canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), default=str)


def commitment(value: Any) -> str:
    return sha256(canonical(value).encode("ascii")).hexdigest()


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def identifier(value: Any, field: str) -> str:
    text = str(value or "")
    if not ID.fullmatch(text):
        raise ProductError(field + "_INVALID")
    return text


def reject_forbidden(value: Any, prefix: str = "") -> None:
    if isinstance(value, Mapping):
        for key, child in value.items():
            name = str(key).lower()
            path = prefix + "." + name if prefix else name
            if name in FORBIDDEN_KEYS:
                raise ProductError("FORBIDDEN_FIELD:" + path)
            reject_forbidden(child, path)
    elif isinstance(value, (list, tuple)):
        for index, child in enumerate(value):
            reject_forbidden(child, f"{prefix}[{index}]")


def _literal(value: Any) -> str:
    if value is None:
        return "NULL"
    if isinstance(value, bool):
        return "TRUE" if value else "FALSE"
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)
    return "'" + str(value).replace("'", "''") + "'"


def compile_metric_plan(plan: Mapping[str, Any]) -> str:
    """Compile a small declarative read-only plan; raw SQL is not accepted."""

    if not isinstance(plan, Mapping) or set(plan) != {"from", "joins", "metrics", "group_by", "filters"}:
        raise ProductError("QUERY_PLAN_FIELDS_INVALID")
    root = plan["from"]
    if not isinstance(root, Mapping) or set(root) != {"table", "alias"}:
        raise ProductError("QUERY_PLAN_FROM_INVALID")
    table, alias = identifier(root["table"], "TABLE"), identifier(root["alias"], "ALIAS")
    metrics = plan["metrics"]
    if not isinstance(metrics, list) or not metrics:
        raise ProductError("QUERY_PLAN_METRICS_REQUIRED")
    projections: list[str] = []
    groups = plan["group_by"]
    if not isinstance(groups, list):
        raise ProductError("QUERY_PLAN_GROUP_INVALID")
    for column in groups:
        projections.append(identifier(column, "GROUP_COLUMN"))
    for row in metrics:
        if not isinstance(row, Mapping) or set(row) != {"aggregate", "column", "alias"}:
            raise ProductError("QUERY_PLAN_METRIC_INVALID")
        aggregate = str(row["aggregate"]).upper()
        if aggregate not in {"SUM", "COUNT", "MIN", "MAX"}:
            raise ProductError("QUERY_PLAN_AGGREGATE_UNSUPPORTED")
        column = "*" if row["column"] == "*" else identifier(row["column"], "METRIC_COLUMN")
        projections.append(f"{aggregate}({column}) AS {identifier(row['alias'], 'METRIC_ALIAS')}")
    joins: list[str] = []
    for row in plan["joins"]:
        if not isinstance(row, Mapping) or set(row) != {"type", "table", "alias", "left", "right"}:
            raise ProductError("QUERY_PLAN_JOIN_INVALID")
        kind = str(row["type"]).upper()
        if kind not in {"INNER", "LEFT"}:
            raise ProductError("QUERY_PLAN_JOIN_UNSUPPORTED")
        joins.append(f" {kind} JOIN {identifier(row['table'],'JOIN_TABLE')} {identifier(row['alias'],'JOIN_ALIAS')} ON {identifier(row['left'],'JOIN_LEFT')} = {identifier(row['right'],'JOIN_RIGHT')}")
    predicates: list[str] = []
    for row in plan["filters"]:
        if not isinstance(row, Mapping) or set(row) != {"column", "operator", "value"}:
            raise ProductError("QUERY_PLAN_FILTER_INVALID")
        operator = str(row["operator"]).upper()
        if operator not in {"=", "!=", "<", "<=", ">", ">="}:
            raise ProductError("QUERY_PLAN_FILTER_UNSUPPORTED")
        predicates.append(f"{identifier(row['column'],'FILTER_COLUMN')} {operator} {_literal(row['value'])}")
    statement = "SELECT " + ", ".join(projections) + f" FROM {table} {alias}" + "".join(joins)
    if predicates:
        statement += " WHERE " + " AND ".join(predicates)
    if groups:
        statement += " GROUP BY " + ", ".join(map(str, groups))
        # Result commitments are row-order sensitive.  A grouped metric plan
        # therefore receives a deterministic order on its declared grain so
        # baseline and broker sessions commit the same logical document.
        statement += " ORDER BY " + ", ".join(map(str, groups))
    parsed = sqlglot.parse(statement, read="postgres")
    if len(parsed) != 1 or parsed[0].find(exp.Select) is None:
        raise ProductError("QUERY_PLAN_COMPILE_FAILED")
    return parsed[0].sql(dialect="postgres")


def apply_business_window(
    plan: Mapping[str, Any],
    window: Mapping[str, Any] | None,
    *,
    column_field: str = "observed_column",
) -> dict[str, Any]:
    """Bind a resolved business window to a typed metric plan.

    Only an already-resolved half-open UTC range is accepted here.  The
    monitoring layer resolves friendly choices such as "today" before source
    execution.  Raw SQL fragments never enter this path.
    """

    result = {
        "from": dict(plan["from"]),
        "joins": [dict(row) for row in plan["joins"]],
        "metrics": [dict(row) for row in plan["metrics"]],
        "group_by": list(plan["group_by"]),
        "filters": [dict(row) for row in plan["filters"]],
    }
    if not window or str(window.get("type")) in {
        "REGISTERED_FULL_SCOPE", "REGISTERED_CONFIGURATION_SCOPE", "ALL_DATA",
    }:
        return result
    if str(window.get("type")) != "FIXED_RANGE":
        raise ProductError("BUSINESS_WINDOW_NOT_RESOLVED")
    required = {"type", "start_utc", "end_utc", column_field}
    if not required.issubset(window):
        raise ProductError("BUSINESS_WINDOW_FIELDS_INVALID")
    column = identifier(window[column_field], "BUSINESS_WINDOW_COLUMN")
    start = datetime.fromisoformat(str(window["start_utc"]).replace("Z", "+00:00"))
    end = datetime.fromisoformat(str(window["end_utc"]).replace("Z", "+00:00"))
    if start.tzinfo is None or end.tzinfo is None or start >= end:
        raise ProductError("BUSINESS_WINDOW_RANGE_INVALID")
    result["filters"].extend([
        {"column": column, "operator": ">=", "value": start.astimezone(timezone.utc).isoformat()},
        {"column": column, "operator": "<", "value": end.astimezone(timezone.utc).isoformat()},
    ])
    return result


class EnterpriseProduct:
    def __init__(self, state_path: str | Path, adapters: Mapping[str, Any], signing_key: bytes, *, credential_refs: Mapping[str, str] | None = None) -> None:
        self.path = Path(state_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.adapters = dict(adapters)
        self.credential_refs = dict(credential_refs or {})
        self.signing_key = signing_key
        self.ranker = FrozenRankingService()
        self._init()

    def _db(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path)
        connection.row_factory = sqlite3.Row
        return connection

    def _init(self) -> None:
        with self._db() as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS sources(source_id TEXT PRIMARY KEY, profile_json TEXT NOT NULL, catalog_json TEXT, status TEXT NOT NULL, updated_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS contracts(contract_key TEXT PRIMARY KEY, source_id TEXT NOT NULL, config_json TEXT NOT NULL, status TEXT NOT NULL, updated_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS investigations(investigation_id TEXT PRIMARY KEY, source_id TEXT NOT NULL, contract_key TEXT NOT NULL, evidence_json TEXT NOT NULL, created_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS sql_ledger(attempt_id TEXT PRIMARY KEY, run_id TEXT NOT NULL, source_id TEXT NOT NULL, stage TEXT NOT NULL, reserved INTEGER NOT NULL, completed INTEGER NOT NULL, failed INTEGER NOT NULL, adapter_attempt_delta INTEGER NOT NULL, detail TEXT, created_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS audit_events(event_id TEXT PRIMARY KEY, kind TEXT NOT NULL, object_id TEXT NOT NULL, detail_json TEXT NOT NULL, created_at TEXT NOT NULL);
            """)

    def _audit(self, kind: str, object_id: str, detail: Mapping[str, Any]) -> None:
        with self._db() as db:
            db.execute("INSERT INTO audit_events VALUES(?,?,?,?,?)", ("EV-" + secrets.token_hex(12).upper(), kind, object_id, canonical(detail), now()))

    def _stage(self, run_id: str, source_id: str, stage: str, call: Any) -> Any:
        attempt = "SQL-" + secrets.token_hex(12).upper()
        adapter = self.adapters[source_id]
        before = int(adapter.accounting_snapshot()["actual_sql_statement_attempts"])
        with self._db() as db:
            db.execute("INSERT INTO sql_ledger VALUES(?,?,?,?,?,?,?,?,?,?)", (attempt, run_id, source_id, stage, 1, 0, 0, 0, "RESERVED_BEFORE_BOUNDARY", now()))
        try:
            result = call()
        except Exception as exc:
            after = int(adapter.accounting_snapshot()["actual_sql_statement_attempts"])
            with self._db() as db:
                db.execute("UPDATE sql_ledger SET completed=1,failed=1,adapter_attempt_delta=?,detail=? WHERE attempt_id=?", (max(0, after-before), type(exc).__name__, attempt))
            raise
        after = int(adapter.accounting_snapshot()["actual_sql_statement_attempts"])
        with self._db() as db:
            db.execute("UPDATE sql_ledger SET completed=1,adapter_attempt_delta=?,detail=? WHERE attempt_id=?", (max(0, after-before), "COMPLETED", attempt))
        return result

    @staticmethod
    def _adapter_binding(adapter: Any) -> dict[str, Any]:
        """Return a public, deterministic identity for the actual adapter target.

        The value deliberately excludes credentials.  It prevents a registry
        profile from being rebound to another adapter/target after admission.
        """

        value: dict[str, Any] = {
            "connector_id": str(adapter.connector_id),
            "source_backend": str(adapter.capabilities.source_backend),
            "execution_backend": str(adapter.capabilities.execution_backend),
            "adapter_version": str(adapter.capabilities.adapter_version),
        }
        database_path = getattr(adapter, "database_path", None)
        parquet = getattr(adapter, "parquet", None)
        if database_path is not None:
            value["target_kind"] = "CANONICAL_LOCAL_FILE"
            value["target"] = str(Path(database_path).resolve())
        elif parquet is not None:
            value["target_kind"] = "REGISTERED_PARQUET_ROOT"
            value["target"] = str(Path(parquet.authorized_root).resolve())
            value["table_inventory_sha256"] = commitment({
                schema: {table: str(Path(path).resolve()) for table, path in sorted(tables.items())}
                for schema, tables in sorted(parquet.tables.items())
            })
        else:
            # PostgreSQL factories intentionally do not expose DSNs.  The
            # connector identity plus a backend-side approved-target token is
            # the public binding; the live source attestation is rechecked at
            # every execution.
            value["target_kind"] = "BACKEND_APPROVED_CONNECTION_FACTORY"
            value["target"] = str(adapter.connector_id)
        return value

    def add_authorized_adapter(self, source_id: str, adapter: Any, credential_ref: str) -> None:
        """Enroll an adapter created by a privileged, bounded local factory."""

        source_id = identifier(source_id, "SOURCE_ID")
        if source_id in self.adapters:
            raise ProductError("SOURCE_ADAPTER_ALREADY_EXISTS")
        if not isinstance(credential_ref, str) or not credential_ref.startswith("envfile:"):
            raise ProductError("EXTERNAL_CREDENTIAL_REFERENCE_REQUIRED")
        self.adapters[source_id] = adapter
        self.credential_refs[source_id] = credential_ref

    @staticmethod
    def _plan_relations(statement: str) -> set[str]:
        tree = sqlglot.parse_one(statement, read="postgres")
        return {("" if not table.db else table.db + ".") + table.name for table in tree.find_all(exp.Table)}

    def _execution_authorization(
        self,
        source_id: str,
        contract_id: str,
        version: str,
        run_id: str,
    ) -> tuple[dict[str, Any], dict[str, Any], Any, dict[str, Any]]:
        """Revalidate current source, contract and compiler binding.

        This method is called at execution time.  No authorization cached at
        contract-registration time is accepted as current authority.
        """

        profile, registered_catalog = self._source(source_id)
        adapter = self.adapters.get(source_id)
        if adapter is None:
            raise ProductError("SOURCE_ADAPTER_NOT_AUTHORIZED")
        actual_binding = self._adapter_binding(adapter)
        if commitment(actual_binding) != profile.get("adapter_binding_commitment_sha256"):
            raise ProductError("CURRENT_ADAPTER_BINDING_MISMATCH")
        if profile.get("credential_ref") != self.credential_refs.get(source_id):
            raise ProductError("CURRENT_CREDENTIAL_REFERENCE_MISMATCH")
        current_validation = self._stage(run_id, source_id, "EXECUTION_SOURCE_VALIDATION", adapter.validate_source)
        if current_validation.get("status") != "PASS":
            raise ProductError("CURRENT_SOURCE_VALIDATION_FAILED")
        current_catalog = self._stage(run_id, source_id, "EXECUTION_CATALOG_REVALIDATION", adapter.discover_catalog)
        if commitment(current_catalog) != profile.get("catalog_version") or commitment(current_catalog) != commitment(registered_catalog):
            raise ProductError("CURRENT_CATALOG_COMMITMENT_MISMATCH")
        actual_relations = {f"{row.get('schema')}.{row.get('table')}" for row in current_catalog.get("tables", [])}
        allowed = set(map(str, profile.get("allowed_relations", [])))
        if not allowed or allowed - actual_relations:
            raise ProductError("CURRENT_RELATION_AUTHORIZATION_INVALID")
        key = identifier(contract_id, "CONTRACT_ID") + ":" + identifier(version, "CONTRACT_VERSION")
        with self._db() as db:
            row = db.execute("SELECT config_json,status FROM contracts WHERE contract_key=? AND source_id=?", (key, source_id)).fetchone()
        if row is None or row[1] != "ACTIVE":
            raise ProductError("CONTRACT_NOT_ACTIVE")
        config = json.loads(row[0])
        if config.get("source_id") != source_id or config.get("version") != version:
            raise ProductError("CURRENT_CONTRACT_BINDING_MISMATCH")
        compiled = compile_metric_plan(config["query_plan"])
        if compiled != config.get("compiled_observed_sql"):
            raise ProductError("EXPECTED_COMPILED_SQL_SUBSTITUTION")
        if self._plan_relations(compiled) - allowed:
            raise ProductError("CURRENT_CONTRACT_RELATION_NOT_AUTHORIZED")
        _, adapter_plan = adapter.compile_plan(compiled)
        expected = commitment({"canonical_sql": compiled, "adapter_plan_commitment": adapter_plan})
        if expected != config.get("expected_compiled_plan_commitment_sha256"):
            raise ProductError("EXPECTED_COMPILED_PLAN_COMMITMENT_MISMATCH")
        authorization = {
            "source_status": profile["status"],
            "adapter_binding_commitment_sha256": commitment(actual_binding),
            "catalog_commitment_sha256": commitment(current_catalog),
            "contract_key": key,
            "contract_configuration_commitment_sha256": config["configuration_commitment_sha256"],
            "expected_compiled_plan_commitment_sha256": expected,
            "current_validation": current_validation,
            "revalidated_at_utc": now(),
        }
        return profile, config, adapter, authorization

    def register_source(self, profile: Mapping[str, Any]) -> dict[str, Any]:
        reject_forbidden(profile)
        required = {"source_id","display_name","backend_type","source_mode","authorized_owner","approved_target","allowed_database","allowed_schemas","allowed_relations","read_only_policy","resource_policy","credential_ref","registration_version"}
        if not isinstance(profile, Mapping) or set(profile) != required:
            raise ProductError("SOURCE_PROFILE_FIELDS_INVALID")
        source_id = identifier(profile["source_id"], "SOURCE_ID")
        backend = str(profile["backend_type"]).upper()
        if backend not in BACKENDS or source_id not in self.adapters:
            raise ProductError("SOURCE_ADAPTER_NOT_AUTHORIZED")
        if self.adapters[source_id].capabilities.source_backend != backend:
            raise ProductError("SOURCE_BACKEND_BINDING_MISMATCH")
        if profile["read_only_policy"] != "REQUIRED":
            raise ProductError("READ_ONLY_POLICY_REQUIRED")
        if not isinstance(profile["credential_ref"], str) or not profile["credential_ref"].startswith("envfile:"):
            raise ProductError("EXTERNAL_CREDENTIAL_REFERENCE_REQUIRED")
        if self.credential_refs and profile["credential_ref"] != self.credential_refs.get(source_id):
            raise ProductError("CREDENTIAL_REFERENCE_NOT_AUTHORIZED_FOR_SOURCE")
        normalized = dict(profile)
        normalized["status"] = "VALIDATING"
        normalized["registration_commitment_sha256"] = commitment(profile)
        run_id = "REGISTER-" + secrets.token_hex(8).upper()
        try:
            validation = self._stage(run_id, source_id, "SOURCE_VALIDATION", self.adapters[source_id].validate_source)
            catalog = self._stage(run_id, source_id, "CATALOG_DISCOVERY", self.adapters[source_id].discover_catalog)
            actual_relations = {f"{row.get('schema')}.{row.get('table')}" for row in catalog.get("tables", [])}
            if set(map(str, profile["allowed_relations"])) - actual_relations:
                raise ProductError("ALLOWED_RELATION_NOT_IN_ACTUAL_CATALOG")
            normalized["status"] = "ACTIVE"
            normalized["catalog_version"] = commitment(catalog)
            normalized["validation"] = validation
            normalized["adapter_binding"] = self._adapter_binding(self.adapters[source_id])
            normalized["adapter_binding_commitment_sha256"] = commitment(normalized["adapter_binding"])
        except Exception:
            normalized["status"] = "FAILED_VALIDATION"
            raise
        with self._db() as db:
            db.execute("INSERT OR REPLACE INTO sources VALUES(?,?,?,?,?)", (source_id, canonical(normalized), canonical(catalog), normalized["status"], now()))
        self._audit("SOURCE_REGISTERED", source_id, {"status": normalized["status"], "catalog_version": normalized["catalog_version"]})
        return self._public_source(normalized, catalog)

    @staticmethod
    def _public_source(profile: Mapping[str, Any], catalog: Mapping[str, Any] | None) -> dict[str, Any]:
        value = {key: item for key, item in profile.items() if key != "credential_ref"}
        value["credential"] = {"configured": bool(profile.get("credential_ref")), "value_exposed": False}
        value["catalog"] = catalog
        return value

    def sources(self) -> list[dict[str, Any]]:
        with self._db() as db:
            rows = db.execute("SELECT profile_json,catalog_json FROM sources ORDER BY source_id").fetchall()
        return [self._public_source(json.loads(row[0]), json.loads(row[1]) if row[1] else None) for row in rows]

    def revalidate_source(self, source_id: str) -> dict[str, Any]:
        profile, old_catalog = self._source(source_id)
        run_id = "REVALIDATE-" + secrets.token_hex(8).upper()
        new_catalog = self._stage(run_id, source_id, "CATALOG_REVALIDATION", self.adapters[source_id].discover_catalog)
        changed = commitment(new_catalog) != commitment(old_catalog)
        status = "STALE_CATALOG" if changed else "ACTIVE"
        profile["status"] = status
        if not changed:
            profile["catalog_version"] = commitment(new_catalog)
        with self._db() as db:
            db.execute("UPDATE sources SET profile_json=?,catalog_json=?,status=?,updated_at=? WHERE source_id=?", (canonical(profile),canonical(new_catalog),status,now(),source_id))
        self._audit("SOURCE_REVALIDATED", source_id, {"status":status,"catalog_changed":changed})
        return {"source_id":source_id,"status":status,"catalog_changed":changed,"investigation_allowed":not changed}

    def set_source_state(self, source_id: str, state: str) -> dict[str, Any]:
        state = str(state).upper()
        if state not in {"REVOKED", "DISABLED"}:
            raise ProductError("SOURCE_LIFECYCLE_TRANSITION_NOT_ALLOWED")
        with self._db() as db:
            row = db.execute("SELECT profile_json FROM sources WHERE source_id=?", (source_id,)).fetchone()
            if row is None: raise ProductError("SOURCE_NOT_FOUND")
            profile = json.loads(row[0]); profile["status"] = state
            db.execute("UPDATE sources SET profile_json=?,status=?,updated_at=? WHERE source_id=?", (canonical(profile),state,now(),source_id))
        self._audit("SOURCE_" + state, source_id, {"cached_authorization_reusable":False})
        return {"source_id":source_id,"status":state,"investigation_allowed":False}

    def _source(self, source_id: str) -> tuple[dict[str, Any], dict[str, Any]]:
        with self._db() as db:
            row = db.execute("SELECT profile_json,catalog_json,status FROM sources WHERE source_id=?", (source_id,)).fetchone()
        if row is None or row[2] != "ACTIVE":
            raise ProductError("SOURCE_NOT_ACTIVE")
        return json.loads(row[0]), json.loads(row[1])

    def register_contract(self, config: Mapping[str, Any]) -> dict[str, Any]:
        reject_forbidden(config)
        required = {"contract_id","version","display_name","business_domain","source_id","query_plan","canonical_contract","authorized_reference","authorized_evidence","allowed_families","limitations"}
        if not isinstance(config, Mapping) or set(config) != required:
            raise ProductError("CONTRACT_CONFIG_FIELDS_INVALID")
        source_id = identifier(config["source_id"], "SOURCE_ID")
        profile, _ = self._source(source_id)
        statement = compile_metric_plan(config["query_plan"])
        tree = sqlglot.parse_one(statement, read="postgres")
        allowed = set(map(str, profile["allowed_relations"]))
        observed = {("" if not table.db else table.db + ".") + table.name for table in tree.find_all(exp.Table)}
        if observed - allowed:
            raise ProductError("CONTRACT_RELATION_NOT_AUTHORIZED")
        self.adapters[source_id].compile_plan(statement)
        contract = dict(config)
        contract["compiled_observed_sql"] = statement
        _, adapter_plan = self.adapters[source_id].compile_plan(statement)
        contract["expected_compiled_plan_commitment_sha256"] = commitment({
            "canonical_sql": statement,
            "adapter_plan_commitment": adapter_plan,
        })
        contract["configuration_commitment_sha256"] = commitment(config)
        contract["status"] = "ACTIVE"
        key = identifier(config["contract_id"], "CONTRACT_ID") + ":" + identifier(config["version"], "CONTRACT_VERSION")
        with self._db() as db:
            db.execute("INSERT INTO contracts VALUES(?,?,?,?,?)", (key, source_id, canonical(contract), "ACTIVE", now()))
        self._audit("CONTRACT_ACTIVATED", key, {"source_id": source_id, "commitment": contract["configuration_commitment_sha256"]})
        return self._public_contract(contract)

    @staticmethod
    def _public_contract(contract: Mapping[str, Any]) -> dict[str, Any]:
        return {key: value for key, value in contract.items() if key not in {"authorized_reference", "authorized_evidence"}}

    def contracts(self) -> list[dict[str, Any]]:
        with self._db() as db:
            rows = db.execute("SELECT config_json FROM contracts ORDER BY contract_key").fetchall()
        return [self._public_contract(json.loads(row[0])) for row in rows]

    def detect(
        self,
        source_id: str,
        contract_id: str,
        version: str,
        *,
        authorized_reference: Mapping[str, Any] | None = None,
        reference_status: str = "AVAILABLE",
        trigger_type: str = "MANUAL",
        business_window: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Run D0 only; a clean result never invokes the canonical broker."""

        run_id = "P09B-DETECT-" + secrets.token_hex(10).upper()
        profile, config, adapter, authorization = self._execution_authorization(source_id, contract_id, version, run_id)
        key = identifier(contract_id, "CONTRACT_ID") + ":" + identifier(version, "CONTRACT_VERSION")
        reference = dict(authorized_reference or config["authorized_reference"])
        if reference_status != "AVAILABLE":
            raise ProductError("REFERENCE_NOT_AVAILABLE:" + str(reference_status))
        observed_plan = apply_business_window(config["query_plan"], business_window)
        observed_sql = compile_metric_plan(observed_plan)
        adapter.compile_plan(observed_sql)
        raw = {
            "incident_id": run_id,
            "observed_sql": observed_sql,
            "authorized_expected_result": reference,
            "contract": config["canonical_contract"],
            "authorized_evidence": config["authorized_evidence"],
        }
        ledger = ResourceLedger()
        incident, registration = self._stage(run_id, source_id, "DETECTION", lambda: build_public_incident(adapter, {}, raw, ledger))
        result = {
            "schema_version": "datasentinel-phase09b-detection-v1",
            "claim_status": "MEASURED",
            "check_id": "P09B-CHK-" + secrets.token_hex(9).upper(),
            "run_id": run_id,
            "trigger_type": str(trigger_type).upper(),
            "source_id": source_id,
            "contract_key": key,
            "detection_state": registration["state"],
            "reference_status": reference_status,
            "reference_commitment_sha256": commitment(reference),
            "expected": registration["expected"],
            "observed": registration["baseline"],
            "snapshot": registration["attestation"],
            "authorization": authorization,
            "business_window": dict(business_window or {"type": "REGISTERED_FULL_SCOPE"}),
            "windowed_observed_sql_commitment_sha256": commitment(observed_sql),
            "resource": {"adapter": adapter.accounting_snapshot(), "logical": ledger.summary()},
            "completed_at_utc": now(),
        }
        self._audit("DETECTION_COMPLETED", result["check_id"], {
            "run_id": run_id, "state": result["detection_state"], "broker_invoked": False,
        })
        return result

    def execute_reference_plan(
        self,
        source_id: str,
        contract_id: str,
        version: str,
        query_plan: Mapping[str, Any],
        *,
        business_window: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Execute an independently compiled typed reference query."""

        run_id = "P09B-REFERENCE-" + secrets.token_hex(10).upper()
        profile, _config, adapter, authorization = self._execution_authorization(
            source_id, contract_id, version, run_id,
        )
        statement = compile_metric_plan(apply_business_window(
            query_plan, business_window, column_field="reference_column",
        ))
        allowed = set(map(str, profile.get("allowed_relations", [])))
        if self._plan_relations(statement) - allowed:
            raise ProductError("REFERENCE_RELATION_NOT_AUTHORIZED")
        compiled, plan_sha = adapter.compile_plan(statement)
        session = self._stage(run_id, source_id, "REFERENCE_SESSION_OPEN", adapter.open_session)
        try:
            result = self._stage(
                run_id, source_id, "REFERENCE_QUERY",
                lambda: adapter.execute_readonly(session, statement),
            )
            return {
                "result": result.document(),
                "snapshot_id": session.snapshot_id,
                "compiled_plan_commitment_sha256": plan_sha,
                "compiled_sql_commitment_sha256": commitment(compiled),
                "result_commitment_sha256": result.result_sha256,
                "authorization": authorization,
                "business_window": dict(business_window or {"type": "REGISTERED_FULL_SCOPE"}),
                "completed_at_utc": now(),
            }
        finally:
            self._stage(run_id, source_id, "REFERENCE_SESSION_CLEANUP", lambda: adapter.cleanup(session))

    def detect_with_reference_plan(
        self,
        source_id: str,
        contract_id: str,
        version: str,
        reference_query_plan: Mapping[str, Any],
        *,
        trigger_type: str = "MANUAL",
        business_window: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Execute observed and independently defined reference plans on one snapshot."""

        run_id = "P09C-DETECT-" + secrets.token_hex(10).upper()
        profile, config, adapter, authorization = self._execution_authorization(
            source_id, contract_id, version, run_id,
        )
        del profile
        reference_sql = compile_metric_plan(apply_business_window(
            reference_query_plan, business_window, column_field="reference_column",
        ))
        observed_sql = compile_metric_plan(apply_business_window(
            config["query_plan"], business_window, column_field="observed_column",
        ))
        allowed = set(map(str, self._source(source_id)[0].get("allowed_relations", [])))
        if self._plan_relations(reference_sql) - allowed:
            raise ProductError("REFERENCE_RELATION_NOT_AUTHORIZED")
        if reference_sql == observed_sql:
            raise ProductError("SELF_REFERENCE_OR_LOGICALLY_EQUIVALENT_REFERENCE_REJECTED")
        reference_compiled, reference_plan_sha = adapter.compile_plan(reference_sql)
        observed_compiled, observed_plan_sha = adapter.compile_plan(observed_sql)
        session = self._stage(run_id, source_id, "CONSISTENT_DETECTION_SESSION_OPEN", adapter.open_session)
        try:
            reference = self._stage(
                run_id, source_id, "CONSISTENT_REFERENCE_QUERY",
                lambda: adapter.execute_readonly(session, reference_compiled),
            )
            observed = self._stage(
                run_id, source_id, "CONSISTENT_OBSERVED_QUERY",
                lambda: adapter.execute_readonly(session, observed_compiled),
            )
            expected_document, observed_document = reference.document(), observed.document()
            return {
                "schema_version": "datasentinel-phase09c-consistent-detection-v1",
                "claim_status": "MEASURED",
                "check_id": "P09C-CHK-" + secrets.token_hex(9).upper(),
                "run_id": run_id, "trigger_type": str(trigger_type).upper(),
                "source_id": source_id, "contract_key": contract_id + ":" + version,
                "detection_state": "NO_OBSERVED_DISCREPANCY_IN_SCOPE" if expected_document == observed_document else "TARGET_DISCREPANT",
                "reference_status": "AVAILABLE", "expected": expected_document,
                "observed": observed_document,
                "snapshot": {
                    **dict(session.source_attestation),
                    "transaction_snapshot_id": session.snapshot_id,
                    "observed_and_reference_same_session": True,
                },
                "authorization": authorization,
                "business_window": dict(business_window or {"type": "REGISTERED_FULL_SCOPE"}),
                "plan_bindings": {
                    "reference_compiled_sql_commitment_sha256": commitment(reference_compiled),
                    "reference_adapter_plan_commitment_sha256": reference_plan_sha,
                    "observed_compiled_sql_commitment_sha256": commitment(observed_compiled),
                    "observed_adapter_plan_commitment_sha256": observed_plan_sha,
                },
                "resource": {"adapter": adapter.accounting_snapshot()},
                "completed_at_utc": now(),
            }
        finally:
            self._stage(run_id, source_id, "CONSISTENT_DETECTION_SESSION_CLEANUP", lambda: adapter.cleanup(session))

    def investigate(
        self,
        source_id: str,
        contract_id: str,
        version: str,
        *,
        authorized_reference: Mapping[str, Any] | None = None,
        trigger_type: str = "MANUAL",
        business_window: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        run_id = "P09B-RUN-" + secrets.token_hex(10).upper()
        profile, config, adapter, authorization = self._execution_authorization(source_id, contract_id, version, run_id)
        key = identifier(contract_id, "CONTRACT_ID") + ":" + identifier(version, "CONTRACT_VERSION")
        observed_plan = apply_business_window(config["query_plan"], business_window)
        observed_sql = compile_metric_plan(observed_plan)
        adapter.compile_plan(observed_sql)
        raw = {
            "incident_id": run_id,
            "observed_sql": observed_sql,
            "authorized_expected_result": dict(authorized_reference or config["authorized_reference"]),
            "contract": config["canonical_contract"],
            "authorized_evidence": config["authorized_evidence"],
            "allowed_families": list(config["allowed_families"]),
        }
        ledger = ResourceLedger()
        incident, registration = self._stage(run_id, source_id, "DETECTION", lambda: build_public_incident(adapter, {}, raw, ledger))
        public = validate_public_incident(incident)
        candidates = derive_public_candidates(public)
        ranking = self.ranker.rank("P0", public.incident_id, candidates)
        attestation = registration["attestation"]
        registry = ConnectorRegistry()
        registry.register(connector_id=adapter.connector_id, snapshot_id=attestation["snapshot_id"], snapshot_digest=attestation["snapshot_digest"], catalog_digest=attestation["catalog_digest"], source_type="SYNTHETIC_LOCAL", connection_factory=adapter.open_session)
        budget = self.path.parent / "budgets" / (run_id + ".sqlite")
        budget.parent.mkdir(parents=True, exist_ok=True)
        broker = MultiSourceBCRVBroker(registry, self.signing_key, budget, run_id=run_id, execution_adapter=adapter)
        result = self._stage(run_id, source_id, "CANONICAL_BCRV", lambda: broker.diagnose(incident, session_id="P09A-" + secrets.token_hex(10).upper(), candidate_order=ranking.ordered_candidate_ids, ranking_metadata={"requested_method":"P0","effective_method":"P0","role":"VERIFICATION_AUTHORITY"}))
        selected = result.get("selected_candidate_id")
        chosen = next((candidate for candidate in candidates if candidate["candidate_id"] == selected), None)
        intervention = next((receipt for receipt in reversed(result.get("receipts", [])) if receipt.get("candidate_id") == selected and receipt.get("role") == "CANDIDATE_LOCAL_INTERVENTION"), None)
        # Render the actual configured dependency chain.  Nodes are not joined
        # by list position: every edge follows a typed relation alias, join,
        # filter, aggregation or metric dependency.
        query_plan = observed_plan
        contract_relations = list(config["canonical_contract"].get("relations", []))
        aliases = [str(query_plan["from"]["alias"])] + [str(row["alias"]) for row in query_plan["joins"]]
        relation_by_alias = {
            alias: relation for alias, relation in zip(aliases, contract_relations)
        }
        graph_nodes: list[dict[str, Any]] = []
        graph_edges: list[dict[str, Any]] = []
        last_by_alias: dict[str, str] = {}
        for alias, relation in relation_by_alias.items():
            node_id = "relation:" + str(relation["role"])
            role = str(relation["role"])
            graph_nodes.append({
                "id": node_id, "type": "RELATION", "label": relation["table"],
                "business_label": {
                    "primary": "Dữ liệu nghiệp vụ chính",
                    "detail_one": "Chi tiết nghiệp vụ thứ nhất",
                    "detail_two": "Chi tiết nghiệp vụ thứ hai",
                }.get(role, role.replace("_", " ").title()),
                "alias": alias, "provenance": "CONTRACT", "status": "NORMAL",
            })
            last_by_alias[alias] = node_id
        current = last_by_alias.get(str(query_plan["from"]["alias"]))
        for index, join in enumerate(query_plan["joins"]):
            join_id = f"operator:join:{index}"
            right_alias = str(join["alias"])
            status = "VERIFIED" if chosen and chosen.get("family") == "F03" and result.get("verdict") == "VERIFIED_IN_SCOPE" else (
                "SUSPECTED" if chosen and chosen.get("family") == "F03" else "NORMAL"
            )
            graph_nodes.append({
                "id": join_id, "type": "JOIN_OPERATOR", "label": "Kết hợp dữ liệu",
                "operator": str(join["type"]), "left_key": join["left"], "right_key": join["right"],
                "provenance": "TYPED_IR", "status": status,
            })
            if current:
                graph_edges.append({"from": current, "to": join_id, "type": "LEFT_INPUT", "provenance": "TYPED_IR"})
            if right_alias in last_by_alias:
                graph_edges.append({"from": last_by_alias[right_alias], "to": join_id, "type": "RIGHT_INPUT", "provenance": "TYPED_IR"})
            current = join_id
        if query_plan["filters"]:
            filter_id = "operator:filter"
            status = "VERIFIED" if chosen and chosen.get("family") == "F04" and result.get("verdict") == "VERIFIED_IN_SCOPE" else (
                "SUSPECTED" if chosen and chosen.get("family") == "F04" else "NORMAL"
            )
            graph_nodes.append({
                "id": filter_id, "type": "FILTER_OPERATOR", "label": "Lọc dữ liệu",
                "predicates": [dict(row) for row in query_plan["filters"]],
                "provenance": "TYPED_IR", "status": status,
            })
            if current:
                graph_edges.append({"from": current, "to": filter_id, "type": "FILTERS", "provenance": "TYPED_IR"})
            current = filter_id
        metric_contracts = {str(row["metric_id"]): row for row in config["canonical_contract"].get("metrics", [])}
        for index, metric in enumerate(query_plan["metrics"]):
            metric_id = str(metric["alias"])
            aggregate_id = f"operator:aggregate:{index}"
            graph_nodes.append({
                "id": aggregate_id, "type": "AGGREGATION_OPERATOR",
                "label": "Tính " + {"SUM":"tổng", "COUNT":"số lượng", "MIN":"giá trị nhỏ nhất", "MAX":"giá trị lớn nhất"}.get(str(metric["aggregate"]).upper(), "chỉ số"),
                "operator": str(metric["aggregate"]).upper(), "source_column": metric["column"],
                "provenance": "TYPED_IR", "status": "NORMAL",
            })
            if current:
                graph_edges.append({"from": current, "to": aggregate_id, "type": "AGGREGATES", "provenance": "TYPED_IR"})
            metric_node = "metric:" + metric_id
            contract_metric = metric_contracts.get(metric_id, {})
            graph_nodes.append({
                "id": metric_node, "type": "PROTECTED_METRIC" if metric_id in config["canonical_contract"].get("protected_metrics", []) else "TARGET_METRIC",
                "label": metric_id.replace("_", " ").title(),
                "business_label": (
                    "Chỉ số cần giữ đúng"
                    if metric_id in config["canonical_contract"].get("protected_metrics", [])
                    else "Chỉ số chính"
                ),
                "unit": contract_metric.get("unit"),
                "grain": contract_metric.get("grain"), "provenance": "CONTRACT", "status": "NORMAL",
            })
            graph_edges.append({"from": aggregate_id, "to": metric_node, "type": "PRODUCES", "provenance": "TYPED_IR"})
        evidence = {
            "schema_version":"datasentinel-phase09a-investigation-v1", "claim_status":"MEASURED",
            "investigation_id":"P09A-INV-" + secrets.token_hex(9).upper(), "run_id":run_id,
            "trigger_type":str(trigger_type).upper(),
            "source":{"source_id":source_id,"display_name":profile["display_name"],"backend":adapter.capabilities.source_backend,"execution_backend":adapter.capabilities.execution_backend,"snapshot_id":attestation["snapshot_id"],"snapshot_digest":attestation["snapshot_digest"]},
            "contract":{"contract_id":contract_id,"version":version,"display_name":config["display_name"],"business_domain":config["business_domain"],"commitment":config["configuration_commitment_sha256"]},
            "verification_authority":"P0_BCRV",
            "detection":{"state":registration["state"],"expected":registration["expected"],"observed":registration["baseline"],"reference_status":"AUTHORIZED_AVAILABLE"},
            "execution_authorization":authorization,
            "business_window":dict(business_window or {"type":"REGISTERED_FULL_SCOPE"}),
            "diagnostic_graph":{"nodes":graph_nodes,"edges":graph_edges,"provenance_complete":True},
            "candidates":[{key:candidate.get(key) for key in ("candidate_id","family","mechanism","operator_path","resolved_objects","relation_roles","technical_score")} for candidate in candidates],
            "verification":{"verdict":result.get("verdict"),"reasons":result.get("reasons",[]),"selected_candidate":chosen,"receipt_graph_valid":result.get("receipt_graph",{}).get("valid"),"transaction_snapshot_id":result.get("receipt_graph",{}).get("transaction_snapshot_id"),"trusted_receipt_ids":result.get("receipt_graph",{}).get("verified_receipt_ids",[]),"protected_constraints":next((proof.get("constraint_checks",[]) for proof in result.get("proofs",[]) if proof.get("candidate_id")==selected),[]),"alternatives":[{"candidate_id":proof.get("candidate_id"),"assessment":proof.get("assessment"),"reason":proof.get("reason")} for proof in result.get("proofs",[])],"observed_after":None if intervention is None else {"columns":intervention.get("result_columns"),"rows":intervention.get("result_rows")},"replay_semantics":"QUERY_LOCAL_CONTROLLED_TEST_SOURCE_NOT_MODIFIED"},
            "impact":{"status":"NOT_SUPPORTED" if adapter.capabilities.source_backend != "POSTGRESQL" else "NOT_MEASURED","reason":"NO_REGISTERED_DOWNSTREAM_REPORT_IN_PHASE09A_TRANSFER_SCOPE"},
            "resource":{"adapter":adapter.accounting_snapshot(),"broker_receipt_sql_attempts":sum(int(r.get("sql_executions",0)) for r in result.get("receipts",[]))},
            "limitations":config["limitations"] + ["EXPOSED_DEVELOPMENT_CONFIGURATION_TRANSFER_NOT_ENTERPRISE_PILOT","GSDR_NOT_ESTABLISHED","NO_SUPERIORITY_DEMONSTRATED"],
        }
        with self._db() as db:
            db.execute("INSERT INTO investigations VALUES(?,?,?,?,?)", (evidence["investigation_id"], source_id, key, canonical(evidence), now()))
        self._audit("INVESTIGATION_COMPLETED", evidence["investigation_id"], {"run_id":run_id,"verdict":evidence["verification"]["verdict"]})
        return evidence

    def investigation(self, investigation_id: str) -> dict[str, Any]:
        with self._db() as db:
            row = db.execute("SELECT evidence_json FROM investigations WHERE investigation_id=?", (investigation_id,)).fetchone()
        if row is None:
            raise ProductError("INVESTIGATION_NOT_FOUND")
        return json.loads(row[0])

    def dashboard(self) -> dict[str, Any]:
        with self._db() as db:
            source_rows = db.execute("SELECT status,COUNT(*) n FROM sources GROUP BY status").fetchall()
            contracts = db.execute("SELECT COUNT(*) FROM contracts WHERE status='ACTIVE'").fetchone()[0]
            total_investigations = db.execute("SELECT COUNT(*) FROM investigations").fetchone()[0]
            investigations = [json.loads(row[0]) for row in db.execute("SELECT evidence_json FROM investigations ORDER BY created_at DESC LIMIT 20")]
        return {"sources":{row[0]:row[1] for row in source_rows},"active_contracts":contracts,"investigation_count":total_investigations,"recent_result_count":len(investigations),"recent":[{"investigation_id":row["investigation_id"],"source":row["source"]["display_name"],"metric":row["contract"]["display_name"],"detection":row["detection"]["state"],"verdict":row["verification"]["verdict"]} for row in investigations],"research":{"p0":"VERIFICATION_AUTHORITY","p1_p2":"FROZEN_RANKING_ONLY","n4":"PARTIAL_RESEARCH_ONLY","n6":"OFF","cepe":"QUARANTINED","llm":"RESEARCH_ONLY_NOT_ADOPTED"}}

    def accounting(self) -> dict[str, Any]:
        with self._db() as db:
            row = db.execute("SELECT COUNT(*),COALESCE(SUM(adapter_attempt_delta),0),COALESCE(SUM(failed),0) FROM sql_ledger").fetchone()
        return {"reserved_stage_operations":row[0],"observed_adapter_sql_attempts":row[1],"failed_stage_operations":row[2],"coverage":"STAGE_RESERVATION_PLUS_ADAPTER_DELTA;INDIVIDUAL_BROKER_STATEMENTS_REPORTED_BY_RECEIPTS"}
