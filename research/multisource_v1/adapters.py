"""Concrete source and SQL execution adapters used by Phase 06.

The adapters expose observations, resource accounting and backend-bound
snapshot evidence.  They cannot issue ``VERIFIED_IN_SCOPE``; that authority
stays in :class:`MultiSourceBCRVBroker`, which reuses the canonical candidate,
compiler, protected-constraint and decision modules.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import date, datetime, time
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path
import re
import time as clock
from typing import Any, Callable, Iterable, Mapping, Sequence

import sqlglot
from sqlglot import exp


def canonical_bytes(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        default=str,
    ).encode("ascii")


def digest(value: Any) -> str:
    return sha256(canonical_bytes(value)).hexdigest()


def file_sha256(path: Path) -> str:
    value = sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def normalize_scalar(value: Any) -> Any:
    if isinstance(value, Decimal):
        return int(value) if value == value.to_integral_value() else format(value.normalize(), "f")
    if isinstance(value, (datetime, date, time)):
        return value.isoformat()
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, tuple):
        return [normalize_scalar(item) for item in value]
    if isinstance(value, list):
        return [normalize_scalar(item) for item in value]
    return value


@dataclass(frozen=True)
class ConnectorCapabilities:
    connector_contract_version: str
    source_backend: str
    execution_backend: str
    adapter_version: str
    sql_dialect: str
    supported_operators: tuple[str, ...]
    supported_types: tuple[str, ...]
    snapshot_semantics: str
    transaction_support: str
    replay_operations: tuple[str, ...]
    key_constraints: str
    source_mutability: str
    catalog_support: bool
    protected_metric_evaluation: bool
    cost_observability: tuple[str, ...]
    impact_analysis_support: bool


@dataclass(frozen=True)
class ExecutionResult:
    columns: tuple[str, ...]
    rows: tuple[tuple[Any, ...], ...]
    wall_ms: int
    compiled_sql: str
    compiled_plan_sha256: str
    result_sha256: str
    sql_units: int = 1

    def document(self) -> dict[str, Any]:
        return {
            "columns": list(self.columns),
            "rows": [list(row) for row in self.rows],
        }


@dataclass(frozen=True)
class ParquetRegistration:
    source_id: str
    authorized_root: Path
    tables: Mapping[str, Mapping[str, Path]]
    source_rights: str


class AdapterSession:
    def __init__(
        self, connection: Any, snapshot_id: str, adapter: "ExecutionAdapter",
        *, source_attestation: Mapping[str, Any] | None = None,
    ) -> None:
        self.connection = connection
        self.snapshot_id = snapshot_id
        self.adapter = adapter
        self.source_attestation = dict(source_attestation or {})
        self.closed = False

    def rollback(self) -> None:
        if self.closed:
            return
        try:
            self.adapter._count_sql("TRANSACTION_ROLLBACK")
            self.connection.rollback()
        except Exception:
            pass

    def close(self) -> None:
        if not self.closed:
            try:
                self.connection.close()
            finally:
                self.closed = True


class ExecutionAdapter:
    """Canonical connector contract; concrete adapters must fail closed."""

    capabilities: ConnectorCapabilities

    def _init_accounting(self) -> None:
        self._sql_statement_attempts = 0
        self._sql_statement_kinds: dict[str, int] = {}
        self._dispatch_observer: Callable[[str, int], None] | None = None

    def set_dispatch_observer(self, observer: Callable[[str, int], None] | None) -> None:
        """Attach a product-owned durable pre-dispatch reservation hook.

        The adapter remains unable to grant verdicts.  The hook is invoked
        before the accounting counter and before the corresponding boundary
        statement(s) are dispatched by concrete adapters.
        """

        self._dispatch_observer = observer

    def _count_sql(self, kind: str, units: int = 1) -> None:
        observer = getattr(self, "_dispatch_observer", None)
        if observer is not None:
            observer(str(kind), int(units))
        self._sql_statement_attempts = getattr(self, "_sql_statement_attempts", 0) + int(units)
        kinds = getattr(self, "_sql_statement_kinds", {})
        kinds[kind] = kinds.get(kind, 0) + int(units)
        self._sql_statement_kinds = kinds

    def accounting_snapshot(self) -> dict[str, Any]:
        return {
            "actual_sql_statement_attempts": getattr(self, "_sql_statement_attempts", 0),
            "by_kind": dict(sorted(getattr(self, "_sql_statement_kinds", {}).items())),
        }

    def discover_catalog(self) -> Mapping[str, Any]:
        raise NotImplementedError

    def get_schema(self) -> Mapping[str, Any]:
        return self.discover_catalog()

    def get_capabilities(self) -> Mapping[str, Any]:
        return asdict(self.capabilities)

    def validate_source(self) -> Mapping[str, Any]:
        raise NotImplementedError

    def open_session(self) -> AdapterSession:
        raise NotImplementedError

    def bind_snapshot(self, session: AdapterSession) -> str:
        return session.snapshot_id

    def attest_source(self) -> Mapping[str, Any]:
        raise NotImplementedError

    def compile_plan(self, statement: str) -> tuple[str, str]:
        raise NotImplementedError

    def create_replay_scope(self, session: AdapterSession) -> Mapping[str, Any]:
        return {
            "replay_scope": "QUERY_LOCAL_ISOLATED_INTERVENTION",
            "source_write_allowed": False,
            "snapshot_id": session.snapshot_id,
        }

    def execute_readonly(self, session: AdapterSession, statement: str) -> ExecutionResult:
        raise NotImplementedError

    def execute_replay(self, session: AdapterSession, statement: str) -> ExecutionResult:
        return self.execute_readonly(session, statement)

    def estimate_cost(self, statement: str) -> Mapping[str, int]:
        self._validated_select(statement)
        return {"sql_units": 1, "max_result_rows": 1000}

    def normalize_result(self, columns: Iterable[str], rows: Iterable[Iterable[Any]]) -> dict[str, Any]:
        return {
            "columns": [str(item) for item in columns],
            "rows": [[normalize_scalar(item) for item in row] for row in rows],
        }

    def cleanup(self, session: AdapterSession) -> None:
        session.rollback()
        session.close()

    def extract_subgraph(self, session: AdapterSession, plan: Any, **kwargs: Any) -> Any:
        """Execute the Phase 07 typed plan through this authorized adapter.

        Import is local to keep the Phase 06 connector usable without making
        CEPE a verdict authority or a dependency of candidate generation.
        """
        from research.cepe_v1.executor import execute_typed_extraction

        return execute_typed_extraction(self, session, plan, **kwargs)

    @staticmethod
    def _validated_select(statement: str) -> exp.Expression:
        try:
            parsed = sqlglot.parse(statement, read="postgres")
        except Exception as exc:
            raise ValueError("SQL_PARSE_ERROR") from exc
        if len(parsed) != 1 or parsed[0].find(exp.Select) is None:
            raise ValueError("EXACTLY_ONE_SELECT_REQUIRED")
        tree = parsed[0]
        forbidden_nodes = {
            "Insert", "Update", "Delete", "Create", "Drop", "Alter",
            "Command", "Copy", "Attach", "Detach", "Merge", "Grant",
            "Revoke", "Transaction", "Commit", "Rollback", "Pragma",
        }
        if any(type(node).__name__ in forbidden_nodes for node in tree.walk()):
            raise ValueError("READ_ONLY_SELECT_REQUIRED")
        forbidden_functions = {
            "READ_PARQUET", "PARQUET_SCAN", "READ_CSV", "READ_CSV_AUTO",
            "READ_JSON", "READ_TEXT", "GLOB", "PG_SLEEP", "DBLINK",
            "LO_IMPORT", "LO_EXPORT", "HTTPFS", "QUERY_TABLE",
        }
        for node in tree.find_all(exp.Anonymous):
            if node.name.upper() in forbidden_functions:
                raise ValueError("UNAUTHORIZED_EXTERNAL_OR_UNSAFE_FUNCTION")
        # SQLGlot represents some table-producing functions as ``Table``
        # nodes rather than ``Anonymous`` functions.  Enforce the same deny
        # list against the parsed statement text so those forms cannot bypass
        # the AST node-class check.
        if re.search(
            r"\b(?:read_parquet|parquet_scan|read_csv|read_csv_auto|read_json|"
            r"read_text|glob|pg_sleep|dblink|lo_import|lo_export|query_table)\s*\(",
            statement,
            flags=re.IGNORECASE,
        ):
            raise ValueError("UNAUTHORIZED_EXTERNAL_OR_UNSAFE_FUNCTION")
        return tree


class PostgresExecutionAdapter(ExecutionAdapter):
    """Least-privilege PostgreSQL observation and query-local replay lane."""

    def __init__(
        self,
        connection_factory: Callable[[], Any],
        *,
        connector_id: str,
        allowed_schemas: Sequence[str],
        source_rights: str,
        adapter_version: str = "phase07-postgres-2.0.0",
    ) -> None:
        self.connection_factory = connection_factory
        self.connector_id = str(connector_id)
        self.allowed_schemas = tuple(sorted(set(map(str, allowed_schemas))))
        self.source_rights = str(source_rights)
        self._init_accounting()
        if not self.allowed_schemas or not self.source_rights:
            raise ValueError("POSTGRES_SOURCE_SCOPE_REQUIRED")
        self.capabilities = ConnectorCapabilities(
            "1.0.0", "POSTGRESQL", "POSTGRESQL", adapter_version, "postgres",
            ("SELECT", "WHERE", "INNER_JOIN", "LEFT_JOIN", "GROUP_BY", "SUM", "COUNT", "DISTINCT"),
            ("INTEGER", "BIGINT", "NUMERIC", "DOUBLE", "TEXT", "BOOLEAN", "DATE", "TIMESTAMP", "TIMESTAMPTZ", "NULL"),
            "PINNED_REPEATABLE_READ_TRANSACTION_PLUS_SCOPED_EVIDENCE_COMMITMENTS", "REPEATABLE_READ_READ_ONLY",
            ("QUERY_LOCAL_AST_INTERVENTION",), "CATALOG_AND_CONTRACT_DECLARED",
            "READ_ONLY_SOURCE", True, True, ("sql_units", "wall_ms", "result_rows"), True,
        )

    def _catalog(self, connection: Any) -> dict[str, Any]:
        with connection.cursor() as cursor:
            self._count_sql("CATALOG_DISCOVERY")
            cursor.execute(
                "SELECT table_schema,table_name,column_name,data_type,is_nullable,ordinal_position "
                "FROM information_schema.columns WHERE table_schema = ANY(%s) "
                "ORDER BY table_schema,table_name,ordinal_position",
                (list(self.allowed_schemas),),
            )
            rows = cursor.fetchall()
        tables: dict[str, Any] = {}
        for schema, table, column, data_type, nullable, _ in rows:
            key = f"{schema}.{table}"
            tables.setdefault(key, {"schema": schema, "table": table, "columns": []})
            tables[key]["columns"].append({
                "name": column, "type": data_type, "nullable": nullable == "YES",
            })
        return {"tables": [tables[key] for key in sorted(tables)]}

    def discover_catalog(self) -> Mapping[str, Any]:
        connection = self.connection_factory()
        try:
            return self._catalog(connection)
        finally:
            connection.close()

    def validate_source(self) -> Mapping[str, Any]:
        connection = self.connection_factory()
        try:
            with connection.cursor() as cursor:
                self._count_sql("SOURCE_VALIDATION", 2)
                cursor.execute("SHOW transaction_read_only")
                readonly = str(cursor.fetchone()[0]).lower() == "on"
                cursor.execute("SELECT current_user,current_database(),version()")
                identity = cursor.fetchone()
            if not readonly:
                raise RuntimeError("POSTGRES_SOURCE_ROLE_NOT_READ_ONLY")
            return {
                "status": "PASS", "read_only": True,
                "current_user": str(identity[0]), "database": str(identity[1]),
                "engine_version": str(identity[2]),
            }
        finally:
            connection.close()

    def _registration_attestation(self, connection: Any) -> Mapping[str, Any]:
        catalog = self._catalog(connection)
        with connection.cursor() as cursor:
            self._count_sql("SOURCE_REGISTRATION_IDENTITY")
            cursor.execute("SELECT current_user,current_database(),version()")
            identity = cursor.fetchone()
        commitment = {
            "connector_id": self.connector_id,
            "source_backend": "POSTGRESQL",
            "catalog_sha256": digest(catalog),
            "source_rights_sha256": digest(self.source_rights),
            "allowed_schemas": list(self.allowed_schemas),
            "database": str(identity[1]),
            "engine_version": str(identity[2]),
            "attestation_semantics": "SOURCE_REGISTRATION_AND_CATALOG_NOT_FULL_CONTENT",
        }
        return {
            **commitment,
            "snapshot_id": "PG-" + digest(commitment)[:32].upper(),
            "snapshot_digest": digest(commitment),
            "catalog": catalog,
            "catalog_digest": digest(catalog),
            "full_table_rows_fetched": 0,
            "content_commitment_scope": "SCOPED_QUERY_RESULTS_BOUND_TO_PINNED_TRANSACTION",
        }

    def attest_source(self) -> Mapping[str, Any]:
        connection = self.connection_factory()
        try:
            return self._registration_attestation(connection)
        finally:
            connection.close()

    def open_session(self) -> AdapterSession:
        connection = self.connection_factory()
        try:
            self._count_sql("TRANSACTION_ROLLBACK")
            connection.rollback()
        except Exception:
            pass
        with connection.cursor() as cursor:
            self._count_sql("SNAPSHOT_BEGIN", 3)
            cursor.execute("BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            cursor.execute("SET LOCAL transaction_read_only=on")
            cursor.execute("SELECT txid_current_snapshot()::text")
            row = cursor.fetchone()
        if not row or not row[0]:
            connection.close()
            raise RuntimeError("POSTGRES_SNAPSHOT_UNAVAILABLE")
        # Registration, catalog and transaction snapshot are observed on the
        # same pinned connection used by all investigation/replay queries.
        attestation = self._registration_attestation(connection)
        token = str(row[0]) + ":" + str(attestation["snapshot_digest"])
        return AdapterSession(connection, token, self, source_attestation=attestation)

    def compile_plan(self, statement: str) -> tuple[str, str]:
        tree = self._validated_select(statement)
        for table in tree.find_all(exp.Table):
            if table.db and table.db not in self.allowed_schemas:
                raise ValueError("POSTGRES_SCHEMA_NOT_AUTHORIZED")
        compiled = tree.sql(dialect="postgres")
        return compiled, digest({"dialect": "postgres", "sql": compiled})

    def execute_readonly(self, session: AdapterSession, statement: str) -> ExecutionResult:
        compiled, plan = self.compile_plan(statement)
        started = clock.perf_counter()
        with session.connection.cursor() as cursor:
            self._count_sql("PROTECTED_ACTION", 5)
            cursor.execute("SAVEPOINT phase06_action")
            try:
                cursor.execute("SET LOCAL statement_timeout='6000ms'")
                cursor.execute("SET LOCAL lock_timeout='1500ms'")
                cursor.execute(compiled)
                columns = tuple(str(item.name) for item in cursor.description or ())
                rows = tuple(tuple(normalize_scalar(item) for item in row) for row in cursor.fetchall())
                cursor.execute("RELEASE SAVEPOINT phase06_action")
            except Exception:
                cursor.execute("ROLLBACK TO SAVEPOINT phase06_action")
                cursor.execute("RELEASE SAVEPOINT phase06_action")
                raise
        wall = max(1, int(round((clock.perf_counter() - started) * 1000)))
        document = {"columns": list(columns), "rows": [list(row) for row in rows]}
        return ExecutionResult(columns, rows, wall, compiled, plan, digest(document))


class DuckDBExecutionAdapter(ExecutionAdapter):
    """Actual DuckDB execution for native databases or registered Parquet."""

    def __init__(
        self,
        *,
        connector_id: str,
        database_path: str | Path | None = None,
        parquet: ParquetRegistration | None = None,
        allowed_schemas: Sequence[str],
        source_rights: str,
        adapter_version: str = "phase07-duckdb-2.0.0",
    ) -> None:
        if (database_path is None) == (parquet is None):
            raise ValueError("EXACTLY_ONE_DUCKDB_SOURCE_MODE_REQUIRED")
        self.connector_id = str(connector_id)
        self.database_path = None if database_path is None else Path(database_path).resolve()
        self.parquet = parquet
        self.allowed_schemas = tuple(sorted(set(map(str, allowed_schemas))))
        self.source_rights = str(source_rights)
        self._init_accounting()
        if self.database_path is not None and not self.database_path.is_file():
            raise ValueError("DUCKDB_DATABASE_NOT_FOUND")
        if self.parquet is not None:
            root = self.parquet.authorized_root.resolve()
            for schema, tables in self.parquet.tables.items():
                if schema not in self.allowed_schemas:
                    raise ValueError("PARQUET_SCHEMA_NOT_AUTHORIZED")
                for path in tables.values():
                    resolved = Path(path).resolve()
                    if not resolved.is_file() or root not in resolved.parents:
                        raise ValueError("PARQUET_PATH_OUTSIDE_AUTHORIZED_ROOT")
        source = "PARQUET" if parquet is not None else "DUCKDB"
        self.capabilities = ConnectorCapabilities(
            "1.0.0", source, "DUCKDB", adapter_version, "duckdb",
            ("SELECT", "WHERE", "INNER_JOIN", "LEFT_JOIN", "GROUP_BY", "SUM", "COUNT", "DISTINCT"),
            ("TINYINT", "SMALLINT", "INTEGER", "BIGINT", "HUGEINT", "DECIMAL", "DOUBLE", "VARCHAR", "BOOLEAN", "DATE", "TIMESTAMP", "TIMESTAMPTZ", "NULL"),
            "FILE_CONTENT_COMMITMENT_PLUS_IMMUTABLE_SESSION_STAGING",
            "SINGLE_READ_TRANSACTION", ("QUERY_LOCAL_AST_INTERVENTION",),
            "CATALOG_AND_CONTRACT_DECLARED", "READ_ONLY_SOURCE", True, True,
            ("sql_units", "wall_ms", "result_rows", "source_bytes"), False,
        )

    @staticmethod
    def _quoted(value: str) -> str:
        return "'" + value.replace("'", "''") + "'"

    def _connect(self) -> Any:
        import duckdb

        if self.database_path is not None:
            connection = duckdb.connect(
                str(self.database_path), read_only=True,
                config={
                    "enable_external_access": "false",
                    "autoload_known_extensions": "false",
                    "allow_unsigned_extensions": "false",
                    "allow_community_extensions": "false",
                },
            )
        else:
            connection = duckdb.connect(":memory:")
            paths = sorted({str(Path(path).resolve()) for tables in self.parquet.tables.values() for path in tables.values()})
            literal = "[" + ",".join(self._quoted(path) for path in paths) + "]"
            self._count_sql("PARQUET_BOUNDARY_CONFIGURATION", 5)
            connection.execute("SET allowed_paths = " + literal)
            connection.execute("SET autoload_known_extensions = false")
            connection.execute("SET allow_unsigned_extensions = false")
            connection.execute("SET allow_community_extensions = false")
            connection.execute("SET enable_external_access = false")
            for schema, tables in sorted(self.parquet.tables.items()):
                self._count_sql("PARQUET_IMMUTABLE_STAGING")
                connection.execute(f'CREATE SCHEMA "{schema}"')
                for table, path in sorted(tables.items()):
                    self._count_sql("PARQUET_IMMUTABLE_STAGING")
                    connection.execute(
                        f'CREATE TABLE "{schema}"."{table}" AS SELECT * FROM read_parquet({self._quoted(str(Path(path).resolve()))})'
                    )
            self._count_sql("PARQUET_BOUNDARY_CONFIGURATION")
            connection.execute("SET lock_configuration = true")
        return connection

    def _catalog(self, connection: Any) -> dict[str, Any]:
        placeholders = ",".join("?" for _ in self.allowed_schemas)
        self._count_sql("CATALOG_DISCOVERY")
        rows = connection.execute(
            "SELECT table_schema,table_name,column_name,data_type,is_nullable,ordinal_position "
            f"FROM information_schema.columns WHERE table_schema IN ({placeholders}) "
            "ORDER BY table_schema,table_name,ordinal_position",
            list(self.allowed_schemas),
        ).fetchall()
        tables: dict[str, Any] = {}
        for schema, table, column, data_type, nullable, _ in rows:
            key = f"{schema}.{table}"
            tables.setdefault(key, {"schema": schema, "table": table, "columns": []})
            tables[key]["columns"].append({
                "name": column, "type": str(data_type).lower(), "nullable": nullable == "YES",
            })
        return {"tables": [tables[key] for key in sorted(tables)]}

    def discover_catalog(self) -> Mapping[str, Any]:
        connection = self._connect()
        try:
            return self._catalog(connection)
        finally:
            connection.close()

    def _source_inventory(self) -> list[dict[str, Any]]:
        if self.database_path is not None:
            return [{
                "path_id": self.database_path.name,
                "size": self.database_path.stat().st_size,
                "sha256": file_sha256(self.database_path),
            }]
        return [
            {
                "schema": schema, "table": table,
                "path_id": Path(path).name,
                "size": Path(path).stat().st_size,
                "sha256": file_sha256(Path(path)),
            }
            for schema, tables in sorted(self.parquet.tables.items())
            for table, path in sorted(tables.items())
        ]

    def validate_source(self) -> Mapping[str, Any]:
        connection = self._connect()
        try:
            self._count_sql("SOURCE_VALIDATION", 2)
            version = str(connection.execute("SELECT version()").fetchone()[0])
            settings = dict(connection.execute(
                "SELECT name,value FROM duckdb_settings() WHERE name IN "
                "('enable_external_access','autoload_known_extensions','allow_unsigned_extensions','allow_community_extensions')"
            ).fetchall())
            if any(str(settings.get(name, "")).lower() != "false" for name in settings):
                raise RuntimeError("DUCKDB_SECURITY_CONFIGURATION_INVALID")
            return {
                "status": "PASS", "engine_version": version,
                "source_mode": "PARQUET" if self.parquet else "NATIVE_DATABASE",
                "security_settings": settings,
            }
        finally:
            connection.close()

    def attest_source(self) -> Mapping[str, Any]:
        before = self._source_inventory()
        catalog = self.discover_catalog()
        validation = self.validate_source()
        after = self._source_inventory()
        if before != after:
            raise RuntimeError("SOURCE_DRIFT_DURING_ATTESTATION")
        commitment = {
            "connector_id": self.connector_id,
            "source_backend": self.capabilities.source_backend,
            "execution_backend": "DUCKDB",
            "engine_version": validation["engine_version"],
            "adapter_version": self.capabilities.adapter_version,
            "file_inventory": before,
            "catalog_sha256": digest(catalog),
            "source_rights_sha256": digest(self.source_rights),
        }
        return {
            **commitment,
            "snapshot_id": ("PQ-" if self.parquet else "DDB-") + digest(commitment)[:32].upper(),
            "snapshot_digest": digest(commitment),
            "catalog": catalog,
            "catalog_digest": digest(catalog),
        }

    def open_session(self) -> AdapterSession:
        before = self.attest_source()
        connection = self._connect()
        # For Parquet, _connect has already copied authorized files into
        # in-memory tables. Verify the registered files did not change during
        # that staging window; later queries no longer access the files.
        inventory_after_staging = self._source_inventory()
        if inventory_after_staging != before["file_inventory"]:
            connection.close()
            raise RuntimeError("SOURCE_DRIFT_DURING_IMMUTABLE_STAGING")
        self._count_sql("SNAPSHOT_BEGIN")
        connection.execute("BEGIN TRANSACTION")
        token = before["snapshot_id"] + ":" + before["snapshot_digest"]
        return AdapterSession(connection, token, self, source_attestation=before)

    def compile_plan(self, statement: str) -> tuple[str, str]:
        tree = self._validated_select(statement)
        for table in tree.find_all(exp.Table):
            if table.db and table.db not in self.allowed_schemas:
                raise ValueError("DUCKDB_SCHEMA_NOT_AUTHORIZED")
        compiled = tree.sql(dialect="duckdb")
        return compiled, digest({"dialect": "duckdb", "sql": compiled})

    def execute_readonly(self, session: AdapterSession, statement: str) -> ExecutionResult:
        compiled, plan = self.compile_plan(statement)
        started = clock.perf_counter()
        self._count_sql("PROTECTED_ACTION")
        relation = session.connection.execute(compiled)
        columns = tuple(str(item[0]) for item in relation.description or ())
        rows = tuple(tuple(normalize_scalar(item) for item in row) for row in relation.fetchall())
        wall = max(1, int(round((clock.perf_counter() - started) * 1000)))
        document = {"columns": list(columns), "rows": [list(row) for row in rows]}
        return ExecutionResult(columns, rows, wall, compiled, plan, digest(document))

    def cleanup(self, session: AdapterSession) -> None:
        super().cleanup(session)
        # The source may legitimately change after a native read transaction;
        # record/raise only if the registered file was substituted while this
        # session was open. Parquet queries used immutable in-memory staging.
        expected = session.source_attestation.get("file_inventory")
        if expected is not None and self._source_inventory() != expected:
            raise RuntimeError("SOURCE_DRIFT_DURING_SESSION")
