"""Trusted PostgreSQL broker for the independent engine v1.

Connections and signing material are injected into this process and never
appear in the public incident or product response.  Every action is reserved
before dispatch, executed read-only, signed, and checked against its plan.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from hashlib import sha256
import hmac
import json
from pathlib import Path
import time
from typing import Any, Callable, Iterable, Mapping, Sequence

import sqlglot
from sqlglot import exp

from research.remediation_v2_trust.budget import BudgetExceeded, BudgetLedger, Cost, Limits
from research.remediation_v2_trust.decision import decide_incident
from research.remediation_v2_trust.receipts import ReceiptExpectation, digest as receipt_digest, issue_receipt
from research.cepe_v1.identity import canonical_causal_identity, candidate_commitment

from .compiler import ActionPlan, compile_candidate_action
from .public import PublicIncident, derive_public_candidates, digest, validate_public_incident
from .trust import evaluate_reference_constraints, verify_engine_receipts


RUN_ID = "20261204_independent_engine_v1_01"


def _plain(value: Any) -> Any:
    if isinstance(value, Decimal):
        return int(value) if value == value.to_integral_value() else format(value.normalize(), "f")
    if isinstance(value, (datetime,)):
        return value.isoformat()
    if isinstance(value, tuple):
        return [_plain(item) for item in value]
    if isinstance(value, list):
        return [_plain(item) for item in value]
    return value


def _result_digest(columns: Iterable[str], rows: Iterable[Iterable[Any]]) -> str:
    return digest({"columns": list(columns), "rows": [_plain(list(row)) for row in rows]})


def _projected_columns(statement: str) -> tuple[str, ...]:
    tree = sqlglot.parse_one(statement, read="postgres")
    root = tree if isinstance(tree, exp.Select) else tree.find(exp.Select)
    if root is None:
        raise ValueError("SELECT_REQUIRED")
    columns: list[str] = []
    for index, projection in enumerate(root.expressions):
        if isinstance(projection, exp.Star) or projection.find(exp.Star) is not None and projection.alias_or_name == "*":
            raise ValueError("STAR_RESULT_SCHEMA_NOT_PLANNABLE")
        name = str(projection.alias_or_name or f"column_{index:03d}")
        columns.append(name)
    if len(columns) != len(set(columns)):
        raise ValueError("DUPLICATE_RESULT_COLUMN")
    return tuple(columns)


@dataclass(frozen=True)
class ConnectorBinding:
    connector_id: str
    snapshot_id: str
    snapshot_digest: str
    catalog_digest: str
    source_type: str
    connection_factory: Callable[[], Any]


class ConnectorRegistry:
    """Broker-private mapping from public handles to local connections."""

    def __init__(self) -> None:
        self._bindings: dict[str, ConnectorBinding] = {}

    def register(
        self, *, connector_id: str, snapshot_id: str, snapshot_digest: str,
        catalog_digest: str, source_type: str, connection_factory: Callable[[], Any],
    ) -> None:
        if connector_id in self._bindings:
            raise ValueError("CONNECTOR_ALREADY_REGISTERED")
        if source_type not in {"SYNTHETIC_LOCAL", "AUTHORIZED_LOCAL"}:
            raise ValueError("SOURCE_TYPE_NOT_ALLOWED")
        if not callable(connection_factory):
            raise ValueError("CONNECTION_FACTORY_REQUIRED")
        self._bindings[connector_id] = ConnectorBinding(
            connector_id, snapshot_id, snapshot_digest, catalog_digest, source_type, connection_factory
        )

    def resolve(self, incident: PublicIncident) -> ConnectorBinding:
        binding = self._bindings.get(incident.connector_id)
        if binding is None:
            raise ValueError("CONNECTOR_NOT_REGISTERED")
        actual = (binding.snapshot_id, binding.snapshot_digest, binding.catalog_digest)
        expected = (incident.snapshot_id, incident.snapshot_digest, incident.catalog_digest)
        if actual != expected:
            raise ValueError("CONNECTOR_SNAPSHOT_OR_CATALOG_MISMATCH")
        return binding

    def public_profile(self) -> list[dict[str, str]]:
        return [
            {
                "connector_id": row.connector_id,
                "snapshot_id": row.snapshot_id,
                "snapshot_digest": row.snapshot_digest,
                "catalog_digest": row.catalog_digest,
                "source_type": row.source_type,
            }
            for row in sorted(self._bindings.values(), key=lambda item: item.connector_id)
        ]


class IndependentEngineBroker:
    def __init__(
        self, registry: ConnectorRegistry, signing_key: bytes,
        budget_path: str | Path, *, run_id: str = RUN_ID,
    ) -> None:
        if not isinstance(signing_key, bytes) or len(signing_key) < 32:
            raise ValueError("BROKER_SIGNING_KEY_MIN_32_BYTES")
        self.registry = registry
        self._signing_key = signing_key
        self.budget = BudgetLedger(budget_path)
        self.run_id = run_id

    def _verify_receipts(
        self,
        receipts: Iterable[Mapping[str, Any]],
        expectations: Iterable[ReceiptExpectation],
    ) -> dict[str, Any]:
        """Verify a receipt graph at the active execution boundary.

        PostgreSQL remains the default historical boundary.  A versioned
        connector boundary may override this hook, but it must return the
        same canonical graph-verification contract before ``decide_incident``
        can issue a verdict.  Ranking and adapters never receive authority to
        set a verdict.
        """

        return verify_engine_receipts(receipts, expectations, self._signing_key)

    @staticmethod
    def _begin_verified_snapshot(connection: Any) -> str:
        """Open the one transaction snapshot used by every incident action."""

        try:
            connection.rollback()
        except Exception:
            pass
        with connection.cursor() as cursor:
            cursor.execute("BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            cursor.execute("SET LOCAL transaction_read_only=on")
            cursor.execute("SELECT txid_current_snapshot()::text")
            row = cursor.fetchone()
        if not row or not isinstance(row[0], str) or not row[0]:
            raise RuntimeError("POSTGRESQL_TRANSACTION_SNAPSHOT_UNAVAILABLE")
        return str(row[0])

    @staticmethod
    def _execute(connection: Any, action: ActionPlan) -> tuple[list[str], list[list[Any]], int, str]:
        started = time.perf_counter()
        with connection.cursor() as cursor:
            cursor.execute("SAVEPOINT datasentinel_action")
            try:
                cursor.execute(f"SET LOCAL statement_timeout='{int(action.statement_timeout_ms)}ms'")
                cursor.execute(f"SET LOCAL lock_timeout='{int(action.lock_timeout_ms)}ms'")
                cursor.execute(action.sql)
                columns = [str(item.name) for item in cursor.description or ()]
                rows = [[_plain(item) for item in row] for row in cursor.fetchall()]
                status = "EXECUTED_SUCCESS"
                cursor.execute("RELEASE SAVEPOINT datasentinel_action")
            except Exception:
                cursor.execute("ROLLBACK TO SAVEPOINT datasentinel_action")
                cursor.execute("RELEASE SAVEPOINT datasentinel_action")
                raise
        wall = max(1, int(round((time.perf_counter() - started) * 1000)))
        return columns, rows, wall, status

    def _expectation(self, incident: PublicIncident, session_id: str, action: ActionPlan) -> ReceiptExpectation:
        target = str(incident.symptom["target_metric"])
        protected = list(incident.contract.get("protected_metrics", []))
        return ReceiptExpectation(
            action_id=action.action_id,
            plan_id=str(incident.registration["plan_id"]),
            run_id=self.run_id,
            session_id=session_id,
            incident_id=incident.incident_id,
            candidate_id=action.candidate_id,
            contract_digest=incident.contract_digest,
            schema_digest=incident.catalog_digest,
            cohort_digest=digest(incident.contract.get("cohort_scope", "ALL_REGISTERED")),
            metric_digest=digest({"target": target, "protected": protected}),
            snapshot_digest=incident.snapshot_digest,
            template_digest=digest({
                "family": action.family, "role": action.role,
                "preconditions": action.preconditions, "invariants": action.protected_invariants,
            }),
            query_digest=action.query_digest,
            ast_edit_digest=action.ast_edit_digest,
            role=action.role,
            result_columns=_projected_columns(action.sql),
            max_result_rows=1000,
        )

    def execute_combined_replay(
        self, connection: Any, *, canonical_plan: Any, compiled: Any,
        schema: str, evidence_loader: Callable[[str], Mapping[str, Any]],
        account: Callable[[str], None] | None = None,
    ) -> dict[str, Any]:
        """Execute N4 through the canonical broker trust root.

        The typed mutation executor remains a sandbox adapter. Authority,
        complete-plan binding, graph commitment and signature issuance belong
        here, so a research harness cannot become a second verifier.
        """

        from research.algorithmic_completion_v1.n4_executor import canonical as n4_canonical
        from .combined import (
            digest as combined_digest, execute_canonical_combined_plan,
            verify_combined_receipts,
        )

        if compiled.plan_commitment_sha256 != canonical_plan.plan_commitment_sha256:
            raise RuntimeError("N4_CANONICAL_BROKER_PLAN_COMMITMENT_MISMATCH")
        execution = execute_canonical_combined_plan(
            connection, compiled, schema=schema,
            snapshot_sha256=canonical_plan.snapshot_sha256,
            signing_key=self._signing_key, evidence_loader=evidence_loader,
            account=account,
        )
        body = {
            "schema_version": "datasentinel-canonical-n4-broker-receipt-1.0.0",
            "issuer": "DATASENTINEL_INDEPENDENT_ENGINE_CANONICAL_BROKER",
            "run_id": self.run_id, "plan_id": canonical_plan.plan_id,
            "plan_commitment_sha256": canonical_plan.plan_commitment_sha256,
            "incident_id": canonical_plan.incident_id,
            "snapshot_sha256": canonical_plan.snapshot_sha256,
            "selected_identity_commitment_sha256": canonical_plan.selected_identity_commitment_sha256,
            "alternative_pool_commitment_sha256": canonical_plan.alternative_pool_commitment_sha256,
            "operation_receipt_commitment_sha256": combined_digest(list(execution.operation_receipts)),
            "operation_count": len(execution.operation_receipts),
            "source_write_attempts": 0,
        }
        body["receipt_id"] = "IE1-N4-R-" + combined_digest(body)[:32].upper()
        body["hmac_sha256"] = hmac.new(
            self._signing_key, n4_canonical(body), sha256,
        ).hexdigest()
        verification = verify_combined_receipts(
            canonical_plan, execution, self._signing_key, body,
        )
        if not verification["valid"]:
            raise RuntimeError("N4_CANONICAL_BROKER_RECEIPT_GRAPH_INVALID")
        return {
            "execution": execution,
            "canonical_broker_receipt": body,
            "receipt_verification": verification,
            "can_issue_final_verdict": False,
        }

    def _dispatch(
        self, connection: Any, incident: PublicIncident, session_id: str,
        action: ActionPlan, parent_action_ids: list[str], transaction_snapshot_id: str,
    ) -> tuple[dict[str, Any], ReceiptExpectation, bool]:
        expectation = self._expectation(incident, session_id, action)
        estimate = Cost(candidate_attempts=1, sql_executions=1, result_rows=1000, wall_ms=action.statement_timeout_ms)
        try:
            reservation = self.budget.reserve(
                session_id, action.action_id, digest(asdict(action)), estimate
            )
        except BudgetExceeded:
            raise
        issued = datetime.now(timezone.utc)
        columns: list[str] = []
        rows: list[list[Any]] = []
        wall = 1
        execution_status = "EXECUTED_FAILURE"
        error_code: str | None = None
        try:
            columns, rows, wall, execution_status = self._execute(connection, action)
        except Exception as exc:
            error_code = type(exc).__name__
        payload = {
            "action_id": action.action_id,
            "plan_id": expectation.plan_id,
            "run_id": expectation.run_id,
            "session_id": expectation.session_id,
            "incident_id": expectation.incident_id,
            "candidate_id": expectation.candidate_id,
            "contract_digest": expectation.contract_digest,
            "schema_digest": expectation.schema_digest,
            "cohort_digest": expectation.cohort_digest,
            "metric_digest": expectation.metric_digest,
            "snapshot_digest": expectation.snapshot_digest,
            "template_digest": expectation.template_digest,
            "query_digest": expectation.query_digest,
            "ast_edit_digest": expectation.ast_edit_digest,
            "role": expectation.role,
            "issuer": "DATASENTINEL_REMEDIATION_V2_BROKER",
            "execution_backend": "POSTGRESQL",
            "execution_status": execution_status,
            "transaction_read_only": True,
            "transaction_isolation": "repeatable read",
            "transaction_snapshot_id": transaction_snapshot_id,
            "transaction_snapshot_digest": digest({
                "transaction_snapshot_id": transaction_snapshot_id,
                "source_snapshot_digest": incident.snapshot_digest,
                "run_id": self.run_id,
                "session_id": session_id,
                "incident_id": incident.incident_id,
            }),
            "transaction_scope": "SHARED_REPEATABLE_READ_READ_ONLY",
            "issued_at_utc": issued.isoformat(),
            "expires_at_utc": (issued + timedelta(minutes=30)).isoformat(),
            "result_columns": columns,
            "result_rows": rows,
            "result_row_count": len(rows),
            "result_digest": receipt_digest({"columns": columns, "rows": rows}),
            "control_result_digests": [],
            "sql_executions": 1,
            "wall_ms": wall,
            "error_code": error_code,
            "parent_action_ids": list(parent_action_ids),
            "source_write_attempts": 0,
        }
        receipt = issue_receipt(payload, self._signing_key)
        settlement = self.budget.settle(
            str(reservation["reservation_id"]),
            Cost(candidate_attempts=1, sql_executions=1, result_rows=len(rows), wall_ms=wall),
            outcome=execution_status,
            receipt_id=str(receipt["receipt_id"]),
        )
        return receipt, expectation, bool(settlement["within_budget"])

    @staticmethod
    def _inventory_comparison(incident: PublicIncident, candidate: Mapping[str, Any], receipt: Mapping[str, Any]) -> dict[str, Any]:
        roles = list(candidate.get("relation_roles", []))
        if len(roles) != 1:
            return {"status": "UNKNOWN", "reason": "ROLE_SCOPE_INVALID"}
        inventory = next((
            row for row in incident.authorized_evidence.get("role_inventories", [])
            if isinstance(row, Mapping) and str(row.get("role")) == str(roles[0])
        ), None)
        if inventory is None or set(inventory) < {
            "role", "declaration_id", "complete", "expected_columns", "expected_rows", "expected_digest"
        }:
            return {"status": "UNKNOWN", "reason": "AUTHORIZED_INVENTORY_MISSING"}
        expected_document = {
            "columns": inventory["expected_columns"], "rows": inventory["expected_rows"]
        }
        if inventory.get("expected_digest") != digest(expected_document):
            return {"status": "CONFLICT", "reason": "EXPECTED_INVENTORY_DIGEST_INVALID"}
        actual_document = {
            "columns": receipt.get("result_columns"), "rows": receipt.get("result_rows")
        }
        if list(expected_document["columns"]) != list(actual_document["columns"]):
            return {"status": "UNKNOWN", "reason": "INVENTORY_SCHEMA_MISMATCH"}
        expected = {tuple(row[:-1]): int(row[-1]) for row in expected_document["rows"]}
        actual = {tuple(row[:-1]): int(row[-1]) for row in actual_document["rows"]}
        extra = {key: actual.get(key, 0) - expected.get(key, 0) for key in set(expected) | set(actual)}
        extra = {key: value for key, value in extra.items() if value > 0}
        missing = {key: expected.get(key, 0) - actual.get(key, 0) for key in set(expected) | set(actual)}
        missing = {key: value for key, value in missing.items() if value > 0}
        return {
            "status": "MATCH" if not extra and not missing else "DISCREPANT",
            "extra_multiplicity": sum(extra.values()),
            "missing_multiplicity": sum(missing.values()),
            "equal_count_substitution": bool(extra and missing and sum(expected.values()) == sum(actual.values())),
        }

    def diagnose(
        self, incident_value: Mapping[str, Any], *, session_id: str,
        limits: Limits | None = None,
        candidate_order: Sequence[str] | None = None,
        ranking_metadata: Mapping[str, Any] | None = None,
        candidate_probe_limit: int | None = None,
        stop_on_first_supported: bool = False,
        registered_candidate_pool: Sequence[Mapping[str, Any]] | None = None,
        candidate_pool_commitment_sha256: str | None = None,
    ) -> dict[str, Any]:
        incident = validate_public_incident(incident_value)
        binding = self.registry.resolve(incident)
        if registered_candidate_pool is None:
            if candidate_pool_commitment_sha256 is not None:
                raise ValueError("CANDIDATE_POOL_COMMITMENT_WITHOUT_POOL")
            candidates = derive_public_candidates(incident)
        else:
            candidates = [dict(row) for row in registered_candidate_pool]
            if not candidates or len(candidates) != len({str(row.get("candidate_id")) for row in candidates}):
                raise ValueError("REGISTERED_CANDIDATE_POOL_INVALID")
            expected_incident_digest = digest({
                "connector": incident.connector_id,
                "snapshot": incident.snapshot_digest,
                "ast": incident.observed_ast_digest,
                "contract": incident.contract_digest,
            })
            allowed_families = set(map(str, incident.registration["allowed_families"]))
            for row in candidates:
                candidate_id = str(row.get("candidate_id", ""))
                if not candidate_id or len(candidate_id) > 128:
                    raise ValueError("REGISTERED_CANDIDATE_ID_INVALID")
                if str(row.get("family")) not in allowed_families:
                    raise ValueError("REGISTERED_CANDIDATE_FAMILY_UNAUTHORIZED")
                if row.get("incident_public_digest") != expected_incident_digest:
                    raise ValueError("REGISTERED_CANDIDATE_INCIDENT_BINDING_INVALID")
                if canonical_causal_identity(row) is None:
                    raise ValueError("REGISTERED_CANDIDATE_IDENTITY_INVALID")
                if any(key in row for key in ("sql", "query", "patch", "file_path", "shell", "credential")):
                    raise ValueError("REGISTERED_CANDIDATE_EXECUTABLE_FIELD_FORBIDDEN")
                supplied = row.get("candidate_commitment_sha256")
                if supplied is not None and supplied != candidate_commitment(row):
                    raise ValueError("REGISTERED_CANDIDATE_COMMITMENT_INVALID")
            computed_pool_commitment = digest(candidates)
            if candidate_pool_commitment_sha256 != computed_pool_commitment:
                raise ValueError("REGISTERED_CANDIDATE_POOL_COMMITMENT_INVALID")
        if candidate_order is not None:
            requested = tuple(map(str, candidate_order))
            available = {str(row["candidate_id"]): row for row in candidates}
            if len(requested) != len(set(requested)) or set(requested) != set(available):
                raise ValueError("TRUSTED_CANDIDATE_ORDER_NOT_EXACT_PERMUTATION")
            candidates = [available[candidate_id] for candidate_id in requested]
        if candidate_probe_limit is not None and not (
            isinstance(candidate_probe_limit, int)
            and not isinstance(candidate_probe_limit, bool)
            and 0 <= candidate_probe_limit <= len(candidates)
        ):
            raise ValueError("CANDIDATE_PROBE_LIMIT_INVALID")
        if not isinstance(stop_on_first_supported, bool):
            raise ValueError("STOP_ON_FIRST_SUPPORTED_INVALID")
        limits = limits or Limits(
            max_candidates=max(3, len(candidates) * 3 + 1),
            max_sql_executions=max(3, len(candidates) * 3 + 1),
            max_result_rows=max(3000, len(candidates) * 3000),
            max_wall_ms=max(30000, len(candidates) * 18000),
        )
        self.budget.create_session(session_id, self.run_id, incident.incident_id, limits)
        connection = binding.connection_factory()
        receipts: list[dict[str, Any]] = []
        expectations: list[ReceiptExpectation] = []
        within_budget = True
        try:
            transaction_snapshot_id = self._begin_verified_snapshot(connection)
            baseline_candidate = {
                "candidate_id": "__INCIDENT__", "family": "D0", "operator_path": "query/root"
            }
            baseline = ActionPlan(
                action_id="IE1-A-" + digest([incident.incident_id, "OBSERVED", incident.observed_ast_digest])[:32].upper(),
                candidate_id="__INCIDENT__", family="D0", role="OBSERVED_BASELINE",
                sql=incident.observed_sql, query_digest=digest(incident.observed_sql),
                ast_edit_digest=digest({"edit": "NONE", "ast": incident.observed_ast_digest}),
                preconditions=("REGISTERED_OBSERVED_QUERY",),
                protected_invariants=("READ_ONLY", "SNAPSHOT_BOUND"),
            )
            try:
                baseline_receipt, baseline_expectation, ok = self._dispatch(
                    connection, incident, session_id, baseline, [], transaction_snapshot_id
                )
            except BudgetExceeded:
                return {
                    "status": "BUDGET_EXHAUSTED", "verdict": "BUDGET_EXHAUSTED",
                    "reasons": ["BASELINE_RESERVATION_DENIED"], "candidates": candidates,
                    "receipts": [], "source_write_attempts": 0,
                }
            receipts.append(baseline_receipt)
            expectations.append(baseline_expectation)
            within_budget &= ok
            observed_document = {
                "columns": baseline_receipt["result_columns"], "rows": baseline_receipt["result_rows"]
            }
            observed_digest = digest(observed_document)
            if observed_digest != incident.symptom["observed_result_digest"]:
                return {
                    "status": "EXECUTION_ERROR", "verdict": "EXECUTION_ERROR",
                    "reasons": ["REGISTERED_OBSERVED_RESULT_DIGEST_MISMATCH"],
                    "candidates": candidates, "receipts": receipts,
                }
            expected = incident.symptom.get("authorized_expected_result")
            expected_document = None if expected is None else {
                "columns": expected["columns"], "rows": expected["rows"]
            }
            baseline_constraints = None
            if expected_document is not None:
                baseline_constraints = evaluate_reference_constraints(
                    expected_document,
                    observed_document,
                    target_metric=str(incident.symptom["target_metric"]),
                    protected_metrics=incident.contract.get("protected_metrics", []),
                )
            target_was_discrepant = bool(
                baseline_constraints
                and baseline_constraints.get("valid") is True
                and baseline_constraints.get("target_recovered") is False
            )
            proofs: list[dict[str, Any]] = []
            adaptive_stop = False
            executed_candidate_ids: list[str] = []
            for candidate_index, candidate in enumerate(candidates):
                if (
                    candidate_probe_limit is not None
                    and candidate_index >= candidate_probe_limit
                ) or adaptive_stop:
                    proofs.append({
                        "candidate_id": candidate["candidate_id"],
                        "assessment": "UNKNOWN", "receipt_ids": [],
                        "reason": (
                            "ADAPTIVE_STOP_AFTER_SUPPORTED"
                            if adaptive_stop else "NOT_EXECUTED_PROBE_BUDGET"
                        ),
                    })
                    continue
                executed_candidate_ids.append(str(candidate["candidate_id"]))
                compiled = compile_candidate_action(incident, candidate)
                local_receipts: list[dict[str, Any]] = []
                if compiled.status != "COMPILED":
                    proofs.append({
                        "candidate_id": candidate["candidate_id"], "assessment": "UNSUPPORTED",
                        "receipt_ids": [], "reason": compiled.reason,
                    })
                    continue
                for action in compiled.actions:
                    try:
                        receipt, expectation, ok = self._dispatch(
                            connection, incident, session_id, action, [baseline.action_id],
                            transaction_snapshot_id,
                        )
                    except BudgetExceeded:
                        within_budget = False
                        break
                    receipts.append(receipt)
                    expectations.append(expectation)
                    local_receipts.append(receipt)
                    within_budget &= ok
                if not local_receipts:
                    proofs.append({
                        "candidate_id": candidate["candidate_id"], "assessment": "UNKNOWN",
                        "receipt_ids": [], "reason": "NO_EXECUTED_ACTION",
                    })
                    continue
                success = [row for row in local_receipts if row["execution_status"] == "EXECUTED_SUCCESS"]
                if len(success) != len(local_receipts):
                    proofs.append({
                        "candidate_id": candidate["candidate_id"], "assessment": "UNKNOWN",
                        "receipt_ids": [row["receipt_id"] for row in local_receipts],
                        "reason": "ACTION_EXECUTION_FAILED",
                    })
                    continue
                intervention = next((row for row in reversed(local_receipts) if row["role"] == "CANDIDATE_LOCAL_INTERVENTION"), None)
                comparison = None
                if candidate["family"] in {"F01", "F02"}:
                    comparison = self._inventory_comparison(incident, candidate, local_receipts[0])
                mechanism_present = True
                inventory_invalid = comparison is not None and comparison.get("status") in {"UNKNOWN", "CONFLICT"}
                if candidate["family"] == "F01":
                    mechanism_present = comparison is not None and comparison.get("extra_multiplicity", 0) > 0
                elif candidate["family"] == "F02":
                    mechanism_present = comparison is not None and comparison.get("missing_multiplicity", 0) > 0
                elif candidate["family"] == "F04":
                    mechanism_present = compiled.reason != "REQUIRED_PREDICATE_ALREADY_PRESENT"
                elif candidate["family"] == "F05":
                    mechanism_present = compiled.reason != "REQUIRED_GRAIN_ALREADY_PRESENT"
                after_document = None if intervention is None else {
                    "columns": intervention["result_columns"], "rows": intervention["result_rows"]
                }
                constraint_result = None
                if expected_document is not None and after_document is not None:
                    constraint_result = evaluate_reference_constraints(
                        expected_document,
                        after_document,
                        target_metric=str(incident.symptom["target_metric"]),
                        protected_metrics=incident.contract.get("protected_metrics", []),
                    )
                recovered = bool(constraint_result and constraint_result.get("target_recovered") is True)
                changed = after_document is not None and digest(after_document) != observed_digest
                if inventory_invalid:
                    assessment = "UNKNOWN"
                elif not mechanism_present:
                    assessment = "EXCLUDED"
                elif intervention is None:
                    assessment = "UNKNOWN"
                elif recovered and changed and target_was_discrepant:
                    assessment = "SUPPORTED"
                else:
                    assessment = "EXCLUDED" if changed or not recovered else "UNKNOWN"
                proofs.append({
                    "candidate_id": candidate["candidate_id"],
                    "assessment": assessment,
                    "receipt_ids": [row["receipt_id"] for row in local_receipts],
                    "exact_identity": True,
                    "candidate_local_edit": compiled.candidate_local,
                    "unaffected_ast_paths_preserved": bool(compiled.actions[-1].protected_invariants),
                    "target_was_discrepant": bool(target_was_discrepant),
                    "target_recovered": bool(recovered),
                    "intervention_changed": bool(changed),
                    "independent_reference": expected is not None and expected.get("provenance") in {
                        "BUSINESS_CONTRACT_RECONCILIATION", "INDEPENDENT_CONTROL_CALCULATION"
                    },
                    "protected_controls_passed": bool(
                        constraint_result and constraint_result.get("protected_controls_passed") is True
                    ),
                    "constraint_checks": [] if constraint_result is None else constraint_result.get("checks", []),
                    "upstream_evidence_complete": bool(incident.contract.get("candidate_scope_complete") is True),
                    "all_alternatives_resolved": False,
                    "declared_hypothesis_scope": incident.contract.get("hypothesis_scope_id"),
                    "inventory_comparison": comparison,
                    "compile_reason": compiled.reason,
                })
                if (
                    stop_on_first_supported
                    and assessment == "SUPPORTED"
                    and bool(constraint_result)
                    and constraint_result.get("protected_controls_passed") is True
                ):
                    adaptive_stop = True
            graph = self._verify_receipts(receipts, expectations)
            unresolved = [row for row in proofs if row.get("assessment") in {"UNKNOWN", "UNSUPPORTED"}]
            supported = [row for row in proofs if row.get("assessment") == "SUPPORTED"]
            alternatives_resolved = not unresolved and len(supported) == 1
            for row in proofs:
                if row.get("assessment") == "SUPPORTED":
                    row["all_alternatives_resolved"] = alternatives_resolved
            bindings = {str(row["receipt_id"]): str(row["candidate_id"]) for row in receipts}
            decision = decide_incident(
                str(incident.symptom["state"]),
                [str(row["candidate_id"]) for row in candidates],
                proofs,
                valid_receipt_ids=graph["verified_receipt_ids"] if graph["valid"] else [],
                budget_within_limits=within_budget,
                receipt_candidate_bindings=bindings,
            )
            return {
                "status": "COMPLETED" if graph["valid"] else "EXECUTION_ERROR",
                **decision,
                "run_id": self.run_id,
                "incident_id": incident.incident_id,
                "candidate_count": len(candidates),
                "candidates": candidates,
                "proofs": proofs,
                "receipt_graph": graph,
                "receipts": receipts,
                "receipt_expectations": [asdict(row) for row in expectations],
                "budget": self.budget.snapshot(session_id),
                "ranker_used": str((ranking_metadata or {}).get(
                    "effective_method", "P0_DETERMINISTIC_ORDER_ONLY",
                )),
                "ranking_metadata": dict(ranking_metadata or {}),
                "candidate_probe_limit": candidate_probe_limit,
                "stop_on_first_supported": stop_on_first_supported,
                "executed_candidate_ids": executed_candidate_ids,
                # This one-call diagnose path does not persist probe state
                # across sessions.  Adaptive stopping is not evidence reuse.
                "incremental_probe_state_reused": False,
                "ranker_can_set_verdict": False,
                "source_write_attempts": sum(int(row.get("source_write_attempts", 0)) for row in receipts),
            }
        finally:
            try:
                connection.rollback()
            except Exception:
                pass
            connection.close()
