"""Canonical BCRV broker with a versioned multi-source execution boundary."""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Mapping

from research.independent_engine_v1.broker import IndependentEngineBroker
from research.independent_engine_v1.compiler import ActionPlan
from research.independent_engine_v1.public import PublicIncident, digest
from research.remediation_v2_trust.budget import BudgetExceeded, Cost
from research.remediation_v2_trust.receipts import (
    ReceiptExpectation,
    digest as receipt_digest,
    issue_receipt,
)

from .adapters import AdapterSession, ExecutionAdapter
from .receipts import verify_multisource_receipt_graph


class MultiSourceBCRVBroker(IndependentEngineBroker):
    """Reuse canonical reasoning/decision logic with backend-bound execution.

    This is not a DuckDB-specific BCRV engine.  It changes only the protected
    SQL/snapshot boundary and its receipt verifier; candidate generation,
    action compilation, protected-constraint evaluation and final decision are
    inherited unchanged from ``IndependentEngineBroker``.
    """

    def __init__(self, *args: Any, execution_adapter: ExecutionAdapter, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.execution_adapter = execution_adapter
        self._extraction_binding: dict[str, Any] | None = None

    def bind_extraction(self, extraction_result: Any) -> Mapping[str, Any]:
        """Bind validated CEPE evidence to subsequent canonical receipts.

        The certificate can authorize evidence acquisition only.  The inherited
        canonical broker still performs candidate replay and decides verdicts.
        """
        certificate = extraction_result.certificate
        plan = extraction_result.plan
        if not certificate.complete:
            raise RuntimeError("CEPE_CLOSURE_INCOMPLETE")
        if certificate.extraction_plan_sha256 != plan.plan_commitment_sha256:
            raise RuntimeError("CEPE_PLAN_CERTIFICATE_MISMATCH")
        binding = {
            "extraction_policy_id": str(plan.policy_id),
            "extraction_plan_sha256": str(plan.plan_commitment_sha256),
            "extracted_data_sha256": str(certificate.extracted_data_commitment_sha256),
            "closure_certificate_sha256": str(certificate.certificate_commitment_sha256),
            "closure_complete": True,
            "verification_scope": str(certificate.scope),
            "extraction_resource": {
                "source_rows_read": int(extraction_result.source_rows_read),
                "rows_materialized": int(extraction_result.rows_materialized),
                "extracted_bytes": int(extraction_result.extracted_bytes),
                "sql_attempts": int(extraction_result.sql_attempts),
            },
        }
        self._extraction_binding = binding
        return dict(binding)

    def _begin_verified_snapshot(self, session: AdapterSession) -> str:
        if session.adapter is not self.execution_adapter:
            raise RuntimeError("EXECUTION_ADAPTER_SESSION_SUBSTITUTED")
        return self.execution_adapter.bind_snapshot(session)

    def _dispatch(
        self,
        connection: AdapterSession,
        incident: PublicIncident,
        session_id: str,
        action: ActionPlan,
        parent_action_ids: list[str],
        transaction_snapshot_id: str,
    ) -> tuple[dict[str, Any], ReceiptExpectation, bool]:
        expectation = self._expectation(incident, session_id, action)
        _expected_sql, expected_compiled_plan = self.execution_adapter.compile_plan(action.sql)
        expectation = replace(
            expectation,
            compiled_plan_commitment_sha256=expected_compiled_plan,
        )
        estimate = Cost(
            candidate_attempts=1, sql_executions=1, result_rows=1000,
            wall_ms=action.statement_timeout_ms,
        )
        try:
            reservation = self.budget.reserve(
                session_id, action.action_id, digest(vars(action)), estimate,
            )
        except BudgetExceeded:
            raise
        issued = datetime.now(timezone.utc)
        columns: list[str] = []
        rows: list[list[Any]] = []
        wall = 1
        status = "EXECUTED_FAILURE"
        error_code: str | None = None
        compiled_sql = ""
        compiled_plan = ""
        try:
            result = self.execution_adapter.execute_replay(connection, action.sql)
            columns = list(result.columns)
            rows = [list(row) for row in result.rows]
            wall = result.wall_ms
            compiled_sql = result.compiled_sql
            compiled_plan = result.compiled_plan_sha256
            status = "EXECUTED_SUCCESS"
        except Exception as exc:
            error_code = type(exc).__name__ + ":" + str(exc)
            try:
                compiled_sql, compiled_plan = self.execution_adapter.compile_plan(action.sql)
            except Exception:
                compiled_plan = digest({"rejected_sql": action.sql})
        capabilities = self.execution_adapter.capabilities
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
            "issuer": "DATASENTINEL_MULTISOURCE_BCRV_BROKER",
            "source_backend": capabilities.source_backend,
            "execution_backend": capabilities.execution_backend,
            "adapter_version": capabilities.adapter_version,
            "sql_dialect": capabilities.sql_dialect,
            "compiled_plan_commitment_sha256": compiled_plan,
            "compiled_sql_commitment_sha256": digest(compiled_sql),
            "execution_status": status,
            "transaction_read_only": True,
            "transaction_isolation": capabilities.transaction_support,
            "transaction_snapshot_id": transaction_snapshot_id,
            "transaction_snapshot_digest": digest({
                "transaction_snapshot_id": transaction_snapshot_id,
                "source_snapshot_digest": incident.snapshot_digest,
                "run_id": self.run_id,
                "session_id": session_id,
                "incident_id": incident.incident_id,
            }),
            "transaction_scope": "SHARED_BACKEND_BOUND_READ_ONLY_SNAPSHOT",
            "replay_scope": "QUERY_LOCAL_ISOLATED_INTERVENTION",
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
            **(
                {
                    "extraction_policy_id": "S0_FULL_SCOPE",
                    "extraction_plan_sha256": None,
                    "extracted_data_sha256": None,
                    "closure_certificate_sha256": None,
                    "closure_complete": True,
                    "verification_scope": "FULL_ELIGIBLE_SCOPE",
                    "extraction_resource": None,
                }
                if self._extraction_binding is None
                else self._extraction_binding
            ),
        }
        receipt = issue_receipt(payload, self._signing_key)
        settlement = self.budget.settle(
            str(reservation["reservation_id"]),
            Cost(candidate_attempts=1, sql_executions=1, result_rows=len(rows), wall_ms=wall),
            outcome=status, receipt_id=str(receipt["receipt_id"]),
        )
        return receipt, expectation, bool(settlement["within_budget"])

    def _verify_receipts(
        self,
        receipts: Iterable[Mapping[str, Any]],
        expectations: Iterable[ReceiptExpectation],
    ) -> dict[str, Any]:
        capabilities = self.execution_adapter.capabilities
        return verify_multisource_receipt_graph(
            receipts, expectations, self._signing_key,
            source_backend=capabilities.source_backend,
            execution_backend=capabilities.execution_backend,
            adapter_version=capabilities.adapter_version,
            sql_dialect=capabilities.sql_dialect,
        )
