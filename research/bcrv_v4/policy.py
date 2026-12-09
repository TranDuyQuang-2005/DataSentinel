"""Fail-closed Batch 09 verification policy.

The policy distinguishes symptom detection, target recovery, intervention scope
and cause identifiability.  A signed receipt is never sufficient by itself.
"""
from __future__ import annotations

import math
from decimal import Decimal
from typing import Any, Iterable

from .models import ExecutionReceiptV4, MetricSpec, ReceiptPlan, VerificationDecisionV4, plan_identity


class PolicyInputError(ValueError):
    pass


ALLOWED_SCOPES = {"FULL_RELATIONAL"}
ALLOWED_TYPES = {"INTEGER", "BIGINT", "DECIMAL"}
ALLOWED_NULL_SEMANTICS = {"FORBIDDEN", "ALLOW_UNKNOWN", "ALLOW_NULL"}
ALLOWED_ASSESSMENTS = {
    "SUPPORTED", "CONTRADICTED", "LOGICALLY_EXCLUDED", "UNSUPPORTED",
    "UNTESTED", "INSUFFICIENT", "EQUIVALENT_ACCEPTABLE",
}
RESOLVED_ALTERNATIVES = {"CONTRADICTED", "LOGICALLY_EXCLUDED", "EQUIVALENT_ACCEPTABLE"}


class VerificationPolicyV4:
    version = "4.0.0-batch09-development"

    @staticmethod
    def _validate_plan(plan: ReceiptPlan) -> dict[str, MetricSpec]:
        if plan.version != "4.0.0":
            raise PolicyInputError("INVALID_PLAN_VERSION")
        if plan.scope not in ALLOWED_SCOPES:
            raise PolicyInputError("INVALID_SCOPE")
        if not plan.key_columns or len(set(plan.key_columns)) != len(plan.key_columns):
            raise PolicyInputError("INVALID_KEY_COLUMNS")
        if not plan.expected_key_universe or len(set(plan.expected_key_universe)) != len(plan.expected_key_universe):
            raise PolicyInputError("INVALID_EXPECTED_KEY_UNIVERSE")
        if any(len(key) != len(plan.key_columns) or any(value is None for value in key) for key in plan.expected_key_universe):
            raise PolicyInputError("INVALID_EXPECTED_KEY")
        metric_ids = [row.metric_id for row in plan.metric_specs]
        if not metric_ids or len(set(metric_ids)) != len(metric_ids):
            raise PolicyInputError("INVALID_METRIC_SPECS")
        if not plan.target_metrics or len(set(plan.target_metrics)) != len(plan.target_metrics):
            raise PolicyInputError("INVALID_TARGET_PLAN")
        if any(metric not in metric_ids for metric in plan.target_metrics):
            raise PolicyInputError("INVALID_TARGET_PLAN")
        for spec in plan.metric_specs:
            if spec.value_type not in ALLOWED_TYPES or spec.null_semantics not in ALLOWED_NULL_SEMANTICS:
                raise PolicyInputError("INVALID_METRIC_SPEC")
            if spec.nullable != (spec.null_semantics != "FORBIDDEN"):
                raise PolicyInputError("INCONSISTENT_NULL_POLICY")
        action_ids = [row.action_id for row in plan.actions]
        roles = [row.role for row in plan.actions]
        if not action_ids or len(set(action_ids)) != len(action_ids) or len(set(roles)) != len(roles):
            raise PolicyInputError("INVALID_ACTION_SPECS")
        inventory = list(plan.candidate_inventory)
        if not inventory or len(set(inventory)) != len(inventory) or plan.candidate_id not in inventory:
            raise PolicyInputError("INVALID_CANDIDATE_INVENTORY")
        assessment_ids = [row.candidate_id for row in plan.candidate_assessments]
        if (len(set(assessment_ids)) != len(assessment_ids) or plan.candidate_id in assessment_ids
                or set(assessment_ids) != set(inventory) - {plan.candidate_id}):
            raise PolicyInputError("INVALID_CANDIDATE_ASSESSMENTS")
        evidence = {row.evidence_id: row for row in plan.evidence_inventory}
        if len(evidence) != len(plan.evidence_inventory):
            raise PolicyInputError("INVALID_EVIDENCE_INVENTORY")
        for proof in plan.evidence_inventory:
            if (proof.candidate_id not in assessment_ids or proof.proof_type not in
                    {"STATIC_AST_CONTRACT", "SIGNED_ACTION_COMPARISON", "AUTHORIZED_EVENT_MANIFEST_BUNDLE", "SYNTHETIC_LEDGER_PG_INVENTORY"} or
                    len(proof.artifact_sha256) != 64 or len(proof.contract_sha256) != 64 or
                    not proof.required_action_ids or
                    not set(proof.required_action_ids).issubset(set(action_ids))):
                raise PolicyInputError("INVALID_EVIDENCE_PROOF")
            if proof.proof_type == "SYNTHETIC_LEDGER_PG_INVENTORY" and (
                not proof.source_ledger_sha256 or len(proof.source_ledger_sha256) != 64
                or not proof.observed_inventory_sha256 or len(proof.observed_inventory_sha256) != 64
                or not proof.source_receipt_ids or len(set(proof.source_receipt_ids)) != len(proof.source_receipt_ids)
                or not proof.source_plan_id or not proof.source_snapshot_sha256
                or len(proof.source_snapshot_sha256) != 64
            ):
                raise PolicyInputError("INVALID_SEALED_EVENT_EVIDENCE_BINDING")
        for row in plan.candidate_assessments:
            if row.status not in ALLOWED_ASSESSMENTS or not row.reason:
                raise PolicyInputError("INVALID_CANDIDATE_ASSESSMENT")
            if row.status in {"CONTRADICTED", "LOGICALLY_EXCLUDED", "SUPPORTED", "EQUIVALENT_ACCEPTABLE"} and not row.evidence_ids:
                raise PolicyInputError("ASSESSMENT_EVIDENCE_REQUIRED")
            if any(item not in evidence or evidence[item].candidate_id != row.candidate_id for item in row.evidence_ids):
                raise PolicyInputError("ASSESSMENT_EVIDENCE_NOT_BOUND")
            if row.status in {"UNTESTED", "INSUFFICIENT", "UNSUPPORTED"} and row.evidence_ids:
                raise PolicyInputError("UNRESOLVED_ASSESSMENT_HAS_PROOF")
        if plan.intervention_scope_status not in {"EXACT_LOCAL_VALIDATED", "NOT_VALIDATED"}:
            raise PolicyInputError("INVALID_INTERVENTION_SCOPE_STATUS")
        if plan.max_sql_executions <= 0 or plan.max_wall_ms <= 0 or plan.max_result_rows <= 0:
            raise PolicyInputError("INVALID_RESOURCE_BUDGET")
        if plan.plan_id != plan_identity(plan):
            raise PolicyInputError("PLAN_CONTENT_IDENTITY_MISMATCH")
        return {row.metric_id: row for row in plan.metric_specs}

    @staticmethod
    def _rows(receipt: ExecutionReceiptV4, keys: tuple[str, ...]) -> dict[tuple[Any, ...], dict[str, Any]]:
        if len(set(receipt.result_columns)) != len(receipt.result_columns):
            raise PolicyInputError("DUPLICATE_RESULT_COLUMN")
        if any(key not in receipt.result_columns for key in keys):
            raise PolicyInputError("INVALID_KEY_SCHEMA")
        rows: dict[tuple[Any, ...], dict[str, Any]] = {}
        for values in receipt.result_rows:
            if len(values) != len(receipt.result_columns):
                raise PolicyInputError("MISMATCHED_RESULT_SCHEMA")
            row = dict(zip(receipt.result_columns, values))
            key = tuple(row[column] for column in keys)
            if any(value is None for value in key):
                raise PolicyInputError("NULL_RESULT_KEY")
            if key in rows:
                raise PolicyInputError("DUPLICATE_RESULT_KEY")
            rows[key] = row
        return rows

    @staticmethod
    def _validate_metric_value(value: Any, spec: MetricSpec) -> None:
        if value is None:
            if not spec.nullable:
                raise PolicyInputError(f"NULL_FORBIDDEN:{spec.metric_id}")
            return
        if isinstance(value, bool) or not isinstance(value, (int, float, Decimal)):
            raise PolicyInputError(f"INVALID_METRIC_TYPE:{spec.metric_id}")
        if isinstance(value, float) and not math.isfinite(value):
            raise PolicyInputError(f"INVALID_NUMERIC_VALUE:{spec.metric_id}")
        if isinstance(value, Decimal) and not value.is_finite():
            raise PolicyInputError(f"INVALID_NUMERIC_VALUE:{spec.metric_id}")
        if spec.nonnegative and value < 0:
            raise PolicyInputError(f"NEGATIVE_METRIC_VALUE:{spec.metric_id}")
        if spec.value_type in {"INTEGER", "BIGINT"} and not isinstance(value, int):
            raise PolicyInputError(f"NON_INTEGER_METRIC_VALUE:{spec.metric_id}")

    def _decision(
        self, verdict: str, receipt_ids: tuple[str, ...], reasons: list[str], *,
        target_recovered: bool = False, target_was_discrepant: bool = False,
        any_contract_discrepancy: bool = False, contract_check_complete: bool = False,
        constraints: bool = False, mandatory: bool = False, ambiguity: bool = False,
        exact: bool = False, harmful: str = "REJECTED", noop: str = "REJECTED",
    ) -> VerificationDecisionV4:
        return VerificationDecisionV4(
            self.version, verdict, target_recovered, target_was_discrepant,
            any_contract_discrepancy, contract_check_complete, constraints,
            mandatory, ambiguity, exact, harmful, noop,
            tuple(dict.fromkeys(reasons)), receipt_ids,
        )

    def evaluate(
        self, *, plan: ReceiptPlan, receipts: Iterable[ExecutionReceiptV4],
        broker_verified_receipt_ids: set[str],
        supporting_receipts: Iterable[ExecutionReceiptV4] = (),
        event_evidence: dict[str, Any] | None = None,
        event_evidence_consistent: bool = True,
    ) -> VerificationDecisionV4:
        metric_specs = self._validate_plan(plan)
        rows = tuple(receipts)
        receipt_ids = tuple(row.receipt_id for row in rows)
        reasons: list[str] = []
        if len(set(receipt_ids)) != len(rows):
            reasons.append("DUPLICATE_RECEIPT_ID")
        if len({row.action_id for row in rows}) != len(rows):
            reasons.append("DUPLICATE_ACTION_RECEIPT")
        expected = {action.action_id: action for action in plan.actions}
        actual = {row.action_id: row for row in rows}
        if set(actual) != set(expected):
            reasons.append("RECEIPT_INVENTORY_MISMATCH")
        for action_id, action in expected.items():
            row = actual.get(action_id)
            if row is None:
                continue
            if row.receipt_id not in broker_verified_receipt_ids:
                reasons.append("SIGNATURE_NOT_VERIFIED_BY_ISSUER")
            if (row.plan_id, row.incident_handle, row.candidate_id) != (plan.plan_id, plan.incident_handle, plan.candidate_id):
                reasons.append("PLAN_IDENTITY_MISMATCH")
            if row.role != action.role or row.template_sha256 != action.template_sha256 or row.patch_sha256 != action.patch_sha256:
                reasons.append("ACTION_ROLE_OR_TEMPLATE_MISMATCH")
            if row.mandatory != action.mandatory:
                reasons.append("CALLER_MANDATORY_OVERRIDE")
            if row.issuer != "DATASENTINEL_BATCH09_BROKER" or row.schema_version != "4.0.0":
                reasons.append("INVALID_RECEIPT_PROVENANCE")
            if not row.run_id or not row.execution_backend.startswith("POSTGRESQL_"):
                reasons.append("INVALID_RUN_OR_BACKEND_PROVENANCE")
            if row.execution_path != "BATCH09_ISOLATED_HTTP_BROKER":
                reasons.append("INVALID_EXECUTION_PATH")
            if not row.db_role.startswith((
                "ds_diag_b09_", "ds_diag_b10_", "ds_diag_b11_", "ds_diag_b12_", "ds_diag_b13_", "ds_diag_b14_",
            )) or not row.transaction_read_only:
                reasons.append("INVALID_DATABASE_ROLE_OR_MODE")
            if row.transaction_isolation.lower() != "repeatable read":
                reasons.append("INVALID_TRANSACTION_ISOLATION")
        if len({row.run_id for row in rows}) != 1:
            reasons.append("RUN_ID_MISMATCH")
        if len({(row.snapshot_sha256, row.snapshot_token_sha256) for row in rows}) != 1:
            reasons.append("SNAPSHOT_MISMATCH")
        mandatory_ok = all(
            (not spec.mandatory) or (
                actual.get(action_id) is not None
                and actual[action_id].execution_status == "EXECUTED_SUCCESS"
            ) for action_id, spec in expected.items()
        )
        if not mandatory_ok:
            reasons.append("MANDATORY_EXECUTION_MISSING_OR_FAILED")
        if reasons or not mandatory_ok:
            return self._decision("INSUFFICIENT_EVIDENCE", receipt_ids, reasons, mandatory=mandatory_ok)

        action_columns = {
            "OBSERVE": set(plan.key_columns + plan.metric_columns),
            "PATCH_SAFE": set(plan.key_columns + plan.metric_columns),
            "PATCH_HARMFUL": set(plan.key_columns + plan.metric_columns),
            "PATCH_NOOP": set(plan.key_columns + plan.metric_columns),
            "CHECK_ORDERS": set(plan.key_columns + ("m01",)),
            "CHECK_ITEMS": set(plan.key_columns + tuple(x for x in plan.metric_columns if x in {"m02", "m03"})),
            "CHECK_PAYMENTS": set(plan.key_columns + tuple(x for x in plan.metric_columns if x in {"m04", "m05"})),
        }
        try:
            mapped = {action_id: self._rows(actual[action_id], plan.key_columns) for action_id in action_columns}
            for action_id, required in action_columns.items():
                if set(actual[action_id].result_columns) != required:
                    raise PolicyInputError(f"INVALID_RESULT_COLUMNS:{action_id}")
            expected_keys = set(plan.expected_key_universe)
            if any(set(value) != expected_keys for value in mapped.values()):
                raise PolicyInputError("COHORT_KEY_SET_MISMATCH")
            reference: dict[tuple[Any, ...], dict[str, Any]] = {}
            for key in expected_keys:
                reference[key] = {
                    **mapped["CHECK_ORDERS"][key],
                    **mapped["CHECK_ITEMS"][key],
                    **mapped["CHECK_PAYMENTS"][key],
                }
            for source in (*mapped.values(), reference):
                for row in source.values():
                    for metric, spec in metric_specs.items():
                        if metric in row:
                            self._validate_metric_value(row[metric], spec)
        except (KeyError, PolicyInputError) as exc:
            reasons.append(str(exc))
            return self._decision("INSUFFICIENT_EVIDENCE", receipt_ids, reasons, mandatory=True)

        observed = mapped["OBSERVE"]
        safe = mapped["PATCH_SAFE"]
        harmful_rows = mapped["PATCH_HARMFUL"]
        noop_rows = mapped["PATCH_NOOP"]
        expected_keys = set(plan.expected_key_universe)
        complete = all(reference[key].get(metric) is not None for key in expected_keys for metric in plan.metric_columns)
        any_discrepancy = any(
            observed[key].get(metric) != reference[key].get(metric)
            for key in expected_keys for metric in plan.metric_columns
        )
        target_was_discrepant = any(
            observed[key].get(metric) != reference[key].get(metric)
            for key in expected_keys for metric in plan.target_metrics
        )
        target_values_known = all(
            reference[key].get(metric) is not None and safe[key].get(metric) is not None
            for key in expected_keys for metric in plan.target_metrics
        )
        target_recovered = target_was_discrepant and target_values_known and all(
            safe[key].get(metric) == reference[key].get(metric)
            for key in expected_keys for metric in plan.target_metrics
        )
        safe_constraints = complete and all(
            safe[key].get(metric) == reference[key].get(metric)
            for key in expected_keys for metric in plan.metric_columns
        )
        safe_changed = any(
            safe[key].get(metric) != observed[key].get(metric)
            for key in expected_keys for metric in plan.metric_columns
        )
        harmful_target = target_was_discrepant and all(
            reference[key].get(metric) is not None
            and harmful_rows[key].get(metric) == reference[key].get(metric)
            for key in expected_keys for metric in plan.target_metrics
        )
        harmful_constraints = complete and all(
            harmful_rows[key].get(metric) == reference[key].get(metric)
            for key in expected_keys for metric in plan.metric_columns
        )
        noop_changed = any(
            noop_rows[key].get(metric) != observed[key].get(metric)
            for key in expected_keys for metric in plan.metric_columns
        )
        evidence_actions_complete = all(
            all(action_id in actual and actual[action_id].execution_status == "EXECUTED_SUCCESS"
                for action_id in proof.required_action_ids)
            for proof in plan.evidence_inventory
        )
        supporting_rows = tuple(supporting_receipts)
        supporting_by_id = {row.receipt_id: row for row in supporting_rows}
        sealed_event_proofs = [
            proof for proof in plan.evidence_inventory
            if proof.proof_type == "SYNTHETIC_LEDGER_PG_INVENTORY"
        ]
        if len(supporting_by_id) != len(supporting_rows):
            reasons.append("DUPLICATE_SUPPORTING_RECEIPT_ID")
        for proof in sealed_event_proofs:
            source_rows = [supporting_by_id.get(receipt_id) for receipt_id in proof.source_receipt_ids]
            if any(row is None for row in source_rows):
                reasons.append("SEALED_EVENT_SOURCE_RECEIPT_MISSING")
                continue
            for row in source_rows:
                assert row is not None
                if (
                    row.receipt_id not in broker_verified_receipt_ids
                    or row.incident_handle != plan.incident_handle
                    or row.run_id not in {receipt.run_id for receipt in rows}
                    or row.plan_id != proof.source_plan_id
                    or row.candidate_id != "DETECTION_ONLY"
                    or not row.action_id.startswith("EVENT_INVENTORY_")
                    or row.execution_status != "EXECUTED_SUCCESS"
                    or row.snapshot_sha256 != proof.source_snapshot_sha256
                    or not row.transaction_read_only
                    or row.transaction_isolation.lower() != "repeatable read"
                ):
                    reasons.append("SEALED_EVENT_SOURCE_RECEIPT_BINDING_INVALID")
            if (
                len(source_rows) != len(proof.required_action_ids)
                or {row.action_id for row in source_rows if row is not None}
                != set(proof.required_action_ids)
            ):
                reasons.append("SEALED_EVENT_SOURCE_ACTION_INVENTORY_INVALID")
            current_event_receipts = {
                row.receipt_id for row in rows if row.action_id.startswith("EVENT_INVENTORY_")
            }
            if (
                event_evidence is None
                or event_evidence.get("status") != "NO_EVENT_DISCREPANCY_IN_SCOPE"
                or event_evidence.get("source_ledger_sha256") != proof.source_ledger_sha256
                or event_evidence.get("inventory_sha256") != proof.observed_inventory_sha256
                or event_evidence.get("plan_id") != plan.plan_id
                or event_evidence.get("incident_handle") != plan.incident_handle
                or event_evidence.get("artifact_sha256") != proof.artifact_sha256
                or event_evidence.get("contract_sha256") != proof.contract_sha256
                or set(event_evidence.get("receipt_ids", ())) != current_event_receipts
                or not event_evidence_consistent
            ):
                reasons.append("SEALED_EVENT_EVIDENCE_NOT_BOUND_TO_CURRENT_PLAN")
        if reasons and sealed_event_proofs:
            return self._decision("INSUFFICIENT_EVIDENCE", receipt_ids, reasons, mandatory=mandatory_ok)
        ambiguity_resolved = bool(plan.candidate_assessments) and evidence_actions_complete and all(
            row.status in RESOLVED_ALTERNATIVES for row in plan.candidate_assessments
        )
        exact = plan.intervention_scope_status == "EXACT_LOCAL_VALIDATED"
        harmful_verdict = "SUPPORTED_TARGET_ONLY" if harmful_target else "REJECTED"
        noop_verdict = "UNEXPECTED_CHANGE" if noop_changed else "REJECTED"

        if not complete:
            reasons.append("CONTRACT_REFERENCE_INCOMPLETE_OR_UNKNOWN")
        if not any_discrepancy:
            reasons.append("NO_CONTRACT_DISCREPANCY_OBSERVED")
        elif not target_was_discrepant:
            reasons.append("TARGET_CLEAN_OTHER_CONTRACT_DISCREPANCY")
        if target_was_discrepant and not target_recovered:
            reasons.append("TARGET_NOT_RECOVERED")
        if target_was_discrepant and not safe_constraints:
            reasons.append("INDEPENDENT_CONSTRAINT_MISMATCH")
        if target_was_discrepant and not safe_changed:
            reasons.append("NO_OP_INTERVENTION")
        if harmful_target and not harmful_constraints:
            reasons.append("HARMFUL_TARGET_ONLY_PATCH_REJECTED_BY_INVARIANTS")
        if not ambiguity_resolved:
            reasons.append("PLAUSIBLE_ALTERNATIVES_NOT_DISTINGUISHED")
        if not exact:
            reasons.append("INTERVENTION_NOT_EXACTLY_SCOPED")
        if noop_changed:
            reasons.append("NOOP_CONTROL_INTEGRITY_VIOLATION")

        if noop_changed:
            verdict = "INSUFFICIENT_EVIDENCE"
        elif not complete:
            verdict = "INSUFFICIENT_EVIDENCE"
        elif not any_discrepancy:
            verdict = "CLEAN_NO_DISCREPANCY"
        elif not target_was_discrepant:
            verdict = "TARGET_CLEAN_OTHER_DISCREPANCY"
        elif target_recovered and safe_constraints and safe_changed and exact and ambiguity_resolved:
            verdict = "VERIFIED_IN_SCOPE"
        elif target_recovered and safe_constraints and safe_changed and exact:
            verdict = "SUPPORTED_NOT_UNIQUE"
        else:
            verdict = "DIAGNOSED_UNVERIFIED"
        return self._decision(
            verdict, receipt_ids, reasons, target_recovered=target_recovered,
            target_was_discrepant=target_was_discrepant,
            any_contract_discrepancy=any_discrepancy,
            contract_check_complete=complete, constraints=safe_constraints,
            mandatory=True, ambiguity=ambiguity_resolved, exact=exact,
            harmful=harmful_verdict, noop=noop_verdict,
        )
