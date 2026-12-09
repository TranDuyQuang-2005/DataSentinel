"""Fail-closed verification policy bound to a trusted receipt plan."""
from __future__ import annotations

from dataclasses import replace
from typing import Any, Iterable

from .models import ExecutionReceiptV3, ReceiptPlan, VerificationDecisionV3


class PolicyInputError(ValueError):
    pass


class VerificationPolicyV3:
    version = "3.0.0-batch08-development"

    @staticmethod
    def _rows(receipt: ExecutionReceiptV3, keys: tuple[str, ...]) -> dict[tuple[Any, ...], dict[str, Any]]:
        if not keys or any(key not in receipt.result_columns for key in keys):
            raise PolicyInputError("INVALID_KEY_SCHEMA")
        rows: dict[tuple[Any, ...], dict[str, Any]] = {}
        for values in receipt.result_rows:
            if len(values) != len(receipt.result_columns):
                raise PolicyInputError("MISMATCHED_RESULT_SCHEMA")
            row = dict(zip(receipt.result_columns, values))
            key = tuple(row[column] for column in keys)
            if key in rows:
                raise PolicyInputError("DUPLICATE_RESULT_KEY")
            rows[key] = row
        return rows

    def evaluate(
        self,
        *,
        plan: ReceiptPlan,
        receipts: Iterable[ExecutionReceiptV3],
        broker_verified_receipt_ids: set[str],
    ) -> VerificationDecisionV3:
        rows = tuple(receipts)
        reasons: list[str] = []
        if not plan.target_metrics or any(metric not in plan.metric_columns for metric in plan.target_metrics):
            raise PolicyInputError("INVALID_TARGET_PLAN")
        if len({row.receipt_id for row in rows}) != len(rows):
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
            if row.issuer != "DATASENTINEL_BATCH08_BROKER":
                reasons.append("INVALID_RECEIPT_ISSUER")
            if row.schema_version != "3.0.0":
                reasons.append("INVALID_RECEIPT_SCHEMA_VERSION")
            if not row.run_id or not row.execution_backend.startswith("POSTGRESQL_"):
                reasons.append("INVALID_RUN_OR_BACKEND_PROVENANCE")
            if row.execution_path != "BATCH08_ISOLATED_HTTP_BROKER":
                reasons.append("INVALID_EXECUTION_PATH")
            if row.db_role != "ds_diagnose_b08" or not row.transaction_read_only:
                reasons.append("INVALID_DATABASE_ROLE_OR_MODE")
            if row.transaction_isolation.lower() != "repeatable read":
                reasons.append("INVALID_TRANSACTION_ISOLATION")
        if len({row.run_id for row in rows}) != 1:
            reasons.append("RUN_ID_MISMATCH")
        snapshots = {(row.snapshot_sha256, row.snapshot_token_sha256) for row in rows}
        if len(snapshots) != 1:
            reasons.append("SNAPSHOT_MISMATCH")
        mandatory_ok = all(
            (not spec.mandatory) or (actual.get(action_id) is not None and actual[action_id].execution_status == "EXECUTED_SUCCESS")
            for action_id, spec in expected.items()
        )
        if not mandatory_ok:
            reasons.append("MANDATORY_EXECUTION_MISSING_OR_FAILED")
        structural_ok = not reasons
        receipt_ids = tuple(row.receipt_id for row in rows)
        if not structural_ok or not mandatory_ok:
            return VerificationDecisionV3(
                self.version, "INSUFFICIENT_EVIDENCE", False, False, False,
                mandatory_ok, False, "REJECTED", "REJECTED", tuple(dict.fromkeys(reasons)), receipt_ids,
            )

        try:
            observed = self._rows(actual["OBSERVE"], plan.key_columns)
            safe = self._rows(actual["PATCH_SAFE"], plan.key_columns)
            harmful = self._rows(actual["PATCH_HARMFUL"], plan.key_columns)
            noop = self._rows(actual["PATCH_NOOP"], plan.key_columns)
            orders = self._rows(actual["CHECK_ORDERS"], plan.key_columns)
            items = self._rows(actual["CHECK_ITEMS"], plan.key_columns)
            payments = self._rows(actual["CHECK_PAYMENTS"], plan.key_columns)
        except (KeyError, PolicyInputError) as exc:
            reasons.append(str(exc))
            return VerificationDecisionV3(
                self.version, "INSUFFICIENT_EVIDENCE", False, False, False,
                True, False, "REJECTED", "REJECTED", tuple(reasons), receipt_ids,
            )
        required_columns = {
            "OBSERVE": set(plan.key_columns + plan.metric_columns),
            "PATCH_SAFE": set(plan.key_columns + plan.metric_columns),
            "PATCH_HARMFUL": set(plan.key_columns + plan.metric_columns),
            "PATCH_NOOP": set(plan.key_columns + plan.metric_columns),
            "CHECK_ORDERS": set(plan.key_columns + ("m01",)),
            "CHECK_ITEMS": set(plan.key_columns + ("m02", "m03")),
            "CHECK_PAYMENTS": set(plan.key_columns + ("m04", "m05")),
        }
        missing_columns = [
            action_id for action_id, required in required_columns.items()
            if not required.issubset(set(actual[action_id].result_columns))
        ]
        if missing_columns:
            reasons.append("MISSING_REQUIRED_RESULT_COLUMNS:" + ",".join(missing_columns))
            return VerificationDecisionV3(
                self.version, "INSUFFICIENT_EVIDENCE", False, False, False,
                True, False, "REJECTED", "REJECTED", tuple(reasons), receipt_ids,
            )
        key_sets = [set(value) for value in (observed, safe, harmful, noop, orders, items, payments)]
        if any(keys != key_sets[0] for keys in key_sets[1:]):
            reasons.append("COHORT_KEY_SET_MISMATCH")
            return VerificationDecisionV3(
                self.version, "INSUFFICIENT_EVIDENCE", False, False, False,
                True, False, "REJECTED", "REJECTED", tuple(reasons), receipt_ids,
            )
        expected_rows: dict[tuple[Any, ...], dict[str, Any]] = {}
        for key in key_sets[0]:
            expected_rows[key] = {**orders[key], **items[key], **payments[key]}
        target_was_discrepant = any(
            observed[key].get(metric) != expected_rows[key].get(metric)
            for key in key_sets[0] for metric in plan.target_metrics
        )
        target_recovered = target_was_discrepant and all(
            safe[key].get(metric) == expected_rows[key].get(metric)
            for key in key_sets[0] for metric in plan.target_metrics
        )
        safe_constraints = all(
            safe[key].get(metric) == expected_rows[key].get(metric)
            for key in key_sets[0] for metric in plan.metric_columns
        )
        safe_changed = any(safe[key].get(metric) != observed[key].get(metric) for key in key_sets[0] for metric in plan.metric_columns)
        harmful_target = target_was_discrepant and all(
            harmful[key].get(metric) == expected_rows[key].get(metric)
            for key in key_sets[0] for metric in plan.target_metrics
        )
        harmful_constraints = all(
            harmful[key].get(metric) == expected_rows[key].get(metric)
            for key in key_sets[0] for metric in plan.metric_columns
        )
        noop_changed = any(noop[key].get(metric) != observed[key].get(metric) for key in key_sets[0] for metric in plan.metric_columns)
        target_only_harmful = "SUPPORTED_TARGET_ONLY" if harmful_target else "REJECTED"
        noop_verdict = "REJECTED" if not noop_changed else "UNEXPECTED_CHANGE"
        ambiguity_resolved = not plan.untested_plausible_candidates
        if not target_was_discrepant:
            reasons.append("TARGET_ALREADY_CORRECT_OR_UNOBSERVED")
        if not target_recovered:
            reasons.append("TARGET_NOT_RECOVERED")
        if not safe_constraints:
            reasons.append("INDEPENDENT_CONSTRAINT_MISMATCH")
        if not safe_changed:
            reasons.append("NO_OP_INTERVENTION")
        if harmful_target and not harmful_constraints:
            reasons.append("HARMFUL_TARGET_ONLY_PATCH_REJECTED_BY_INVARIANTS")
        if not ambiguity_resolved:
            reasons.append("UNTESTED_PLAUSIBLE_ALTERNATIVES")
        if plan.scope == "AGGREGATES_ONLY":
            verdict = "AMBIGUOUS" if target_was_discrepant else "INSUFFICIENT_EVIDENCE"
        elif not target_was_discrepant:
            verdict = "CLEAN_NO_DISCREPANCY"
        elif target_recovered and safe_constraints and safe_changed and ambiguity_resolved:
            verdict = "VERIFIED_IN_SCOPE"
        elif target_recovered and safe_constraints:
            verdict = "SUPPORTED_NOT_UNIQUE"
        else:
            verdict = "REJECTED"
        return VerificationDecisionV3(
            self.version, verdict, target_recovered, target_was_discrepant,
            safe_constraints, mandatory_ok, ambiguity_resolved,
            target_only_harmful, noop_verdict, tuple(reasons), receipt_ids,
        )
