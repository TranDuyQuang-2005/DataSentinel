"""Frozen Batch 07 verification policy."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from .boundary import ExecutionBoundary, ExecutionReceipt, ReceiptRejected


@dataclass(frozen=True)
class VerificationDecision:
    policy_version: str
    verdict: str
    target_recovered: bool
    all_independent_constraints_passed: bool
    mandatory_receipts_complete: bool
    ambiguity_resolved: bool
    reasons: tuple[str, ...]
    receipt_ids: tuple[str, ...]


class VerificationPolicyV2:
    version = "2.0.0-frozen-before-b07-development-evaluation"

    def evaluate(
        self,
        *,
        boundary: ExecutionBoundary,
        incident_id: str,
        candidate_id: str,
        before: ExecutionReceipt,
        after: ExecutionReceipt,
        reference: ExecutionReceipt,
        checks: Iterable[ExecutionReceipt],
        action_admissible: bool,
        target_columns: tuple[str, ...],
        plausible_unresolved: int,
        mode: str,
    ) -> VerificationDecision:
        receipts = (before, after, reference, *tuple(checks))
        reasons: list[str] = []
        try:
            for receipt in receipts:
                boundary.verify_receipt(receipt, incident_id=incident_id, candidate_id=candidate_id, snapshot_sha256=before.snapshot_sha256)
        except ReceiptRejected as exc:
            return VerificationDecision(self.version, "INSUFFICIENT_EVIDENCE", False, False, False, False, (str(exc),), tuple(r.receipt_id for r in receipts))

        mandatory_ok = all((not receipt.mandatory) or receipt.execution_status == "EXECUTED_SUCCESS" for receipt in receipts)
        if not mandatory_ok:
            reasons.append("MANDATORY_EXECUTION_MISSING_OR_FAILED")
        if not action_admissible:
            reasons.append("INTERVENTION_NOT_ADMISSIBLE")

        before_rows = [dict(zip(before.result_columns, row)) for row in before.result_subset]
        after_rows = [dict(zip(after.result_columns, row)) for row in after.result_subset]
        reference_rows = [dict(zip(reference.result_columns, row)) for row in reference.result_subset]
        target_recovered = bool(after_rows and reference_rows) and all(
            after_rows[0].get(column) == reference_rows[0].get(column) for column in target_columns
        )
        all_constraints = after.result_digest_sha256 == reference.result_digest_sha256
        successful_checks = all((not row.mandatory) or row.execution_status == "EXECUTED_SUCCESS" for row in receipts[3:])
        all_constraints = all_constraints and successful_checks
        ambiguity_resolved = plausible_unresolved <= 1

        if not target_recovered:
            reasons.append("TARGET_NOT_RECOVERED")
        if not all_constraints:
            reasons.append("INDEPENDENT_CONSTRAINT_MISMATCH")
        if not ambiguity_resolved:
            reasons.append("UNRESOLVED_COMPETING_PLAUSIBLE_CAUSE")
        if before.result_digest_sha256 == after.result_digest_sha256:
            reasons.append("NO_OP_INTERVENTION")

        if mode == "TARGET_ONLY":
            verdict = "SUPPORTED_TARGET_ONLY" if mandatory_ok and action_admissible and target_recovered else "REJECTED"
        elif not mandatory_ok:
            verdict = "INSUFFICIENT_EVIDENCE"
        elif not ambiguity_resolved:
            verdict = "AMBIGUOUS_SUPPORTED_NOT_UNIQUE" if target_recovered and all_constraints else "AMBIGUOUS"
        elif action_admissible and target_recovered and all_constraints and before.result_digest_sha256 != after.result_digest_sha256:
            verdict = "VERIFIED_IN_SCOPE"
        else:
            verdict = "REJECTED"
        return VerificationDecision(
            self.version, verdict, target_recovered, all_constraints, mandatory_ok,
            ambiguity_resolved, tuple(reasons), tuple(row.receipt_id for row in receipts),
        )
