"""Composition root for broker-owned budget, receipt and final authority."""
from __future__ import annotations

from dataclasses import asdict
from datetime import datetime
from typing import Any, Iterable, Mapping

from .budget import BudgetLedger, Cost
from .decision import decide_incident
from .receipts import ReceiptExpectation, digest, verify_receipt_graph


class CanonicalDecisionAuthority:
    """The only v2 component allowed to turn proofs into a final verdict.

    Candidate executors and rankers can return evidence only.  A caller cannot
    pass a verdict into this API.
    """

    def __init__(self, budget_ledger: BudgetLedger, signing_key: bytes):
        if not signing_key:
            raise ValueError("BROKER_SIGNING_KEY_REQUIRED")
        self._budget = budget_ledger
        self._signing_key = signing_key

    def reserve_attempt(
        self, session_id: str, request_id: str, payload_digest: str, estimated: Cost
    ) -> dict[str, Any]:
        return self._budget.reserve(session_id, request_id, payload_digest, estimated)

    def finalize_attempt(
        self,
        reservation_id: str,
        actual_cost: Cost,
        *,
        outcome: str,
        receipts: Iterable[Mapping[str, Any]],
        expectations: Iterable[ReceiptExpectation],
        discrepancy: str,
        candidate_inventory: Iterable[str],
        proofs: Iterable[Mapping[str, Any]],
        now: datetime | None = None,
    ) -> dict[str, Any]:
        receipt_rows = [dict(row) for row in receipts]
        graph = verify_receipt_graph(
            receipt_rows, expectations, self._signing_key, now=now,
        )
        # Settlement requires a durable receipt identifier.  Missing receipts
        # receive an explicit non-verifying sentinel tied to the reservation;
        # it cannot be reused and is not accepted as evidence.
        receipt_ids = sorted(
            str(row["receipt_id"])
            for row in receipt_rows
            if isinstance(row.get("receipt_id"), str)
        )
        durable_receipt_id = (
            "RV2-GRAPH-" + digest(receipt_ids)[:32].upper()
            if receipt_ids
            else "MISSING-RECEIPT-" + reservation_id
        )
        settlement = self._budget.settle(
            reservation_id, actual_cost, outcome=outcome, receipt_id=durable_receipt_id,
        )
        decision = decide_incident(
            discrepancy,
            candidate_inventory,
            proofs,
            valid_receipt_ids=graph["verified_receipt_ids"] if graph["valid"] else [],
            budget_within_limits=bool(settlement["within_budget"]),
            receipt_candidate_bindings={
                str(row["receipt_id"]): str(row.get("candidate_id"))
                for row in receipt_rows
                if isinstance(row.get("receipt_id"), str)
            },
        )
        if not graph["valid"] and decision["verdict"] == "VERIFIED_IN_SCOPE":
            raise AssertionError("INVALID_RECEIPT_GRAPH_CANNOT_VERIFY")
        return {
            "decision": decision,
            "receipt_graph": graph,
            "settlement": settlement,
            "actual_cost": asdict(actual_cost),
            "caller_or_ranker_can_set_verdict": False,
        }
