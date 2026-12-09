"""Versioned trust boundary for Full-Scope Remediation v2.

This package is deliberately separate from every frozen Independent Science
entrypoint.  It contains the evidence, receipt, budget, decision and evaluator
primitives that a successor runtime must call.  None of the modules reads a
private label, pristine world, database credential or signing key at import
time.
"""

from .budget import BudgetExceeded, BudgetLedger, Cost, Limits
from .authority import CanonicalDecisionAuthority
from .decision import decide_incident
from .evaluator import evaluate_exact_cases
from .evidence import evaluate_inventory_bundle, evaluate_key_multiset
from .receipts import ReceiptExpectation, issue_receipt, verify_receipt_graph

__all__ = [
    "BudgetExceeded",
    "BudgetLedger",
    "CanonicalDecisionAuthority",
    "Cost",
    "Limits",
    "ReceiptExpectation",
    "decide_incident",
    "evaluate_exact_cases",
    "evaluate_inventory_bundle",
    "evaluate_key_multiset",
    "issue_receipt",
    "verify_receipt_graph",
]
