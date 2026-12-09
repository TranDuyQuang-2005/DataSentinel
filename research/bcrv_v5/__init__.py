"""BCRV v5 capability-driven core.

This package is an additive successor to the frozen :mod:`research.bcrv_v4`
implementation.  It deliberately contains no dataset generator, evaluator or
private-label dependency.
"""

from .binding import (
    ActionBindingV5,
    BoundPlanV5,
    EvidenceBindingV5,
    PlanBindingError,
    seal_plan,
    validate_receipt_binding,
)
from .capability import (
    CapabilityReport,
    DiagnosisHypothesis,
    FamilyCapability,
    FaultFamily,
    analyze_capabilities,
)
from .identity import (
    AST_IDENTITY_VERSION,
    POSTGRES_DIALECT,
    canonical_ast_document,
    canonical_contract_identity,
    canonical_sql_identity,
)
from .taxonomy import FailureClass, FailureStage, classify_failure, summarize_failures

__all__ = [
    "AST_IDENTITY_VERSION",
    "POSTGRES_DIALECT",
    "ActionBindingV5",
    "BoundPlanV5",
    "CapabilityReport",
    "DiagnosisHypothesis",
    "EvidenceBindingV5",
    "FailureClass",
    "FailureStage",
    "FamilyCapability",
    "FaultFamily",
    "PlanBindingError",
    "analyze_capabilities",
    "canonical_ast_document",
    "canonical_contract_identity",
    "canonical_sql_identity",
    "classify_failure",
    "seal_plan",
    "summarize_failures",
    "validate_receipt_binding",
]
