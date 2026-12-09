"""Contract-driven, gold-denied RCA engine for protocol IEV1-20261204-01.

This package is runtime-safe: it must not import a generator, evaluator,
private label store, pristine world, or reference SQL.  P0 remains the only
decision authority; optional rankers may only reorder candidates.
"""

from .public import (
    PublicIncident,
    PublicInputError,
    derive_public_candidates,
    validate_public_incident,
)
from .compiler import ActionPlan, CompileResult, compile_candidate_action
from .broker import ConnectorRegistry, IndependentEngineBroker

__all__ = [
    "ActionPlan",
    "CompileResult",
    "ConnectorRegistry",
    "IndependentEngineBroker",
    "PublicIncident",
    "PublicInputError",
    "compile_candidate_action",
    "derive_public_candidates",
    "validate_public_incident",
]
