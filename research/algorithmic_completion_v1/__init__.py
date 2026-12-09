"""Append-only algorithmic completion primitives for the 2026-12-09 programme.

The package does not import private reference constructors.  Runtime modules
produce locked diagnostic outputs; evaluator-only scoring is kept in
``identity`` and is called after those outputs have been committed.
"""

from .identity import CausalIdentity, ReferenceSpec, score_verification
from .n4 import CombinedInterventionCompiler, HypothesisGenerator, RuntimeCandidate
from .n6 import EvidenceCache, IncrementalInvestigationSession, ProbeReceipt

__all__ = [
    "CausalIdentity",
    "ReferenceSpec",
    "score_verification",
    "CombinedInterventionCompiler",
    "HypothesisGenerator",
    "RuntimeCandidate",
    "EvidenceCache",
    "IncrementalInvestigationSession",
    "ProbeReceipt",
]
