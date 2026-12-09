"""Advanced, bounded DataSentinel research utilities.

This package is append-only relative to the frozen SSIIC checkpoint.  It may
consume public contracts and exposed development evidence, but it must never
read benchmark gold in runtime ranking or activate N6 in the product.
"""

from .business_ranking import (
    BusinessRankingResult,
    rank_business_aware,
    rank_technical,
    score_business_context,
)
from .design_audit import audit_locked_design_inventory

__all__ = [
    "BusinessRankingResult",
    "audit_locked_design_inventory",
    "rank_business_aware",
    "rank_technical",
    "score_business_context",
]
