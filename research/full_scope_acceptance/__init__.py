"""Bounded integration/evidence acceptance helpers for the frozen full-scope run.

This additive namespace never fits a model, generates benchmark incidents, or
reads evaluator/private assets from the product runtime.  It joins the frozen
ranker to the existing BCRV v4 verification boundary with fail-closed fallback.
"""

from .integrated import integrated_diagnose
from .ranker import FrozenP2Adapter

__all__ = ["FrozenP2Adapter", "integrated_diagnose"]
