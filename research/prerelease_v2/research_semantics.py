"""Authoritative RQ and method semantics for Pre-Release Closure v2.

Historical artifacts are append-only.  This module creates a corrected view
without rewriting their measurements or pretending that ranking heuristics
were executions of the registered B1--B4 baselines.
"""
from __future__ import annotations

from copy import deepcopy
from typing import Any, Mapping


RQ_DEFINITIONS = {
    "RQ1": "N1/N2 business-context augmentation versus strong typed technical lineage",
    "RQ2": "N3 multi-constraint verification versus target-only replay",
    "RQ3": "N4 ambiguity and unobservability at matched coverage",
    "RQ4": "Frozen-engine transfer through reviewed configuration and contracts",
    "RQ5": "N5 frozen supervised ranking plus downstream grounded-safe diagnosis",
    "RQ6": "N6 adaptive cost-quality frontier",
}

METHOD_DEFINITIONS = {
    "D0": "Detection only; no RCA and no replay verification",
    "B1": "Strong typed technical lineage with the same public rule evidence and no business mapping",
    "B2": "Business-aware deterministic ranking without replay verification",
    "B3": "Target-only replay verification",
    "B4": "Fixed multi-constraint replay verification",
    "P0": "Deterministic BCRV; canonical verification authority",
    "P1": "Frozen logistic-regression ranking followed by the P0/broker verifier",
    "P2": "Frozen LightGBM ranking followed by the P0/broker verifier",
    "P3": "Experimental adaptive scheduler; never product verification authority",
}

LEGACY_RANKING_ALIASES = {
    "B1_DETERMINISTIC_HASH": "RANK_HASH_DETERMINISTIC",
    "B2_TRAIN_FAMILY_PRIOR": "RANK_TRAIN_FAMILY_PRIOR",
    "B3_PUBLIC_TECHNICAL_SCORE_P0": "RANK_PUBLIC_TECHNICAL_SCORE",
    "B3_TECHNICAL_ONLY": "RANK_PUBLIC_TECHNICAL_SCORE",
    "B4_FAMILY_PRIOR_PLUS_TECHNICAL": "RANK_FAMILY_PRIOR_PLUS_TECHNICAL",
    "B4_BUSINESS_AWARE": "RANK_FAMILY_PRIOR_PLUS_TECHNICAL",
}


def corrected_historical_matrix(document: Mapping[str, Any]) -> dict[str, Any]:
    """Return an append-only semantic correction for a legacy matrix."""

    rows = document.get("rows")
    if not isinstance(rows, list):
        raise ValueError("LEGACY_MATRIX_ROWS_INVALID")
    corrected_rows: list[dict[str, Any]] = []
    for raw in rows:
        if not isinstance(raw, Mapping):
            raise ValueError("LEGACY_MATRIX_ROW_INVALID")
        row = deepcopy(dict(raw))
        method = str(row.get("method", ""))
        if method in LEGACY_RANKING_ALIASES:
            row["historical_method"] = method
            row["method"] = LEGACY_RANKING_ALIASES[method]
            row["baseline_semantics_valid"] = False
            row["correction_reason"] = (
                "HISTORICAL_RANKING_HEURISTIC_WAS_NOT_THE_REGISTERED_"
                "D0_B1_B2_B3_B4_METHOD"
            )
        else:
            row["baseline_semantics_valid"] = method in {"D0_DETECTION_ONLY", "P0", "P1", "P2"}
        corrected_rows.append(row)
    return {
        "schema_version": "datasentinel-prerelease-method-semantics-correction-1.0.0",
        "claim_status": "MEASURED_APPEND_ONLY_CORRECTION",
        "historical_run_id": document.get("run_id"),
        "historical_schema_version": document.get("schema_version"),
        "historical_measurements_changed": False,
        "rq_definitions": dict(RQ_DEFINITIONS),
        "method_definitions": dict(METHOD_DEFINITIONS),
        "official_baselines_current_measurement_status": {
            "D0": "REQUIRES_TYPED_DETECTION_REVALIDATION",
            "B1": "NOT_MEASURED_UNDER_CORRECT_DEFINITION",
            "B2": "NOT_MEASURED_UNDER_CORRECT_DEFINITION",
            "B3": "PARTIAL_EXISTING_TARGET_ONLY_COUNTERFACTUAL",
            "B4": "PARTIAL_EXISTING_MULTI_CONSTRAINT_EXECUTION",
            "P0": "REQUIRES_CORRECTED_EXACT_CAUSE_REVALIDATION",
            "P1": "RANKING_MEASURED_VERIFICATION_REQUIRES_REVALIDATION",
            "P2": "RANKING_MEASURED_VERIFICATION_REQUIRES_REVALIDATION",
            "P3": "NOT_A_PRODUCT_METHOD",
        },
        "rows": corrected_rows,
        "gsdr": "NOT_ESTABLISHED",
        "superiority": "NO_SUPERIORITY_DEMONSTRATED",
    }
