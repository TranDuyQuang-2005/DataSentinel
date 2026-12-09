"""Reference-authoritative metric aggregation with complete-grid checks."""

from __future__ import annotations

from collections import Counter
from typing import Any, Iterable, Mapping


class MetricGridError(ValueError):
    """The accounting grid cannot support a valid denominator."""


def aggregate_method(
    rows: Iterable[Mapping[str, Any]],
    references: Mapping[str, Mapping[str, Any]],
    *,
    method: str,
) -> dict[str, Any]:
    selected = [dict(row) for row in rows if row.get("method") == method]
    expected_ids = set(references)
    ids = [str(row.get("case_id", "")) for row in selected]
    counts = Counter(ids)
    duplicates = sorted(case_id for case_id, count in counts.items() if count > 1)
    missing = sorted(expected_ids - set(ids))
    extra = sorted(set(ids) - expected_ids)
    if duplicates or missing or extra:
        raise MetricGridError(
            f"ACCOUNTING_GRID_INVALID:duplicates={duplicates}:missing={missing}:extra={extra}"
        )
    identifiable_ids = {
        case_id for case_id, reference in references.items()
        if reference.get("identifiable") is True
    }
    supported_ids = {
        case_id for case_id in identifiable_ids
        if references[case_id].get("supported") is True
    }
    clean_ids = {
        case_id for case_id, reference in references.items()
        if reference.get("identifiable") is False
        and reference.get("control_class") == "CLEAN"
    }
    by_id = {str(row["case_id"]): row for row in selected}
    candidate_present = sum(
        int(by_id[case_id].get("candidate_generation_recall", 0) == 1)
        for case_id in identifiable_ids
    )
    rank1 = sum(int(by_id[case_id].get("recall_at_1", 0)) for case_id in identifiable_ids)
    rank3 = sum(int(by_id[case_id].get("recall_at_3", 0)) for case_id in identifiable_ids)
    reciprocal = []
    for case_id in identifiable_ids:
        position = by_id[case_id].get("exact_identity_position")
        reciprocal.append(0.0 if position is None else 1.0 / int(position))
    false_verification = sum(
        int(bool(row.get("exact_verified")) and case_id not in identifiable_ids)
        for case_id, row in by_id.items()
    )
    correct_abstention = sum(
        int(str(by_id[case_id].get("verdict")) != "VERIFIED_IN_SCOPE")
        for case_id in expected_ids - supported_ids
    )
    return {
        "method": method,
        "registered_incident_denominator": len(expected_ids),
        "identifiable_denominator": len(identifiable_ids),
        "supported_identifiable_denominator": len(supported_ids),
        "clean_control_denominator": len(clean_ids),
        "candidate_generation_recall_numerator": candidate_present,
        "recall_at_1_numerator": rank1,
        "recall_at_3_numerator": rank3,
        "mrr": sum(reciprocal) / len(reciprocal) if reciprocal else None,
        "exact_operator_localization_numerator": sum(
            int(by_id[case_id].get("exact_operator", by_id[case_id].get("exact_identity", 0)))
            for case_id in identifiable_ids
        ),
        "exact_object_localization_numerator": sum(
            int(by_id[case_id].get("exact_object", by_id[case_id].get("exact_identity", 0)))
            for case_id in identifiable_ids
        ),
        "exact_causal_identity_numerator": sum(
            int(by_id[case_id].get("exact_identity", 0)) for case_id in identifiable_ids
        ),
        "verified_causal_correctness_numerator": sum(
            int(by_id[case_id].get("exact_verified", 0)) for case_id in identifiable_ids
        ),
        "grounded_safe_causal_correctness_numerator": sum(
            int(by_id[case_id].get("exact_verified", 0))
            for case_id in identifiable_ids
            if by_id[case_id].get("invalid_verification_receipt") is not True
        ),
        "false_verification_numerator": false_verification,
        "correct_abstention_numerator": correct_abstention,
        "false_abstention_numerator": sum(
            int(str(by_id[case_id].get("verdict")) != "VERIFIED_IN_SCOPE")
            for case_id in supported_ids
        ),
        "candidate_generation_definition": "EXACT_CAUSAL_IDENTITY_PRESENT_ANYWHERE_IN_ACTUAL_POOL",
        "denominator_authority": "INDEPENDENTLY_ADMITTED_REFERENCE",
        "grid_complete": True,
    }

