"""Measured-trace failure taxonomy for exposed/development diagnostics.

The classifier consumes explicit trace fields only.  It does not inspect case
identifiers, filenames, labels or expected fault families.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass
from enum import Enum
from typing import Any, Iterable, Mapping


class FailureStage(str, Enum):
    PARSING = "PARSING"
    OBSERVATION = "OBSERVATION"
    DIAGNOSIS = "DIAGNOSIS"
    REPLAY = "REPLAY"
    CAUSE_VERIFICATION = "CAUSE_VERIFICATION"


class FailureClass(str, Enum):
    UNSUPPORTED_FUNCTION_OR_GRAMMAR = "UNSUPPORTED_FUNCTION_OR_GRAMMAR"
    INCOMPLETE_PLAN_COHORT_METRIC_MAPPING = "INCOMPLETE_PLAN_COHORT_METRIC_MAPPING"
    RECEIPT_BINDING = "RECEIPT_BINDING"
    STALE_SNAPSHOT = "STALE_SNAPSHOT"
    PERMISSION_OR_TIMEOUT = "PERMISSION_OR_TIMEOUT"
    CANDIDATE_GENERATION_MISS = "CANDIDATE_GENERATION_MISS"
    UNSAFE_INTERVENTION = "UNSAFE_INTERVENTION"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    UNCLASSIFIED_EXPLICIT_FAILURE = "UNCLASSIFIED_EXPLICIT_FAILURE"


@dataclass(frozen=True)
class FailureRecord:
    stage: FailureStage
    failure_class: FailureClass
    reason_code: str
    evidence_status: str

    def public_dict(self) -> dict[str, str]:
        return {key: value.value if isinstance(value, Enum) else value for key, value in asdict(self).items()}


_RULES: tuple[tuple[tuple[str, ...], FailureStage, FailureClass], ...] = (
    (("UNSUPPORTED_FUNCTION", "UNSUPPORTED_GRAMMAR", "PARSE", "SYNTAX"), FailureStage.PARSING, FailureClass.UNSUPPORTED_FUNCTION_OR_GRAMMAR),
    (("PLAN_MAPPING", "COHORT_MAPPING", "METRIC_MAPPING", "LINEAGE_UNRESOLVED"), FailureStage.OBSERVATION, FailureClass.INCOMPLETE_PLAN_COHORT_METRIC_MAPPING),
    (("RECEIPT_BIND", "PLAN_IDENTITY", "ARTIFACT_HASH_MISMATCH", "EVIDENCE_NOT_BOUND"), FailureStage.OBSERVATION, FailureClass.RECEIPT_BINDING),
    (("STALE_SNAPSHOT", "SNAPSHOT_MISMATCH", "SNAPSHOT_EXPIRED"), FailureStage.OBSERVATION, FailureClass.STALE_SNAPSHOT),
    (("PERMISSION", "UNAUTHORIZED", "TIMEOUT", "SQLSTATE_42501"), FailureStage.OBSERVATION, FailureClass.PERMISSION_OR_TIMEOUT),
    (("CANDIDATE_MISS", "NO_EXACT_CANDIDATE", "CANDIDATE_GENERATION"), FailureStage.DIAGNOSIS, FailureClass.CANDIDATE_GENERATION_MISS),
    (("UNSAFE_INTERVENTION", "PATCH_SCOPE", "PROTECTED_KPI", "HARMFUL"), FailureStage.REPLAY, FailureClass.UNSAFE_INTERVENTION),
    (("INSUFFICIENT_EVIDENCE", "AMBIGU", "UNTESTED_ALTERNATIVE", "LEDGER_UNAVAILABLE"), FailureStage.CAUSE_VERIFICATION, FailureClass.INSUFFICIENT_EVIDENCE),
)


def _reason_text(trace: Mapping[str, Any]) -> str:
    values: list[str] = []
    for key in ("reason_code", "error_code", "verdict", "execution_status", "error_class", "sqlstate"):
        value = trace.get(key)
        if value is not None:
            values.append(str(value))
    reasons = trace.get("reasons", ())
    if isinstance(reasons, (list, tuple)):
        values.extend(str(value) for value in reasons)
    return "|".join(values).upper()


def classify_failure(trace: Mapping[str, Any]) -> FailureRecord:
    """Classify one explicit failed trace; successful traces are rejected."""

    if not isinstance(trace, Mapping):
        raise TypeError("TRACE_MUST_BE_MAPPING")
    text = _reason_text(trace)
    if not text:
        raise ValueError("TRACE_HAS_NO_EXPLICIT_FAILURE_EVIDENCE")
    if text in {"PASS", "EXECUTED_SUCCESS", "VERIFIED_IN_SCOPE"}:
        raise ValueError("SUCCESS_IS_NOT_A_FAILURE")
    for needles, stage, failure_class in _RULES:
        if any(needle in text for needle in needles):
            return FailureRecord(stage, failure_class, text, "EXPLICIT_TRACE_FIELD")
    return FailureRecord(
        FailureStage.CAUSE_VERIFICATION,
        FailureClass.UNCLASSIFIED_EXPLICIT_FAILURE,
        text,
        "EXPLICIT_TRACE_FIELD_REQUIRES_MANUAL_REVIEW",
    )


def summarize_failures(traces: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    records = [classify_failure(trace) for trace in traces]
    by_stage = Counter(row.stage.value for row in records)
    by_class = Counter(row.failure_class.value for row in records)
    return {
        "status": "MEASURED_FROM_EXPLICIT_TRACES",
        "count": len(records),
        "by_stage": dict(sorted(by_stage.items())),
        "by_failure_class": dict(sorted(by_class.items())),
        "records": [row.public_dict() for row in records],
    }
