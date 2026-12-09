"""Typed, contract-bound detection for the pre-release product path.

Detection never selects a metric by result-column position.  The contract must
name a target metric and map every metric identifier to its result column.
Whole-document digests remain integrity evidence only; they do not decide
whether the target, a protected KPI, or another KPI is discrepant.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from decimal import Decimal, InvalidOperation
from enum import Enum
from hashlib import sha256
import json
from typing import Any, Mapping, Sequence


class DetectionInputError(ValueError):
    """A contract or result document cannot support typed detection."""


class DetectionState(str, Enum):
    TARGET_DISCREPANT = "TARGET_DISCREPANT"
    PROTECTED_ONLY_DISCREPANCY = "PROTECTED_ONLY_DISCREPANCY"
    OTHER_KPI_DISCREPANCY = "OTHER_KPI_DISCREPANCY"
    CLEAN = "CLEAN"
    VALID_EXCEPTION = "VALID_EXCEPTION"
    UNKNOWN_STALE = "UNKNOWN_STALE"


def canonical_bytes(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        default=str,
    ).encode("ascii")


def digest(value: Any) -> str:
    return sha256(canonical_bytes(value)).hexdigest()


@dataclass(frozen=True)
class MetricBinding:
    metric_id: str
    result_column: str
    unit: str
    null_policy: str
    absolute_tolerance: Decimal


@dataclass(frozen=True)
class VerifiedExceptionBinding:
    """Server-verified, metric-local business-policy exception.

    Instances used by the live product are created only after the registration
    authority has verified the signed exception record.  Detection still
    rechecks the semantic bindings so an authorization for one metric, cohort,
    snapshot, or contract cannot mask another discrepancy.
    """

    evidence_id: str
    issuer: str
    authorization_id: str
    policy_id: str
    contract_id: str
    contract_version: str
    metric_id: str
    cohort_digest: str
    snapshot_id: str


@dataclass(frozen=True)
class DetectionResult:
    state: DetectionState
    target_metric_id: str
    target_result_column: str
    target_discrepant: bool
    protected_discrepant_metric_ids: tuple[str, ...]
    other_discrepant_metric_ids: tuple[str, ...]
    key_columns: tuple[str, ...]
    observed_digest: str | None
    reference_digest: str | None
    snapshot_matches: bool
    reference_authorized: bool
    valid_exception: bool
    exception_evidence_id: str | None
    exception_metric_id: str | None
    exception_policy_id: str | None
    reasons: tuple[str, ...]

    def public_dict(self) -> dict[str, Any]:
        value = asdict(self)
        value["state"] = self.state.value
        return value


def validate_result_document(value: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(value, Mapping) or set(value) != {"columns", "rows"}:
        raise DetectionInputError("RESULT_DOCUMENT_FIELDS_INVALID")
    columns = value.get("columns")
    rows = value.get("rows")
    if (
        not isinstance(columns, list)
        or not columns
        or not all(isinstance(item, str) and item for item in columns)
        or len(columns) != len(set(columns))
        or not isinstance(rows, list)
        or any(not isinstance(row, list) or len(row) != len(columns) for row in rows)
    ):
        raise DetectionInputError("RESULT_DOCUMENT_INVALID")
    return {"columns": list(columns), "rows": [list(row) for row in rows]}


def document_digest(value: Mapping[str, Any]) -> str:
    document = validate_result_document(value)
    rows = sorted(document["rows"], key=digest)
    return digest({"columns": document["columns"], "rows": rows})


def cohort_digest(
    value: Mapping[str, Any], key_columns: Sequence[str],
) -> str:
    """Commit the exact result-key cohort without reading metric values."""

    document = validate_result_document(value)
    columns = document["columns"]
    if (
        not key_columns or len(key_columns) != len(set(key_columns))
        or any(column not in columns for column in key_columns)
    ):
        raise DetectionInputError("COHORT_KEY_COLUMNS_INVALID")
    indexes = [columns.index(column) for column in key_columns]
    keys: list[list[Any]] = []
    seen: set[bytes] = set()
    for row in document["rows"]:
        key = [row[index] for index in indexes]
        token = canonical_bytes(key)
        if token in seen:
            raise DetectionInputError("RESULT_KEY_DUPLICATE")
        seen.add(token)
        keys.append(key)
    return digest({
        "key_columns": list(key_columns),
        "keys": sorted(keys, key=digest),
    })


def _identifier(value: Any, field: str) -> str:
    text = str(value or "")
    if not text or len(text) > 128:
        raise DetectionInputError(field + ":IDENTIFIER_REQUIRED")
    return text


def _metric_bindings(contract: Mapping[str, Any]) -> dict[str, MetricBinding]:
    rows = contract.get("metrics")
    if not isinstance(rows, list) or not rows:
        raise DetectionInputError("CONTRACT_METRICS_REQUIRED")
    result: dict[str, MetricBinding] = {}
    used_columns: set[str] = set()
    for index, row in enumerate(rows):
        if not isinstance(row, Mapping):
            raise DetectionInputError(f"CONTRACT_METRIC_{index}_INVALID")
        metric_id = _identifier(row.get("metric_id"), f"metrics[{index}].metric_id")
        result_column = _identifier(
            row.get("result_column"), f"metrics[{index}].result_column",
        )
        if metric_id in result or result_column in used_columns:
            raise DetectionInputError("CONTRACT_METRIC_BINDING_DUPLICATE")
        comparison = row.get("comparison", {})
        if comparison is None:
            comparison = {}
        if not isinstance(comparison, Mapping):
            raise DetectionInputError("CONTRACT_METRIC_COMPARISON_INVALID")
        null_policy = str(comparison.get("null_policy", "EXACT")).upper()
        if null_policy not in {"EXACT", "NULL_EQUALS_ZERO"}:
            raise DetectionInputError("CONTRACT_NULL_POLICY_UNSUPPORTED")
        try:
            tolerance = Decimal(str(comparison.get("absolute_tolerance", "0")))
        except InvalidOperation as exc:
            raise DetectionInputError("CONTRACT_TOLERANCE_INVALID") from exc
        if not tolerance.is_finite() or tolerance < 0:
            raise DetectionInputError("CONTRACT_TOLERANCE_INVALID")
        result[metric_id] = MetricBinding(
            metric_id=metric_id,
            result_column=result_column,
            unit=str(row.get("unit", "UNSPECIFIED")),
            null_policy=null_policy,
            absolute_tolerance=tolerance,
        )
        used_columns.add(result_column)
    return result


def _contract_semantics(
    contract: Mapping[str, Any],
) -> tuple[str, tuple[str, ...], tuple[str, ...], dict[str, MetricBinding]]:
    if not isinstance(contract, Mapping):
        raise DetectionInputError("CONTRACT_REQUIRED")
    metrics = _metric_bindings(contract)
    target = _identifier(contract.get("target_metric_id"), "target_metric_id")
    if target not in metrics:
        raise DetectionInputError("TARGET_METRIC_NOT_DECLARED")
    protected_raw = contract.get("protected_metric_ids", [])
    if not isinstance(protected_raw, list):
        raise DetectionInputError("PROTECTED_METRIC_IDS_INVALID")
    protected = tuple(map(str, protected_raw))
    if len(protected) != len(set(protected)) or target in protected:
        raise DetectionInputError("PROTECTED_METRIC_IDS_INVALID")
    if any(item not in metrics for item in protected):
        raise DetectionInputError("PROTECTED_METRIC_NOT_DECLARED")
    keys_raw = contract.get("result_key_columns")
    if (
        not isinstance(keys_raw, list)
        or not keys_raw
        or not all(isinstance(item, str) and item for item in keys_raw)
        or len(keys_raw) != len(set(keys_raw))
    ):
        raise DetectionInputError("RESULT_KEY_COLUMNS_REQUIRED")
    keys = tuple(keys_raw)
    if set(keys) & {row.result_column for row in metrics.values()}:
        raise DetectionInputError("KEY_AND_METRIC_COLUMNS_OVERLAP")
    return target, protected, keys, metrics


def _normalize_null(value: Any, policy: str) -> Any:
    if policy == "NULL_EQUALS_ZERO" and value is None:
        return 0
    return value


def _metric_equal(left: Any, right: Any, binding: MetricBinding) -> bool:
    left = _normalize_null(left, binding.null_policy)
    right = _normalize_null(right, binding.null_policy)
    if left is None or right is None:
        return left is right
    if isinstance(left, bool) or isinstance(right, bool):
        return left is right
    try:
        left_decimal = Decimal(str(left))
        right_decimal = Decimal(str(right))
    except (InvalidOperation, ValueError):
        return left == right
    if not left_decimal.is_finite() or not right_decimal.is_finite():
        return False
    return abs(left_decimal - right_decimal) <= binding.absolute_tolerance


def _index_document(
    document: Mapping[str, Any], key_columns: Sequence[str], metrics: Mapping[str, MetricBinding],
) -> dict[tuple[Any, ...], dict[str, Any]]:
    value = validate_result_document(document)
    columns = value["columns"]
    required = [*key_columns, *(row.result_column for row in metrics.values())]
    if any(column not in columns for column in required):
        raise DetectionInputError("DECLARED_RESULT_COLUMN_MISSING")
    indexes = {column: columns.index(column) for column in required}
    result: dict[tuple[Any, ...], dict[str, Any]] = {}
    for row in value["rows"]:
        key = tuple(row[indexes[column]] for column in key_columns)
        if key in result:
            raise DetectionInputError("RESULT_KEY_DUPLICATE")
        result[key] = {
            metric_id: row[indexes[binding.result_column]]
            for metric_id, binding in metrics.items()
        }
    return result


def classify_detection(
    observed_document: Mapping[str, Any],
    reference_document: Mapping[str, Any],
    contract: Mapping[str, Any],
    *,
    snapshot_matches: bool,
    reference_authorized: bool,
    snapshot_id: str | None = None,
    exception_binding: VerifiedExceptionBinding | None = None,
) -> DetectionResult:
    """Classify one observation using explicit contract metric identities."""

    target, protected, keys, metrics = _contract_semantics(contract)
    observed_digest: str | None = None
    reference_digest: str | None = None
    reasons: list[str] = []
    try:
        observed_digest = document_digest(observed_document)
        reference_digest = document_digest(reference_document)
    except DetectionInputError:
        reasons.append("RESULT_DOCUMENT_INVALID")
    if not snapshot_matches:
        reasons.append("SNAPSHOT_STALE_OR_MISMATCHED")
    if not reference_authorized:
        reasons.append("REFERENCE_NOT_CURRENTLY_AUTHORIZED")
    if reasons:
        return DetectionResult(
            DetectionState.UNKNOWN_STALE, target, metrics[target].result_column,
            False, (), (), keys, observed_digest, reference_digest,
            snapshot_matches, reference_authorized, False,
            None, None, None, tuple(reasons),
        )

    try:
        observed = _index_document(observed_document, keys, metrics)
        reference = _index_document(reference_document, keys, metrics)
    except DetectionInputError as exc:
        return DetectionResult(
            DetectionState.UNKNOWN_STALE, target, metrics[target].result_column,
            False, (), (), keys, observed_digest, reference_digest,
            snapshot_matches, reference_authorized, False,
            None, None, None, (str(exc),),
        )
    exception_reason: str | None = None
    if exception_binding is not None:
        expected_contract_id = str(contract.get("contract_id") or "")
        expected_contract_version = str(contract.get("contract_version") or "")
        try:
            observed_cohort_digest = cohort_digest(observed_document, keys)
        except DetectionInputError as exc:
            exception_reason = str(exc)
        if not all((
            exception_binding.evidence_id,
            exception_binding.issuer,
            exception_binding.authorization_id,
            exception_binding.policy_id,
        )):
            exception_reason = "EXCEPTION_AUTHORITY_IDENTITY_INVALID"
        elif exception_binding.metric_id not in metrics:
            exception_reason = "EXCEPTION_METRIC_NOT_DECLARED"
        elif not snapshot_id or exception_binding.snapshot_id != snapshot_id:
            exception_reason = "EXCEPTION_SNAPSHOT_MISMATCH"
        elif (
            not expected_contract_id
            or exception_binding.contract_id != expected_contract_id
            or not expected_contract_version
            or exception_binding.contract_version != expected_contract_version
        ):
            exception_reason = "EXCEPTION_CONTRACT_MISMATCH"
        elif exception_binding.cohort_digest != observed_cohort_digest:
            exception_reason = "EXCEPTION_COHORT_MISMATCH"
    if exception_reason is not None:
        return DetectionResult(
            DetectionState.UNKNOWN_STALE, target, metrics[target].result_column,
            False, (), (), keys, observed_digest, reference_digest,
            snapshot_matches, reference_authorized, False,
            exception_binding.evidence_id if exception_binding else None,
            exception_binding.metric_id if exception_binding else None,
            exception_binding.policy_id if exception_binding else None,
            (exception_reason,),
        )
    all_keys = set(observed) | set(reference)
    discrepant: set[str] = set()
    for metric_id, binding in metrics.items():
        for key in all_keys:
            if key not in observed or key not in reference:
                discrepant.add(metric_id)
                break
            if not _metric_equal(observed[key][metric_id], reference[key][metric_id], binding):
                discrepant.add(metric_id)
                break
    target_discrepant = target in discrepant
    protected_discrepant = tuple(sorted(set(protected) & discrepant))
    other_discrepant = tuple(sorted(discrepant - {target, *protected}))
    covered: set[str] = set()
    if exception_binding is not None and exception_binding.metric_id in discrepant:
        covered.add(exception_binding.metric_id)
    remaining = discrepant - covered
    valid_exception = bool(covered)
    if target in remaining:
        state = DetectionState.TARGET_DISCREPANT
    elif set(protected) & remaining:
        state = DetectionState.PROTECTED_ONLY_DISCREPANCY
    elif remaining:
        state = DetectionState.OTHER_KPI_DISCREPANCY
    elif valid_exception:
        state = DetectionState.VALID_EXCEPTION
    else:
        state = DetectionState.CLEAN
    return DetectionResult(
        state, target, metrics[target].result_column, target_discrepant,
        protected_discrepant, other_discrepant, keys, observed_digest,
        reference_digest, snapshot_matches, reference_authorized,
        valid_exception,
        exception_binding.evidence_id if exception_binding else None,
        exception_binding.metric_id if exception_binding else None,
        exception_binding.policy_id if exception_binding else None,
        (),
    )
