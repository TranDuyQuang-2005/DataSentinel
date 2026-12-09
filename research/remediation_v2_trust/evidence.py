"""Evidence-grade expected/observed key-multiset reconciliation."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
import hashlib
import json
from typing import Any, Iterable, Mapping


def _digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str,
    ).encode("ascii")).hexdigest()


def _utc(value: Any) -> datetime:
    if not isinstance(value, str):
        raise ValueError("TIMESTAMP_INVALID")
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("TIMESTAMP_INVALID") from exc
    if result.tzinfo is None:
        raise ValueError("TIMESTAMP_INVALID")
    return result.astimezone(timezone.utc)


def _canonical_scalar(value: Any, kind: str) -> str:
    if value is None:
        raise ValueError("NULL_KEY_FORBIDDEN")
    if kind == "STRING":
        if not isinstance(value, str) or not value:
            raise ValueError("KEY_TYPE_INVALID")
        return value
    if kind == "INTEGER":
        if isinstance(value, bool):
            raise ValueError("KEY_TYPE_INVALID")
        try:
            parsed = int(value)
        except (TypeError, ValueError) as exc:
            raise ValueError("KEY_TYPE_INVALID") from exc
        if parsed != value:
            raise ValueError("KEY_TYPE_INVALID")
        return str(parsed)
    if kind == "DECIMAL":
        try:
            parsed = Decimal(str(value))
        except (InvalidOperation, ValueError) as exc:
            raise ValueError("KEY_TYPE_INVALID") from exc
        if not parsed.is_finite():
            raise ValueError("KEY_TYPE_INVALID")
        return format(parsed.normalize(), "f")
    if kind == "DATE":
        if not isinstance(value, str) or not value:
            raise ValueError("KEY_TYPE_INVALID")
        try:
            return datetime.fromisoformat(value + "T00:00:00").date().isoformat()
        except ValueError as exc:
            raise ValueError("KEY_TYPE_INVALID") from exc
    if kind == "TIMESTAMP":
        if not isinstance(value, str) or not value:
            raise ValueError("KEY_TYPE_INVALID")
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("KEY_TYPE_INVALID") from exc
        if parsed.tzinfo is None:
            raise ValueError("KEY_TYPE_INVALID")
        return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    raise ValueError("KEY_TYPE_UNSUPPORTED")


def _insufficient(reason: str, **extra: Any) -> dict[str, Any]:
    return {
        "status": "INSUFFICIENT_EVIDENCE",
        "identity_integrity_established": False,
        "reason": reason,
        **extra,
    }


def evaluate_key_multiset(
    contract: Mapping[str, Any],
    sealed_ledger: Mapping[str, Any] | None,
    observation_receipt: Mapping[str, Any] | None,
    *,
    receipt_verified: bool,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Compare a pre-mutation ledger with a bound PostgreSQL inventory receipt.

    Equal row totals never imply equality.  Keys are typed in declared contract
    order and multiplicity deltas are retained in both directions.
    """

    if sealed_ledger is None or observation_receipt is None:
        return _insufficient("KEY_INVENTORY_UNAVAILABLE")
    if not receipt_verified:
        return _insufficient("OBSERVATION_RECEIPT_NOT_VERIFIED")
    if contract.get("evidence_level") == "COUNT_ONLY":
        return _insufficient("COUNT_ONLY_NOT_COMPLETE", classification="COUNT_ONLY_NOT_COMPLETE")
    relation = contract.get("relation")
    if not isinstance(relation, Mapping):
        return _insufficient("CONTRACT_RELATION_INVALID")
    key_specs = relation.get("key_columns")
    cohorts = contract.get("cohort_scope")
    if (
        not isinstance(key_specs, list) or not key_specs
        or any(not isinstance(row, Mapping) or set(row) != {"name", "type"} for row in key_specs)
        or len({row["name"] for row in key_specs}) != len(key_specs)
        or not isinstance(cohorts, list) or len(set(cohorts)) != len(cohorts)
    ):
        return _insufficient("CONTRACT_KEY_OR_COHORT_SCHEMA_INVALID")
    names = [str(row["name"]) for row in key_specs]
    types = [str(row["type"]) for row in key_specs]
    bindings = (
        "run_id", "incident_id", "contract_id", "schema_digest", "snapshot_id",
        "snapshot_digest", "authorization_id", "source_id", "role",
    )
    for field in bindings:
        if sealed_ledger.get(field) != contract.get(field):
            return _insufficient("LEDGER_BINDING_MISMATCH", field=field)
        if observation_receipt.get(field) != contract.get(field):
            return _insufficient("RECEIPT_BINDING_MISMATCH", field=field)
    if sealed_ledger.get("sealed_before_mutation") is not True:
        return _insufficient("LEDGER_NOT_SEALED_BEFORE_MUTATION")
    if sealed_ledger.get("complete") is not True:
        return _insufficient("LEDGER_COVERAGE_INCOMPLETE")
    unsigned = {key: value for key, value in sealed_ledger.items() if key != "ledger_digest"}
    if sealed_ledger.get("ledger_digest") != _digest(unsigned):
        return _insufficient("LEDGER_DIGEST_MISMATCH")
    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    try:
        issued = _utc(observation_receipt.get("issued_at_utc"))
        expires = _utc(observation_receipt.get("expires_at_utc"))
        watermark_time = _utc(sealed_ledger.get("watermark_utc"))
    except ValueError as exc:
        return _insufficient(str(exc))
    if expires < issued or current < issued or current > expires:
        return _insufficient("OBSERVATION_STALE_OR_FUTURE")
    if watermark_time > issued:
        return _insufficient("SOURCE_WATERMARK_AFTER_OBSERVATION")
    expected_rows = sealed_ledger.get("events")
    watermarks = sealed_ledger.get("watermark_by_cohort")
    empty_confirmed = sealed_ledger.get("empty_cohorts_confirmed")
    columns = observation_receipt.get("result_columns")
    rows = observation_receipt.get("result_rows")
    trusted_specs = contract.get("trusted_value_fields", [])
    if not isinstance(trusted_specs, list) or any(
        not isinstance(row, Mapping) or set(row) != {"name", "type"}
        for row in trusted_specs
    ):
        return _insufficient("TRUSTED_VALUE_FIELD_SCHEMA_INVALID")
    trusted_names = [str(row["name"]) for row in trusted_specs]
    trusted_types = [str(row["type"]) for row in trusted_specs]
    if len(set(trusted_names)) != len(trusted_names) or set(trusted_names) & set(names):
        return _insufficient("TRUSTED_VALUE_FIELD_SCHEMA_INVALID")
    required_columns = names + [str(relation.get("cohort_column")), str(relation.get("multiplicity_column"))] + trusted_names
    if (
        not isinstance(expected_rows, list) or not isinstance(watermarks, Mapping)
        or not isinstance(empty_confirmed, Mapping)
        or set(watermarks) != set(cohorts) or set(empty_confirmed) != set(cohorts)
    ):
        return _insufficient("LEDGER_EVENTS_INVALID")
    if columns != required_columns or not isinstance(rows, list):
        return _insufficient("OBSERVATION_RESULT_SCHEMA_INVALID")

    expected_values: dict[tuple[str, tuple[str, ...]], tuple[str, ...]] = {}
    observed_values: dict[tuple[str, tuple[str, ...]], tuple[str, ...]] = {}
    source_sequences: dict[str, list[int]] = {str(cohort): [] for cohort in cohorts}

    def expected_inventory() -> Counter[tuple[str, tuple[str, ...]]]:
        result: Counter[tuple[str, tuple[str, ...]]] = Counter()
        for row in expected_rows:
            if not isinstance(row, Mapping) or not isinstance(row.get("key"), Mapping):
                raise ValueError("LEDGER_EVENT_INVALID")
            cohort = row.get("cohort")
            multiplicity = row.get("multiplicity")
            sequence = row.get("source_sequence")
            if (
                cohort not in cohorts
                or isinstance(multiplicity, bool) or not isinstance(multiplicity, int) or multiplicity <= 0
                or isinstance(sequence, bool) or not isinstance(sequence, int) or sequence <= 0
            ):
                raise ValueError("LEDGER_EVENT_INVALID")
            source_sequences[str(cohort)].append(sequence)
            if set(row["key"]) != set(names):
                raise ValueError("LEDGER_EVENT_KEY_INVALID")
            key = tuple(_canonical_scalar(row["key"][name], kind) for name, kind in zip(names, types))
            identity = (str(cohort), key)
            if trusted_names:
                values = row.get("values")
                if not isinstance(values, Mapping) or set(values) != set(trusted_names):
                    raise ValueError("LEDGER_TRUSTED_VALUES_INVALID")
                canonical_values = tuple(
                    _canonical_scalar(values[name], kind)
                    for name, kind in zip(trusted_names, trusted_types)
                )
                if identity in expected_values and expected_values[identity] != canonical_values:
                    raise ValueError("LEDGER_TRUSTED_VALUES_CONFLICT")
                expected_values[identity] = canonical_values
            result[identity] += multiplicity
        return result

    def actual_inventory() -> Counter[tuple[str, tuple[str, ...]]]:
        result: Counter[tuple[str, tuple[str, ...]]] = Counter()
        seen: set[tuple[str, tuple[str, ...]]] = set()
        for raw in rows:
            if not isinstance(raw, list) or len(raw) != len(required_columns):
                raise ValueError("OBSERVATION_RESULT_ROW_INVALID")
            cohort = raw[len(names)]
            multiplicity = raw[len(names) + 1]
            if cohort not in cohorts or isinstance(multiplicity, bool) or not isinstance(multiplicity, int) or multiplicity <= 0:
                raise ValueError("OBSERVATION_RESULT_ROW_INVALID")
            key = tuple(_canonical_scalar(value, kind) for value, kind in zip(raw[:len(names)], types))
            identity = (str(cohort), key)
            if identity in seen:
                raise ValueError("OBSERVATION_DUPLICATE_GROUP_KEY")
            seen.add(identity)
            result[identity] = multiplicity
            if trusted_names:
                observed_values[identity] = tuple(
                    _canonical_scalar(value, kind)
                    for value, kind in zip(raw[len(names) + 2:], trusted_types)
                )
        return result

    try:
        expected = expected_inventory()
        observed = actual_inventory()
    except ValueError as exc:
        return _insufficient(str(exc))
    expected_by_cohort = Counter()
    observed_by_cohort = Counter()
    for (cohort, _), count in expected.items():
        expected_by_cohort[cohort] += count
    for (cohort, _), count in observed.items():
        observed_by_cohort[cohort] += count
    declared = sealed_ledger.get("expected_count_by_cohort")
    if declared != {cohort: expected_by_cohort[cohort] for cohort in cohorts}:
        return _insufficient("LEDGER_DECLARED_COUNTS_IMPOSSIBLE")
    for cohort in cohorts:
        watermark = watermarks[cohort]
        sequences = sorted(source_sequences[str(cohort)])
        if isinstance(watermark, bool) or not isinstance(watermark, int) or watermark < 0:
            return _insufficient("LEDGER_SOURCE_WATERMARK_INVALID", cohort=cohort)
        if sequences:
            if sequences != list(range(1, watermark + 1)) or empty_confirmed[cohort] is not False:
                return _insufficient("LEDGER_SOURCE_WATERMARK_INVALID", cohort=cohort)
        elif watermark != 0 or empty_confirmed[cohort] is not True:
            return _insufficient("LEDGER_SOURCE_WATERMARK_INVALID", cohort=cohort)
    if set(expected_by_cohort) - set(cohorts) or set(observed_by_cohort) - set(cohorts):
        return _insufficient("COHORT_COVERAGE_INVALID")
    missing = expected - observed
    extra = observed - expected

    def records(counter: Counter[tuple[str, tuple[str, ...]]]) -> list[dict[str, Any]]:
        return [
            {"cohort": cohort, "key": dict(zip(names, key)), "multiplicity": count}
            for (cohort, key), count in sorted(counter.items()) if count > 0
        ]

    value_mismatches = []
    for identity in sorted(set(expected_values) & set(observed_values)):
        if expected_values[identity] != observed_values[identity]:
            value_mismatches.append({
                "cohort": identity[0],
                "key": dict(zip(names, identity[1])),
                "expected": dict(zip(trusted_names, expected_values[identity])),
                "observed": dict(zip(trusted_names, observed_values[identity])),
            })
    value_status = (
        "NOT_AUTHORIZED" if not trusted_names
        else "MISMATCH" if value_mismatches
        else "MATCH"
    )
    common = {
        "identity_integrity_established": True,
        "expected_total": sum(expected.values()),
        "observed_total": sum(observed.values()),
        "net_row_delta": sum(observed.values()) - sum(expected.values()),
        "missing": records(missing),
        "extra": records(extra),
        "missing_multiplicity": sum(missing.values()),
        "extra_multiplicity": sum(extra.values()),
        "equal_count_substitution": bool(missing and extra and sum(expected.values()) == sum(observed.values())),
        "key_columns_in_contract_order": names,
        "value_status_reconciliation": value_status,
        "value_status_mismatches": value_mismatches,
        "source_provenance": sealed_ledger.get("provenance"),
        "source_is_independent_enterprise_evidence": sealed_ledger.get("provenance") == "INDEPENDENT_ENTERPRISE_SOURCE",
        "claim_scope": "KEY_COHORT_MULTIPLICITY_ONLY",
    }
    if missing or extra or value_mismatches:
        reason = "KEY_MULTISET_DELTA" if missing or extra else "TRUSTED_VALUE_STATUS_DELTA"
        return {"status": "IDENTITY_INTEGRITY_DISCREPANCY", "reason": reason, **common}
    return {"status": "IDENTITY_INTEGRITY_MATCH", "reason": "KEY_MULTISET_EQUAL", **common}


def evaluate_inventory_bundle(
    contract_by_role: Mapping[str, Mapping[str, Any]],
    ledger_by_role: Mapping[str, Mapping[str, Any]],
    receipt_by_role: Mapping[str, Mapping[str, Any]],
    *,
    verified_receipt_ids: Iterable[str],
    now: datetime | None = None,
) -> dict[str, Any]:
    expected_roles = set(contract_by_role)
    if set(ledger_by_role) != expected_roles or set(receipt_by_role) != expected_roles:
        return _insufficient("ROLE_COVERAGE_INCOMPLETE")
    verified_list = list(verified_receipt_ids)
    verified = set(verified_list)
    if len(verified) != len(verified_list):
        return _insufficient("DUPLICATE_VERIFIED_RECEIPT_ID")
    snapshots = {row.get("snapshot_digest") for row in receipt_by_role.values()}
    runs = {row.get("run_id") for row in receipt_by_role.values()}
    sessions = {row.get("session_id") for row in receipt_by_role.values()}
    if len(snapshots) != 1 or len(runs) != 1 or len(sessions) != 1:
        return _insufficient("BUNDLE_SNAPSHOT_RUN_OR_SESSION_MISMATCH")
    results = {}
    for role in sorted(expected_roles):
        receipt = receipt_by_role[role]
        receipt_id = receipt.get("receipt_id")
        results[role] = evaluate_key_multiset(
            contract_by_role[role], ledger_by_role[role], receipt,
            receipt_verified=isinstance(receipt_id, str) and receipt_id in verified,
            now=now,
        )
    valid = all(row["status"] in {"IDENTITY_INTEGRITY_MATCH", "IDENTITY_INTEGRITY_DISCREPANCY"} for row in results.values())
    return {
        "status": "COMPLETE" if valid else "INSUFFICIENT_EVIDENCE",
        "identity_integrity_established": valid,
        "roles": results,
    }
