"""Validation for authorized upstream event-manifest evidence.

The manifest is modeled synthetic evidence declared by a public contract.  Its
content digest detects mutation but is not an independent signature.  Runtime
therefore requires exact source, object, key, snapshot, cohort and validity
bindings and reports the authentication limitation explicitly.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any


EXPECTED_KEYS = {
    "source_id", "source_kind", "authorization_id", "role", "object",
    "key_columns", "snapshot_id", "cohort_scope",
    "expected_events", "observed_events", "completeness",
    "issued_at_utc", "valid_until_utc", "content_sha256",
}


def content_sha256(value: dict[str, Any]) -> str:
    unsigned = {key: item for key, item in value.items() if key != "content_sha256"}
    payload = json.dumps(unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    return hashlib.sha256(payload).hexdigest()


def _insufficient(reason: str, **details: Any) -> dict[str, Any]:
    return {
        "status": "INSUFFICIENT_EVIDENCE", "reason": reason,
        "business_event_integrity_established": False, **details,
    }


def _evaluate_manifest(
    public_incident: dict[str, Any], value: Any, observed_now: datetime,
) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != EXPECTED_KEYS:
        return _insufficient("EVENT_EVIDENCE_SCHEMA_INVALID")
    contract = public_incident.get("contract", {})
    authorized = contract.get("authorized_event_sources", [])
    source = next((
        row for row in authorized
        if isinstance(row, dict) and row.get("source_id") == value["source_id"]
    ), None)
    if source is None or value["source_kind"] != "SYNTHETIC_UPSTREAM_EVENT_MANIFEST":
        return _insufficient("EVENT_EVIDENCE_SOURCE_NOT_AUTHORIZED")
    relations = {row.get("role"): row for row in contract.get("relations", []) if isinstance(row, dict)}
    relation = relations.get(value["role"])
    if (
        relation is None
        or relation.get("table") != value["object"]
        or source.get("role") != value["role"]
        or source.get("object") != value["object"]
        or source.get("source_kind") != value["source_kind"]
        or not value["authorization_id"]
        or source.get("authorization_id") != value["authorization_id"]
    ):
        return _insufficient("EVENT_EVIDENCE_OBJECT_NOT_AUTHORIZED")
    if (
        not public_incident.get("snapshot_id")
        or value["snapshot_id"] != public_incident.get("snapshot_id")
        or source.get("snapshot_id") != value["snapshot_id"]
    ):
        return _insufficient("EVENT_EVIDENCE_SNAPSHOT_MISMATCH")
    cohort_scope = value["cohort_scope"]
    if (
        not isinstance(cohort_scope, list)
        or len(set(cohort_scope)) != len(cohort_scope)
        or cohort_scope != public_incident.get("authorized_cohorts")
        or source.get("cohort_scope") != cohort_scope
    ):
        return _insufficient("EVENT_EVIDENCE_COHORT_SCOPE_MISMATCH")
    if value["completeness"] != "COMPLETE":
        return _insufficient("EVENT_EVIDENCE_INCOMPLETE")
    if value["content_sha256"] != content_sha256(value):
        return _insufficient("EVENT_EVIDENCE_DIGEST_MISMATCH")
    try:
        issued = datetime.fromisoformat(value["issued_at_utc"])
        valid_until = datetime.fromisoformat(value["valid_until_utc"])
    except (TypeError, ValueError):
        return _insufficient("EVENT_EVIDENCE_TIMESTAMP_INVALID")
    if issued.tzinfo is None or valid_until.tzinfo is None or valid_until < issued:
        return _insufficient("EVENT_EVIDENCE_TIMESTAMP_INVALID")
    if observed_now < issued.astimezone(timezone.utc) or observed_now > valid_until.astimezone(timezone.utc):
        return _insufficient("EVENT_EVIDENCE_STALE_OR_NOT_YET_VALID")
    key_columns = value["key_columns"]
    source_keys = source.get("key_columns")
    relation_keys = relation.get("event_key_columns")
    if (
        not isinstance(key_columns, list)
        or not key_columns
        or len(set(key_columns)) != len(key_columns)
        or any(not isinstance(key, str) or not key for key in key_columns)
        or key_columns != source_keys
        or key_columns != relation_keys
    ):
        return _insufficient("EVENT_EVIDENCE_KEY_SCHEMA_INVALID")

    def inventory(name: str) -> dict[tuple[str, ...], dict[str, str]] | None:
        rows = value[name]
        if not isinstance(rows, list):
            return None
        result: dict[tuple[str, ...], dict[str, str]] = {}
        for row in rows:
            if not isinstance(row, dict) or set(row) != set(key_columns):
                return None
            key = tuple(row[column] for column in key_columns)
            if any(not isinstance(item, str) or not item for item in key) or key in result:
                return None
            result[key] = row
        return result

    expected = inventory("expected_events")
    observed = inventory("observed_events")
    if expected is None or observed is None:
        return _insufficient("EVENT_EVIDENCE_EVENT_INVENTORY_INVALID")
    missing = sorted(set(expected) - set(observed))
    extra = sorted(set(observed) - set(expected))
    if missing and extra:
        return _insufficient("EVENT_EVIDENCE_CONTRADICTORY_DELTA")
    common = {
        "business_event_integrity_established": True,
        "source_id": value["source_id"], "role": value["role"], "object": value["object"],
        "snapshot_id": value["snapshot_id"], "cohort_scope": cohort_scope,
        "content_sha256": value["content_sha256"],
        "evidence_model": "PROJECT_SYNTHETIC_CONTRACT_DECLARATION",
        "cryptographic_source_authentication": False,
    }
    if not missing and not extra:
        return {
            "status": "NO_EVENT_DISCREPANCY_IN_SCOPE", "reason": "AUTHORIZED_MANIFEST_MATCH",
            "missing_events": [], "extra_events": [], **common,
        }
    return {
        "status": "EVENT_INTEGRITY_DISCREPANCY", "reason": "AUTHORIZED_MANIFEST_DELTA",
        "supported_mechanism": "DATA_MISSING" if missing else "DATA_DUPLICATE_OR_EXTRA",
        "missing_events": [list(key) for key in missing],
        "extra_events": [list(key) for key in extra],
        "repair_authorized": False, **common,
    }


def _canonical_sha256(value: Any) -> str:
    return hashlib.sha256(json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str,
    ).encode()).hexdigest()


def evaluate_sealed_event_inventory(
    public_incident: dict[str, Any], *, source_ledger: dict[str, Any] | None,
    registered_ledger_sha256: str | None, observation_plan: dict[str, Any],
    receipts: list[dict[str, Any]], verified_receipt_ids: set[str],
    artifact_sha256: str,
) -> dict[str, Any]:
    """Compare a broker-only pre-mutation ledger with actual PostgreSQL receipts.

    This function is intended to run inside the trusted broker. The caller's
    incident bundle never supplies expected or observed inventories.
    """
    common = {
        "incident_handle": public_incident.get("incident_handle"),
        "plan_id": observation_plan.get("plan_id"),
        "candidate_id": observation_plan.get("candidate_id"),
        "artifact_sha256": artifact_sha256,
        "contract_sha256": _canonical_sha256(public_incident.get("contract", {})),
        "issuer": "DATASENTINEL_BATCH09_BROKER",
        "evidence_model": "SEALED_PROJECT_SYNTHETIC_UPSTREAM_LEDGER",
        "cryptographic_source_authentication": False,
        "claim_scope": "EVENT_KEY_COHORT_MULTIPLICITY_ONLY",
    }
    if source_ledger is None or not registered_ledger_sha256:
        return {"status": "UNAVAILABLE", "reason": "SEALED_SOURCE_LEDGER_UNAVAILABLE", **common}

    unsigned_ledger = {key: item for key, item in source_ledger.items() if key != "ledger_sha256"}
    ledger_sha256 = _canonical_sha256(unsigned_ledger)
    if ledger_sha256 != registered_ledger_sha256 or source_ledger.get("ledger_sha256") != ledger_sha256:
        return _insufficient("SEALED_SOURCE_LEDGER_HASH_MISMATCH", **common)
    if (
        source_ledger.get("schema_version") != "1.0.0"
        or source_ledger.get("sealed") is not True
        or source_ledger.get("sealed_by") != "DATASENTINEL_SYNTHETIC_SOURCE_BUILDER_V1"
        or source_ledger.get("incident_handle") != public_incident.get("incident_handle")
        or source_ledger.get("snapshot_id") != public_incident.get("snapshot_id")
        or source_ledger.get("source_snapshot_id") != source_ledger.get("snapshot_id")
    ):
        return _insufficient("SEALED_SOURCE_LEDGER_BINDING_INVALID", **common)

    contract = public_incident.get("contract", {})
    cohorts = public_incident.get("authorized_cohorts")
    source_id = source_ledger.get("source_id")
    auth_id = source_ledger.get("authorization_id")
    ledger_relations = source_ledger.get("relations")
    contract_relations = contract.get("relations")
    authorized_sources = contract.get("authorized_event_sources")
    if (
        not isinstance(cohorts, list) or len(set(cohorts)) != len(cohorts)
        or not isinstance(ledger_relations, list)
        or not isinstance(contract_relations, list)
        or not isinstance(authorized_sources, list)
    ):
        return _insufficient("SEALED_SOURCE_LEDGER_SCHEMA_INVALID", **common)
    if (
        source_ledger.get("cohort_scope") != cohorts
        or not source_id or not auth_id
        or not any(
            isinstance(row, dict)
            and row.get("source_id") == source_id
            and row.get("source_kind") == "SYNTHETIC_UPSTREAM_EVENT_LEDGER"
            and row.get("authorization_id") == auth_id
            and row.get("snapshot_id") == source_ledger.get("snapshot_id")
            and row.get("ledger_sha256") == ledger_sha256
            for row in authorized_sources
        )
    ):
        return _insufficient("SEALED_SOURCE_LEDGER_NOT_CONTRACT_AUTHORIZED", **common)

    if any(not isinstance(row, dict) for row in contract_relations):
        return _insufficient("SEALED_SOURCE_LEDGER_RELATION_COVERAGE_INVALID", **common)
    expected_roles = {str(row.get("role")): row for row in contract_relations}
    if len(expected_roles) != len(contract_relations):
        return _insufficient("SEALED_SOURCE_LEDGER_RELATION_COVERAGE_INVALID", **common)
    ledger_by_role = {str(row.get("role")): row for row in ledger_relations if isinstance(row, dict)}
    if len(ledger_by_role) != len(ledger_relations) or set(ledger_by_role) != set(expected_roles):
        return _insufficient("SEALED_SOURCE_LEDGER_RELATION_COVERAGE_INVALID", **common)

    actions = observation_plan.get("actions", [])
    action_by_id = {row.get("action_id"): row for row in actions if isinstance(row, dict)}
    receipts_by_action = {row.get("action_id"): row for row in receipts if isinstance(row, dict)}
    if len(action_by_id) != len(actions) or len(receipts_by_action) != len(receipts):
        return _insufficient("EVENT_INVENTORY_DUPLICATE_ACTION_RECEIPT", **common)

    snapshot_pairs: set[tuple[str, str]] = set()
    run_ids: set[str] = set()
    receipt_ids: list[str] = []
    actual_digest_rows: dict[str, list[Any]] = {}
    all_missing: list[dict[str, Any]] = []
    all_extra: list[dict[str, Any]] = []
    mechanisms: set[str] = set()
    role_results: list[dict[str, Any]] = []
    expected_action_ids: set[str] = set()
    for role, relation in expected_roles.items():
        ledger_relation = ledger_by_role[role]
        action_id = f"EVENT_INVENTORY_{role}"
        expected_action_ids.add(action_id)
        action = action_by_id.get(action_id)
        receipt = receipts_by_action.get(action_id)
        if (
            not isinstance(ledger_relation, dict)
            or ledger_relation.get("object") != relation.get("table")
            or ledger_relation.get("key_columns") != relation.get("event_key_columns")
            or ledger_relation.get("completeness") != "COMPLETE"
            or action is None or receipt is None
        ):
            return _insufficient("EVENT_INVENTORY_SOURCE_OR_ACTION_MISSING", role=role, **common)
        if (
            receipt.get("receipt_id") not in verified_receipt_ids
            or receipt.get("plan_id") != observation_plan.get("plan_id")
            or receipt.get("incident_handle") != public_incident.get("incident_handle")
            or receipt.get("candidate_id") != observation_plan.get("candidate_id")
            or receipt.get("action_id") != action_id
            or receipt.get("role") != action.get("role")
            or receipt.get("template_sha256") != action.get("template_sha256")
            or receipt.get("execution_status") != "EXECUTED_SUCCESS"
            or receipt.get("issuer") != "DATASENTINEL_BATCH09_BROKER"
            or not str(receipt.get("execution_backend", "")).startswith("POSTGRESQL_")
            or receipt.get("execution_path") != "BATCH09_ISOLATED_HTTP_BROKER"
            or receipt.get("transaction_read_only") is not True
            or str(receipt.get("transaction_isolation", "")).lower() != "repeatable read"
            or str(receipt.get("db_role", "")).split("_")[2:3] not in (["b13"], ["b14"])
            or not isinstance(receipt.get("snapshot_sha256"), str)
            or len(receipt.get("snapshot_sha256", "")) != 64
            or not isinstance(receipt.get("snapshot_token_sha256"), str)
            or len(receipt.get("snapshot_token_sha256", "")) != 64
            or not isinstance(receipt.get("run_id"), str) or not receipt.get("run_id")
        ):
            return _insufficient("EVENT_INVENTORY_RECEIPT_BINDING_INVALID", role=role, **common)
        snapshot_pairs.add((str(receipt.get("snapshot_sha256")), str(receipt.get("snapshot_token_sha256"))))
        run_ids.add(str(receipt.get("run_id")))
        receipt_ids.append(str(receipt["receipt_id"]))

        key_columns = ledger_relation["key_columns"]
        expected_counts = ledger_relation.get("expected_count_by_cohort")
        watermarks = ledger_relation.get("watermark_by_cohort")
        source_events = ledger_relation.get("expected_events")
        if (
            not isinstance(key_columns, list) or not key_columns
            or len(set(key_columns)) != len(key_columns)
            or not isinstance(expected_counts, dict) or not isinstance(watermarks, dict)
            or not isinstance(source_events, list)
            or set(expected_counts) != set(cohorts) or set(watermarks) != set(cohorts)
        ):
            return _insufficient("SEALED_SOURCE_LEDGER_COHORT_COUNTS_INVALID", role=role, **common)
        expected_inventory: dict[tuple[str, tuple[str, ...]], int] = {}
        sequence_by_cohort: dict[str, list[int]] = {str(cohort): [] for cohort in cohorts}
        for event in source_events:
            if not isinstance(event, dict) or set(event) != {"cohort", "key", "source_sequence", "multiplicity"}:
                return _insufficient("SEALED_SOURCE_LEDGER_EVENT_INVALID", role=role, **common)
            cohort, key, sequence, multiplicity = event["cohort"], event["key"], event["source_sequence"], event["multiplicity"]
            if (
                cohort not in sequence_by_cohort or not isinstance(key, dict)
                or set(key) != set(key_columns)
                or any(not isinstance(key[column], str) or not key[column] for column in key_columns)
                or isinstance(sequence, bool) or not isinstance(sequence, int) or sequence <= 0
                or isinstance(multiplicity, bool) or not isinstance(multiplicity, int) or multiplicity <= 0
            ):
                return _insufficient("SEALED_SOURCE_LEDGER_EVENT_INVALID", role=role, **common)
            inventory_key = (str(cohort), tuple(str(key[column]) for column in key_columns))
            expected_inventory[inventory_key] = expected_inventory.get(inventory_key, 0) + multiplicity
            sequence_by_cohort[str(cohort)].append(sequence)
        for cohort in cohorts:
            expected_count, watermark = expected_counts[cohort], watermarks[cohort]
            sequences = sorted(sequence_by_cohort[str(cohort)])
            if (
                isinstance(expected_count, bool) or not isinstance(expected_count, int) or expected_count < 0
                or isinstance(watermark, bool) or not isinstance(watermark, int) or watermark < 0
                or sum(count for (event_cohort, _), count in expected_inventory.items() if event_cohort == cohort) != expected_count
                or (expected_count == 0 and (watermark != 0 or ledger_relation.get("empty_cohorts_confirmed", {}).get(cohort) is not True))
                or (expected_count > 0 and ledger_relation.get("empty_cohorts_confirmed", {}).get(cohort) is not False)
                or (expected_count > 0 and sequences != list(range(1, watermark + 1)))
                or (expected_count > 0 and watermark != len(sequences))
            ):
                return _insufficient("SEALED_SOURCE_LEDGER_WATERMARK_INVALID", role=role, cohort=cohort, **common)

        required_columns = tuple(key_columns + ["cohort", "physical_count"])
        if tuple(receipt.get("result_columns", ())) != required_columns:
            return _insufficient("EVENT_INVENTORY_RESULT_SCHEMA_INVALID", role=role, **common)
        actual_inventory: dict[tuple[str, tuple[str, ...]], int] = {}
        actual_rows = []
        for row in receipt.get("result_rows", []):
            if not isinstance(row, (list, tuple)) or len(row) != len(required_columns):
                return _insufficient("EVENT_INVENTORY_RESULT_ROW_INVALID", role=role, **common)
            values = dict(zip(required_columns, row))
            cohort = values["cohort"]
            multiplicity = values["physical_count"]
            key_values = tuple(values[column] for column in key_columns)
            if (
                cohort not in sequence_by_cohort
                or any(not isinstance(item, str) or not item for item in key_values)
                or isinstance(multiplicity, bool) or not isinstance(multiplicity, int) or multiplicity <= 0
            ):
                return _insufficient("EVENT_INVENTORY_RESULT_ROW_INVALID", role=role, **common)
            inventory_key = (str(cohort), tuple(key_values))
            if inventory_key in actual_inventory:
                return _insufficient("EVENT_INVENTORY_DUPLICATE_GROUP_KEY", role=role, **common)
            actual_inventory[inventory_key] = multiplicity
            actual_rows.append(list(row))
        actual_digest_rows[role] = sorted(actual_rows, key=lambda row: json.dumps(row, separators=(",", ":")))
        missing_keys = expected_inventory.keys() - actual_inventory.keys()
        extra_keys = actual_inventory.keys() - expected_inventory.keys()
        multiplicity_deltas = {
            key: (expected_inventory[key], actual_inventory[key])
            for key in expected_inventory.keys() & actual_inventory.keys()
            if expected_inventory[key] != actual_inventory[key]
        }
        expected_by_cohort = {cohort: expected_counts[cohort] for cohort in cohorts}
        actual_by_cohort = {cohort: 0 for cohort in cohorts}
        for (cohort, _), count in actual_inventory.items():
            actual_by_cohort[cohort] += count
        if expected_by_cohort.keys() != actual_by_cohort.keys():
            return _insufficient("EVENT_INVENTORY_COHORT_COVERAGE_MISMATCH", role=role, **common)
        missing = [
            {"role": role, "cohort": cohort, "key": list(key), "multiplicity": expected_inventory[(cohort, key)]}
            for cohort, key in sorted(missing_keys)
        ]
        extra = [
            {"role": role, "cohort": cohort, "key": list(key), "multiplicity": actual_inventory[(cohort, key)]}
            for cohort, key in sorted(extra_keys)
        ]
        for key, (expected_count, observed_count) in multiplicity_deltas.items():
            row = {"role": role, "cohort": key[0], "key": list(key[1]),
                   "expected_multiplicity": expected_count, "observed_multiplicity": observed_count}
            (missing if expected_count > observed_count else extra).append(row)
        all_missing.extend(missing)
        all_extra.extend(extra)
        role_mechanisms = set()
        if missing:
            role_mechanisms.add("DATA_MISSING")
        if extra:
            role_mechanisms.add("DATA_DUPLICATE_OR_EXTRA")
        mechanisms.update(role_mechanisms)
        role_results.append({
            "role": role, "object": relation["table"],
            "expected_events": sum(expected_by_cohort.values()),
            "observed_events": sum(actual_by_cohort.values()),
            "expected_count_by_cohort": expected_by_cohort,
            "observed_count_by_cohort": actual_by_cohort,
            "missing_count": len(missing), "extra_count": len(extra),
            "physical_duplicate_rows_possible": False,
        })

    if set(receipts_by_action) & {key for key in receipts_by_action if key.startswith("EVENT_INVENTORY_")} != expected_action_ids:
        return _insufficient("EVENT_INVENTORY_ACTION_COVERAGE_MISMATCH", **common)
    if len(snapshot_pairs) != 1 or len(run_ids) != 1:
        return _insufficient("EVENT_INVENTORY_SNAPSHOT_OR_RUN_MISMATCH", **common)
    if len(mechanisms) > 1:
        status, reason, mechanism = "INSUFFICIENT_EVIDENCE", "MIXED_MISSING_AND_EXTRA_EVENTS", None
    elif mechanisms:
        status, reason, mechanism = "EVENT_INTEGRITY_DISCREPANCY", "SEALED_LEDGER_POSTGRESQL_INVENTORY_DELTA", next(iter(mechanisms))
    else:
        status, reason, mechanism = "NO_EVENT_DISCREPANCY_IN_SCOPE", "SEALED_LEDGER_MATCHES_POSTGRESQL_INVENTORY", None
    inventory_sha256 = _canonical_sha256(actual_digest_rows)
    snapshot_sha256, snapshot_token_sha256 = next(iter(snapshot_pairs))
    result = {
        "status": status, "reason": reason,
        "business_event_integrity_established": status != "INSUFFICIENT_EVIDENCE",
        "supported_mechanism": mechanism,
        "missing_events": all_missing, "extra_events": all_extra,
        "affected_roles": sorted({row["role"] for row in (*all_missing, *all_extra)}),
        "role_results": role_results,
        "source_id": source_id, "source_ledger_sha256": ledger_sha256,
        "snapshot_id": source_ledger["snapshot_id"],
        "snapshot_sha256": snapshot_sha256, "snapshot_token_sha256": snapshot_token_sha256,
        "run_id": next(iter(run_ids)), "receipt_ids": sorted(receipt_ids),
        "action_ids": sorted(expected_action_ids),
        "inventory_sha256": inventory_sha256,
        "evidence_digest": _canonical_sha256({
            "ledger_sha256": ledger_sha256, "inventory_sha256": inventory_sha256,
            "receipt_ids": sorted(receipt_ids), "plan_id": observation_plan.get("plan_id"),
            "snapshot_sha256": snapshot_sha256, "artifact_sha256": artifact_sha256,
            "contract_sha256": common["contract_sha256"],
        }),
        "repair_authorized": False,
        **common,
    }
    return result


def evaluate_event_evidence(public_incident: dict[str, Any], *, now: datetime | None = None) -> dict[str, Any]:
    """Reject caller-declared inventories; only broker-side proof may resolve them."""
    if "authorized_event_evidence" in public_incident:
        return _insufficient("CALLER_SUPPLIED_EVENT_INVENTORY_NOT_TRUSTED")
    return {
        "status": "UNAVAILABLE", "reason": "NO_BROKER_VERIFIED_EVENT_INVENTORY",
        "business_event_integrity_established": False,
        "evidence_model": "NO_TRUSTED_EVENT_SOURCE",
        "cryptographic_source_authentication": False,
    }
