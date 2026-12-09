"""Trust-store-bound commitments for fresh development evidence.

This module is offline research tooling.  It never authorizes a live action.
The trust root and private key locations are fixed by protocol so callers
cannot make an arbitrary key, timestamp, or boolean authoritative.
"""

from __future__ import annotations

from dataclasses import asdict
from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
import re
from typing import Any, Iterable, Mapping, Sequence

from research.archival_evidence_v1 import (
    ACCEPTED_SIGNED_ANCHOR,
    ARCHIVAL_CUSTODIAN_ISSUER,
    ArchiveAnchor,
    audit_non_temporal_admission_content,
    validate_signed_anchor_record,
    verify_archival_receipt_graph,
)
from research.independent_engine_v1.trust import verify_engine_receipts
from research.remediation_v2_trust.receipts import ReceiptExpectation, canonical_bytes


RUN_ID = "20261206_fresh_development_reproducibility_01"
PROTOCOL_ID = "FDR-20261206-01"
KEY_ID = "FDR-ARCHIVE-ANCHOR-20261206-01"
TRUST_STORE_PATH = Path("research/trust/fresh_development_reproducibility_01_trust_store.json")
PRIVATE_KEY_PATH = Path(".state") / RUN_ID / "archival_anchor_key.json"
ANCHOR_SCOPE = "EXACT_FDR_BUNDLE_ONLY"


def _load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _raw_sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def exact_bundle_manifest(root: Path, relative_paths: Sequence[str]) -> dict[str, Any]:
    normalized = sorted(set(map(str, relative_paths)))
    entries: list[dict[str, Any]] = []
    for value in normalized:
        relative = Path(value)
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError("BUNDLE_PATH_OUTSIDE_REPOSITORY")
        path = root / relative
        if not path.is_file():
            raise FileNotFoundError("BUNDLE_MEMBER_MISSING:" + relative.as_posix())
        entries.append({
            "path": relative.as_posix(),
            "bytes": path.stat().st_size,
            "sha256": _raw_sha(path),
        })
    body = {
        "schema_version": "datasentinel-fresh-evidence-exact-bundle-1.0.0",
        "run_id": RUN_ID,
        "entries": entries,
    }
    return {**body, "exact_bundle_sha256": hashlib.sha256(canonical_bytes(body)).hexdigest()}


def _trusted_material(root: Path) -> tuple[dict[str, Any], bytes]:
    store = _load(root / TRUST_STORE_PATH)
    key_record = _load(root / PRIVATE_KEY_PATH)
    if store.get("run_id") != RUN_ID or store.get("protocol_id") != PROTOCOL_ID:
        raise ValueError("TRUST_STORE_PROTOCOL_BINDING_INVALID")
    entries = store.get("entries")
    matches = [
        row for row in entries if isinstance(row, Mapping) and row.get("key_id") == KEY_ID
    ] if isinstance(entries, list) else []
    if len(matches) != 1:
        raise ValueError("TRUST_STORE_KEY_ID_NOT_UNIQUE")
    trusted = dict(matches[0])
    if (
        trusted.get("issuer") != ARCHIVAL_CUSTODIAN_ISSUER
        or trusted.get("status") != "ACTIVE_INTERNAL_SOFTWARE_CUSTODY"
        or trusted.get("authorized_scope") != ANCHOR_SCOPE
        or trusted.get("independent_timestamp") is not False
        or trusted.get("independent_custodian") is not False
    ):
        raise ValueError("TRUST_STORE_ENTRY_NOT_AUTHORIZED")
    if key_record.get("key_id") != KEY_ID or key_record.get("git_and_handover_excluded") is not True:
        raise ValueError("PRIVATE_TRUST_KEY_BINDING_INVALID")
    key_hex = key_record.get("key_hex")
    if not isinstance(key_hex, str) or re.fullmatch(r"[0-9a-f]{64}", key_hex) is None:
        raise ValueError("PRIVATE_TRUST_KEY_INVALID")
    key = bytes.fromhex(key_hex)
    if not hmac.compare_digest(str(trusted.get("key_sha256")), hashlib.sha256(key).hexdigest()):
        raise ValueError("TRUST_STORE_KEY_FINGERPRINT_MISMATCH")
    return trusted, key


def issue_internal_anchor(root: Path, *, exact_bundle_sha256: str) -> dict[str, Any]:
    trusted, key = _trusted_material(root)
    anchored = datetime.now(timezone.utc)
    not_before = datetime.fromisoformat(str(trusted["not_before_utc"]).replace("Z", "+00:00"))
    if anchored < not_before.astimezone(timezone.utc):
        raise ValueError("ANCHOR_PRECEDES_TRUST_ROOT")
    value = {
        "anchor_id": "FDR-ANCHOR-" + exact_bundle_sha256[:24].upper(),
        "anchor_type": ACCEPTED_SIGNED_ANCHOR,
        "issuer": ARCHIVAL_CUSTODIAN_ISSUER,
        "key_id": KEY_ID,
        "protocol_id": PROTOCOL_ID,
        "run_id": RUN_ID,
        "scope": ANCHOR_SCOPE,
        "anchored_at_utc": anchored.isoformat(),
        "exact_bundle_sha256": exact_bundle_sha256,
        "independent_timestamp": False,
        "independent_custodian": False,
    }
    return {
        **value,
        "hmac_sha256": hmac.new(key, canonical_bytes(value), hashlib.sha256).hexdigest(),
    }


def validate_trust_store_anchor(
    root: Path, record: Mapping[str, Any], *, exact_bundle_sha256: str,
) -> ArchiveAnchor:
    trusted, key = _trusted_material(root)
    expected = {
        "key_id": KEY_ID,
        "protocol_id": PROTOCOL_ID,
        "run_id": RUN_ID,
        "scope": ANCHOR_SCOPE,
        "independent_timestamp": False,
        "independent_custodian": False,
    }
    if any(record.get(name) != value for name, value in expected.items()):
        invalid = dict(record)
        invalid["issuer"] = "TRUST_STORE_BINDING_INVALID"
        return validate_signed_anchor_record(
            invalid, expected_bundle_sha256=exact_bundle_sha256, trusted_signing_key=key,
        )
    not_before = datetime.fromisoformat(str(trusted["not_before_utc"]).replace("Z", "+00:00"))
    try:
        anchored = datetime.fromisoformat(str(record.get("anchored_at_utc")).replace("Z", "+00:00"))
    except ValueError:
        anchored = datetime.fromtimestamp(0, timezone.utc)
    if anchored.astimezone(timezone.utc) < not_before.astimezone(timezone.utc):
        invalid = dict(record)
        invalid["issuer"] = "ANCHOR_PRECEDES_TRUST_ROOT"
        return validate_signed_anchor_record(
            invalid, expected_bundle_sha256=exact_bundle_sha256, trusted_signing_key=key,
        )
    return validate_signed_anchor_record(
        record, expected_bundle_sha256=exact_bundle_sha256, trusted_signing_key=key,
    )


def expectation_from_dict(value: Mapping[str, Any]) -> ReceiptExpectation:
    data = dict(value)
    data["result_columns"] = tuple(map(str, data.get("result_columns", [])))
    return ReceiptExpectation(**data)


def audit_admission_records(
    root: Path,
    records: Iterable[Mapping[str, Any]],
    plan_records: Iterable[Mapping[str, Any]],
    *,
    anchor_record: Mapping[str, Any],
    exact_bundle_sha256: str,
    broker_signing_key: bytes,
    evaluator_signing_key: bytes,
) -> dict[str, Any]:
    anchor = validate_trust_store_anchor(
        root, anchor_record, exact_bundle_sha256=exact_bundle_sha256,
    )
    expectation_by_incident: dict[str, dict[str, ReceiptExpectation]] = {}
    for row in plan_records:
        incident = str(row.get("incident_id"))
        expected = [
            expectation_from_dict(item) for item in row.get("expectations", [])
            if isinstance(item, Mapping)
        ]
        expectation_by_incident[incident] = {item.action_id: item for item in expected}

    label_counts: dict[str, int] = {}
    operational_valid = 0
    historical_valid = 0
    reason_counts: dict[str, int] = {}
    groups: set[str] = set()
    for wrapper in records:
        record = wrapper.get("record") if isinstance(wrapper.get("record"), Mapping) else None
        if record is None:
            label = "UNKNOWN"
            reason = "RECORD_MISSING"
        else:
            incident = str(record.get("incident_id"))
            receipts = [dict(row) for row in record.get("receipts", []) if isinstance(row, Mapping)]
            expected_by_action = expectation_by_incident.get(incident, {})
            expected = [expected_by_action.get(str(row.get("action_id"))) for row in receipts]
            if not receipts or any(row is None for row in expected):
                label = "UNKNOWN"
                reason = "EXECUTION_PLAN_EXPECTATION_MISSING"
            else:
                exact_expected = [row for row in expected if row is not None]
                operational = verify_engine_receipts(receipts, exact_expected, broker_signing_key)
                operational_valid += int(operational.get("valid") is True)
                archived = verify_archival_receipt_graph(
                    receipts,
                    exact_expected,
                    broker_signing_key,
                    anchor=anchor,
                    exact_bundle_sha256=exact_bundle_sha256,
                )
                historical_valid += int(archived.get("valid") is True)
                content = audit_non_temporal_admission_content(
                    record,
                    verified_graph=archived.get("graph_diagnostic_at_anchor", {}),
                    evaluator_signing_key=evaluator_signing_key,
                ) if archived.get("valid") is True else {
                    "label": "UNKNOWN",
                    "reason": "ARCHIVAL_GRAPH_NOT_VERIFIED",
                }
                label = str(content.get("label", "UNKNOWN"))
                reason = str(content.get("reason", "UNKNOWN"))
        label_counts[label] = label_counts.get(label, 0) + 1
        reason_counts[reason] = reason_counts.get(reason, 0) + 1
        group_id = wrapper.get("group_id")
        if isinstance(group_id, str) and group_id:
            groups.add(group_id)
    count = sum(label_counts.values())
    return {
        "schema_version": "datasentinel-fresh-evidence-validation-1.0.0",
        "claim_status": "MEASURED",
        "run_id": RUN_ID,
        "record_count": count,
        "group_count": len(groups),
        "label_counts": dict(sorted(label_counts.items())),
        "reason_counts": dict(sorted(reason_counts.items())),
        "operational_valid_records_at_actual_check_time": operational_valid,
        "historical_valid_records_at_signed_anchor": historical_valid,
        "all_historical_content_admitted": (
            count > 0 and historical_valid == count and label_counts.get("UNKNOWN", 0) == 0
        ),
        "archive_operational_authorization": False,
        "anchor_independent_timestamp": anchor.independent_timestamp,
        "anchor_scope": anchor.scope,
        "anchor_reasons": list(anchor.reasons),
        "exact_bundle_sha256": exact_bundle_sha256,
    }


def keys_from_custody_record(value: Mapping[str, Any]) -> tuple[bytes, bytes]:
    broker = value.get("broker_hmac_key_hex")
    evaluator = value.get("evaluator_hmac_key_hex")
    if (
        not isinstance(broker, str) or re.fullmatch(r"[0-9a-f]{64}", broker) is None
        or not isinstance(evaluator, str) or re.fullmatch(r"[0-9a-f]{64}", evaluator) is None
        or value.get("git_and_handover_excluded") is not True
    ):
        raise ValueError("CUSTODY_KEYS_INVALID")
    return bytes.fromhex(broker), bytes.fromhex(evaluator)
