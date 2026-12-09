"""Offline evaluator role for the one-case B-T pipeline."""

from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
from typing import Any, Iterable

import sqlglot
from sqlglot import exp

from research.independent_engine_v1.compiler import ActionPlan, compile_candidate_action
from research.independent_engine_v1.public import (
    PublicIncident, derive_public_candidates, digest, validate_public_incident,
)
from research.independent_engine_v1.scoring import (
    score_locked_outputs, verify_prediction_commitment,
)
from research.remediation_v2_trust.receipts import ReceiptExpectation


def _read_secret(name: str) -> bytes:
    value = Path(os.environ[name]).read_bytes().strip()
    if len(value) < 32:
        raise RuntimeError(f"{name}_TOO_SHORT")
    return value


def _write(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _inventory() -> list[str]:
    return sorted(
        path.relative_to("/workspace").as_posix()
        for path in Path("/workspace").rglob("*") if path.is_file()
    )


def _projected_columns(statement: str) -> tuple[str, ...]:
    tree = sqlglot.parse_one(statement, read="postgres")
    root = tree if isinstance(tree, exp.Select) else tree.find(exp.Select)
    if root is None:
        raise ValueError("SELECT_REQUIRED")
    return tuple(str(item.alias_or_name or f"column_{index:03d}") for index, item in enumerate(root.expressions))


def _expectation(
    incident: PublicIncident, action: ActionPlan, *, session_id: str, run_id: str,
) -> ReceiptExpectation:
    protected = list(incident.contract.get("protected_metrics", []))
    return ReceiptExpectation(
        action_id=action.action_id,
        plan_id=str(incident.registration["plan_id"]),
        run_id=run_id,
        session_id=session_id,
        incident_id=incident.incident_id,
        candidate_id=action.candidate_id,
        contract_digest=incident.contract_digest,
        schema_digest=incident.catalog_digest,
        cohort_digest=digest(incident.contract.get("cohort_scope", "ALL_REGISTERED")),
        metric_digest=digest({"target": str(incident.symptom["target_metric"]), "protected": protected}),
        snapshot_digest=incident.snapshot_digest,
        template_digest=digest({
            "family": action.family, "role": action.role,
            "preconditions": action.preconditions, "invariants": action.protected_invariants,
        }),
        query_digest=action.query_digest,
        ast_edit_digest=action.ast_edit_digest,
        role=action.role,
        result_columns=_projected_columns(action.sql),
        max_result_rows=1000,
    )


def _expectations(
    incident_value: dict[str, Any], prediction: dict[str, Any],
) -> list[ReceiptExpectation]:
    incident = validate_public_incident(incident_value)
    record = prediction["records"][0]
    session_id = str(record["session_id"])
    run_id = str(record["run_id"])
    baseline = ActionPlan(
        action_id="IE1-A-" + digest([
            incident.incident_id, "OBSERVED", incident.observed_ast_digest,
        ])[:32].upper(),
        candidate_id="__INCIDENT__", family="D0", role="OBSERVED_BASELINE",
        sql=incident.observed_sql, query_digest=digest(incident.observed_sql),
        ast_edit_digest=digest({"edit": "NONE", "ast": incident.observed_ast_digest}),
        preconditions=("REGISTERED_OBSERVED_QUERY",),
        protected_invariants=("READ_ONLY", "SNAPSHOT_BOUND"),
    )
    actions = [baseline]
    for candidate in derive_public_candidates(incident_value):
        compiled = compile_candidate_action(incident_value, candidate)
        if compiled.status == "COMPILED":
            actions.extend(compiled.actions)
    by_action = {
        action.action_id: _expectation(
            incident, action, session_id=session_id, run_id=run_id,
        ) for action in actions
    }
    receipt_action_ids = [str(row.get("action_id")) for row in record.get("receipts", [])]
    if any(action_id not in by_action for action_id in receipt_action_ids):
        raise RuntimeError("UNREGISTERED_RECEIPT_ACTION")
    return [by_action[action_id] for action_id in receipt_action_ids]


def main() -> int:
    scoring_started = datetime.now(timezone.utc).isoformat()
    prediction_path = Path(os.environ["DS_BT_PREDICTION"])
    prediction = json.loads(prediction_path.read_text(encoding="utf-8"))
    prediction_valid_before_reference = verify_prediction_commitment(prediction)
    if not prediction_valid_before_reference:
        raise RuntimeError("PREDICTION_COMMITMENT_INVALID_BEFORE_REFERENCE_ACCESS")
    # Reference is opened only after the committed prediction was verified.
    reference = json.loads(Path(os.environ["DS_BT_PRIVATE_REFERENCE"]).read_text(encoding="utf-8"))
    reference_commitment = json.loads(
        Path(os.environ["DS_BT_REFERENCE_COMMITMENT"]).read_text(encoding="utf-8")
    )["commitment_sha256"]
    public_value = json.loads(Path(os.environ["DS_BT_PUBLIC_INCIDENT"]).read_text(encoding="utf-8"))
    signing_key = _read_secret("DS_BT_BROKER_VERIFY_KEY_FILE")
    evaluator_identity = _read_secret("DS_BT_EVALUATOR_IDENTITY_FILE")
    expected = _expectations(public_value, prediction)
    incident_id = str(prediction["records"][0]["incident_id"])
    score = score_locked_outputs(
        prediction, reference["records"],
        reference_commitment_sha256=reference_commitment,
        receipt_expectations_by_incident={incident_id: expected},
        broker_signing_key=signing_key,
    )
    record = score["records"][0]
    pipeline_integrity_pass = all((
        prediction_valid_before_reference,
        score.get("reference_commitment_valid") is True,
        record.get("receipt_graph_revalidated") is True,
        record.get("receipt_graph_valid") is True,
        score.get("runtime_called") is False,
        score.get("scorer_created_or_replaced_verdict") is False,
        score.get("caller_receipt_graph_flags_ignored") is True,
        score.get("caller_protected_control_flags_ignored") is True,
    ))
    output = {
        "schema_version": "independent-engine-bt-evaluation-1.0.0",
        "claim_status": "MEASURED",
        "scoring_started_at_utc": scoring_started,
        "scoring_completed_at_utc": datetime.now(timezone.utc).isoformat(),
        "prediction_commitment_verified_before_reference_access": prediction_valid_before_reference,
        "reference_opened_after_prediction_verification": True,
        "pipeline_integrity_pass": pipeline_integrity_pass,
        "score": score,
        "research_metric_claim_authorized": False,
        "engineering_case_only": True,
        "evaluator_identity_sha256": sha256(evaluator_identity).hexdigest(),
        "broker_verify_key_sha256": sha256(signing_key).hexdigest(),
        "secret_values_exported": False,
        "image_inventory": _inventory(),
    }
    _write(Path(os.environ["DS_BT_EVALUATOR_OUTPUT_DIR"]) / "evaluation.json", output)
    print(json.dumps({
        "status": "PASS" if pipeline_integrity_pass else "FAIL",
        "verification_class": record.get("verification_class"),
        "receipt_graph_valid": record.get("receipt_graph_valid"),
        "reference_commitment_valid": score.get("reference_commitment_valid"),
        "gsdr_status": score.get("gsdr_status"),
    }, sort_keys=True))
    return 0 if pipeline_integrity_pass else 4


if __name__ == "__main__":
    raise SystemExit(main())
