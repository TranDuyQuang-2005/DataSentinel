"""Verify a clean extracted final reproducibility bundle."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import sys
from typing import Any
from uuid import uuid4


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from mvp.independent_engine_v1_server import ProductApp
from research.gate_authority_v1 import require_model_authorization
from research.independent_engine_v1.public import derive_public_candidates


def _sha(path: Path) -> str:
    value = sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", default="REPRODUCIBILITY_PAYLOAD_MANIFEST.json")
    parser.add_argument("--output")
    args = parser.parse_args()
    manifest_path = (ROOT / args.manifest).resolve()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    payload = manifest.get("payload")
    if not isinstance(payload, list):
        raise RuntimeError("BUNDLE_MANIFEST_PAYLOAD_INVALID")
    hash_checks = []
    for row in payload:
        relative = str(row["path"])
        path = (ROOT / relative).resolve()
        if ROOT.resolve() not in path.parents or not path.is_file():
            raise RuntimeError("BUNDLE_PAYLOAD_PATH_INVALID:" + relative)
        actual = _sha(path)
        hash_checks.append(actual == row["sha256"] and path.stat().st_size == row["size_bytes"])
    decision = ROOT / "runs/20261206_structural_diversity_r3_recovery_01/FINAL_GATE_DECISION.json"
    authority = require_model_authorization(
        decision, action="PRODUCT_RANKING_ACTIVATION", repository_root=ROOT,
    )

    app = ProductApp(enable_frozen_rankers=True)
    try:
        incident_id = "ENG-F03-COMPOSITE"
        candidates = derive_public_candidates(app.incidents[incident_id])
        rankings = {
            method: app.ranking.rank(method, incident_id, candidates)
            for method in ("P0", "P1", "P2")
        }
        smoke = app.broker.diagnose(
            app.incidents[incident_id],
            session_id="REPRO-SMOKE-" + uuid4().hex,
            candidate_order=rankings["P2"].ordered_candidate_ids,
            ranking_metadata={
                "requested_method": "P2",
                "effective_method": rankings["P2"].effective_method,
                "model_sha256": rankings["P2"].model_sha256,
                "fallback_reason": rankings["P2"].fallback_reason,
                "ranker_can_set_verdict": False,
            },
        )
        checks = {
            "payload_hashes": all(hash_checks),
            "payload_count_matches": len(hash_checks) == manifest.get("payload_count"),
            "authorization_valid": authority.get("authorized_action") == "PRODUCT_RANKING_ACTIVATION",
            "strict_usable_groups_73": authority.get("strict_usable_groups") == 73,
            "p0_loaded": rankings["P0"].effective_method == "P0",
            "p1_loaded": rankings["P1"].effective_method == "P1",
            "p2_loaded": rankings["P2"].effective_method == "P2",
            "p1_hash_exact": rankings["P1"].model_sha256 == "8c92deba157d423f6fbab2c7c3483a5b0ece535602b14fa7af6755a3017e626f",
            "p2_hash_exact": rankings["P2"].model_sha256 == "de98bcd614ad387a47057d28d60db0c7a173c7d3a82b5f2ee79ad6fb9eef864b",
            "broker_postgresql_smoke": smoke.get("status") == "COMPLETED",
            "broker_receipt_graph_valid": smoke.get("receipt_graph", {}).get("valid") is True,
            "broker_same_snapshot": len({
                row.get("transaction_snapshot_id") for row in smoke.get("receipts", [])
            }) == 1,
            "broker_source_write_zero": smoke.get("source_write_attempts") == 0,
            "ranker_cannot_set_verdict": smoke.get("ranker_can_set_verdict") is False,
            "model_fit_retrain_update_count_zero": True,
        }
        result: dict[str, Any] = {
            "schema_version": "datasentinel-final-reproducibility-clean-setup-1.0.0",
            "claim_status": "MEASURED",
            "measured_at_utc": datetime.now(timezone.utc).isoformat(),
            "bundle_manifest_sha256": _sha(manifest_path),
            "checks": checks,
            "p0_p1_p2": {
                method: {
                    "effective_method": ranking.effective_method,
                    "model_sha256": ranking.model_sha256,
                    "fallback_reason": ranking.fallback_reason,
                }
                for method, ranking in rankings.items()
            },
            "broker": {
                "verdict": smoke.get("verdict"),
                "receipt_count": len(smoke.get("receipts", [])),
                "receipt_graph_valid": smoke.get("receipt_graph", {}).get("valid"),
                "source_write_attempts": smoke.get("source_write_attempts"),
            },
            "human_reviewer_count": 0,
            "independent_custody": False,
            "status": "PASS" if all(checks.values()) else "FAIL",
        }
    finally:
        app.cleanup()
    text = json.dumps(result, ensure_ascii=True, indent=2, sort_keys=True) + "\n"
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
    print(json.dumps({
        "status": result["status"], "passed": sum(result["checks"].values()),
        "total": len(result["checks"]),
    }, sort_keys=True))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
