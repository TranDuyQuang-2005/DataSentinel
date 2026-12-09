"""Verify a clean extraction rejects a byte-tampered frozen model."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("clean_root", type=Path)
    args = parser.parse_args()
    root = args.clean_root.resolve()
    model = root / "runs/20261206_structural_diversity_r3_recovery_01/models/p1_logistic.joblib"
    original = model.read_bytes()
    model.write_bytes(original + b"TAMPER")
    try:
        probe = subprocess.run(
            [
                str(root / ".venv/Scripts/python.exe"), "-c",
                "from research.frozen_ranker_v1 import FrozenRankingService; import json; print(json.dumps(FrozenRankingService().status(),sort_keys=True))",
            ],
            cwd=root, text=True, capture_output=True, timeout=60,
        )
    finally:
        model.write_bytes(original)
    if probe.returncode != 0:
        raise RuntimeError(probe.stderr)
    status = json.loads(probe.stdout)
    errors = " ".join(str(status[name]["error"]) for name in ("P1", "P2"))
    passed = (
        status["P1"]["available"] is False
        and status["P2"]["available"] is False
        and (
            "TRUSTED_ACTION_STORE_EVIDENCE_MISMATCH" in errors
            or "MODEL_HASH_MISMATCH" in errors
        )
    )
    print(json.dumps({"status": "PASS" if passed else "FAIL", "model_status": status}, sort_keys=True))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
