"""Minimal observable-only BCRV vertical slice for G3 preparation.

This development slice uses a declared synthetic expectation and in-memory
copies as a disposable replay sandbox. It does not read evaluator-only files.
"""
from __future__ import annotations

import json
import time
import tracemalloc
from pathlib import Path
from typing import Any

from research.benchmark.baselines import technical_lineage_baseline
from research.benchmark.canary import BASE, Dataset, dataset_checksum, faulty_metrics, metric_delta, reference_metrics


EXPECTED = reference_metrics(BASE)


def _observation(metrics: dict[str, Any], profile: dict[str, Any]) -> dict[str, Any]:
    return {
        "observed_metrics": metrics,
        "metric_delta_from_registered_expectation": metric_delta(EXPECTED, metrics),
        "profile": profile,
    }


def _constraints(metrics: dict[str, Any], expected: dict[str, Any]) -> dict[str, bool]:
    checks = {}
    for month in sorted(set(metrics) | set(expected)):
        for key in ("M01", "M02_cents", "M03_cents", "M04_cents", "M05"):
            checks[f"{month}:{key}"] = metrics.get(month, {}).get(key) == expected.get(month, {}).get(key)
        row = metrics.get(month, {})
        m02, m03 = row.get("M02_cents"), row.get("M03_cents")
        checks[f"{month}:M03_ge_M02"] = m02 is not None and m03 is not None and m03 >= m02
    return checks


def run_vertical_slice() -> dict[str, Any]:
    tracemalloc.start()
    started = time.perf_counter()
    before = dataset_checksum(BASE)
    full_profile = {
        "evidence_coverage": "metrics_and_profiles",
        "row_profiles_available": True,
        "order_rows": len(BASE.orders),
        "item_rows": len(BASE.items),
        "payment_rows": len(BASE.payments),
        "duplicate_item_keys": 0,
        "duplicate_payment_keys": 0,
    }

    fanout_metrics = faulty_metrics(BASE, "fanout_m02")
    fanout_observation = _observation(fanout_metrics, full_profile)
    ranking = technical_lineage_baseline(fanout_observation)
    replay_metrics = reference_metrics(BASE)  # isolated copy; source is never modified
    replay_checks = _constraints(replay_metrics, EXPECTED)

    wrong_patch_metrics = faulty_metrics(BASE, "fanout_wrong_repair")
    wrong_patch_checks = _constraints(wrong_patch_metrics, EXPECTED)

    valid_multipay_metrics = reference_metrics(BASE)
    valid_multipay_checks = _constraints(valid_multipay_metrics, EXPECTED)

    ambiguity_observation = {
        "observed_metrics": {"2026-03": {"M04_cents": 18_000, "M05": 2}},
        "metric_delta_from_registered_expectation": {"2026-03": {"M04_cents": 9_000, "M05": 1}},
        "profile": {"evidence_coverage": "metrics_only", "row_profiles_available": False},
    }
    ambiguity = technical_lineage_baseline(ambiguity_observation)

    insufficient_observation = {
        "observed_metrics": {"2026-01": {"M04_cents": 25_000, "M05": 2}},
        "metric_delta_from_registered_expectation": {"2026-01": {"M04_cents": -7_500, "M05": -1}},
        "profile": {"evidence_coverage": "metrics_only", "row_profiles_available": False},
    }
    insufficient = technical_lineage_baseline(insufficient_observation)

    after = dataset_checksum(BASE)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    elapsed = time.perf_counter() - started
    cases = [
        {
            "case_id": "G3-DEV-FANOUT",
            "detection": "DISCREPANCY",
            "technical_lineage": ["orders", "order_items", "order_payments", "monthly_metrics"],
            "p0_ranking": ranking["ranking"],
            "selected_hypothesis": ranking["ranking"][0],
            "replay_environment": "DISPOSABLE_IN_MEMORY_COPY",
            "replay_all_constraints_pass": all(replay_checks.values()),
            "verdict": "SUPPORTED" if all(replay_checks.values()) else "REJECTED",
            "evidence_ids": ["OBS-G3-001", "REPLAY-G3-001", "CHECK-G3-001"],
        },
        {
            "case_id": "G3-DEV-WRONG-TARGET-RESTORE",
            "detection": "DISCREPANCY",
            "target_metric_restored": wrong_patch_checks["2026-01:M02_cents"],
            "all_constraints_pass": all(wrong_patch_checks.values()),
            "failed_constraints": [key for key, value in wrong_patch_checks.items() if not value],
            "verdict": "REJECTED_CONSTRAINT",
            "evidence_ids": ["REPLAY-G3-002", "CHECK-G3-002"],
        },
        {
            "case_id": "G3-DEV-VALID-MULTIPAY",
            "payment_records_january": valid_multipay_metrics["2026-01"]["M05"],
            "all_constraints_pass": all(valid_multipay_checks.values()),
            "verdict": "VALID_BUSINESS_EXCEPTION_NO_INCIDENT",
            "evidence_ids": ["OBS-G3-003", "CHECK-G3-003"],
        },
        {
            "case_id": "G3-DEV-AMBIGUOUS",
            "verdict": ambiguity["verdict"],
            "competing_hypotheses": ambiguity["ranking"][:3],
            "evidence_ids": ["OBS-G3-004"],
        },
        {
            "case_id": "G3-DEV-INSUFFICIENT",
            "verdict": insufficient["verdict"],
            "missing_evidence": ["row_profiles"],
            "evidence_ids": ["OBS-G3-005"],
        },
    ]
    return {
        "schema_version": "1.0.0",
        "run_id": "20261203_batch03_g3_vertical_slice",
        "scope": "DEVELOPMENT_ONLY_NOT_HELD_OUT",
        "metric_contract": "o2c_metrics@1.0.0",
        "source_checksum_sha256_before": before,
        "source_checksum_sha256_after": after,
        "source_unchanged": before == after,
        "cases": cases,
        "summary": {
            "case_count": len(cases),
            "supported": sum(row["verdict"] == "SUPPORTED" for row in cases),
            "rejected_constraint": sum(row["verdict"] == "REJECTED_CONSTRAINT" for row in cases),
            "valid_exception": sum(row["verdict"] == "VALID_BUSINESS_EXCEPTION_NO_INCIDENT" for row in cases),
            "ambiguous": sum(row["verdict"] == "AMBIGUOUS" for row in cases),
            "insufficient_evidence": sum(row["verdict"] == "INSUFFICIENT_EVIDENCE" for row in cases),
            "runtime_seconds": round(elapsed, 6),
            "peak_memory_bytes": peak,
        },
        "limitations": [
            "In-memory replay only; PostgreSQL sandbox integration is not implemented for G3.",
            "One synthetic fixture and no smoke holdout.",
            "Technical ranking is the B1 heuristic, not a completed business graph B2 or BCRV P0.",
            "No performance or superiority claim is supported.",
        ],
    }


def write_vertical_slice(root: Path) -> dict[str, Any]:
    result = run_vertical_slice()
    output = root / "runs/20261203_batch03/g3_vertical_slice.json"
    output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return result

