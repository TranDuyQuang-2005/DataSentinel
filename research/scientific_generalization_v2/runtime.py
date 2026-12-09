"""Public-only runtime candidate commitment boundary.

This module deliberately has no evaluator, causal-reference, receipt-scoring,
or benchmark-design imports.  It is safe to mount in the runtime process.
"""

from __future__ import annotations

from typing import Any, Mapping

from research.independent_engine_v1.public import (
    derive_public_candidates,
    digest,
    validate_public_incident,
)


def commit_runtime_candidate_pool(public_incident: Mapping[str, Any]) -> dict[str, Any]:
    """Call the actual runtime generator without accepting reference input."""

    incident = validate_public_incident(public_incident)
    candidates = derive_public_candidates(incident)
    body = {
        "schema_version": "datasentinel-runtime-candidate-pool-1.0.0",
        "incident_id": incident.incident_id,
        "incident_public_digest": digest({
            "connector": incident.connector_id,
            "snapshot": incident.snapshot_digest,
            "ast": incident.observed_ast_digest,
            "contract": incident.contract_digest,
        }),
        "candidate_generator": "research.independent_engine_v1.public.derive_public_candidates",
        "candidate_count": len(candidates),
        "candidates": candidates,
        "private_reference_accessed": False,
    }
    return {**body, "candidate_pool_commitment_sha256": digest(body)}
