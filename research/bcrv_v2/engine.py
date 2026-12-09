"""Genuine SQL-to-receipt-to-verdict BCRV engine."""
from __future__ import annotations

from dataclasses import asdict
from typing import Any

from .boundary import ExecutionBoundary
from .candidates import Candidate, derive_candidates
from .templates import TEMPLATES
from .verification import VerificationPolicyV2


class GenuineBCRVEngine:
    def __init__(self, boundary: ExecutionBoundary, policy: VerificationPolicyV2 | None = None):
        self.boundary = boundary
        self.policy = policy or VerificationPolicyV2()

    def candidates(self, observed_template_id: str, family: str, schema: str) -> list[Candidate]:
        template = TEMPLATES[observed_template_id]
        sql = template.sql.format(schema=schema)
        return derive_candidates(sql, family)

    def investigate(
        self,
        *,
        incident_id: str,
        family: str,
        schema: str,
        observed_template_id: str,
        candidate: Candidate,
        intervention_template_id: str,
        reference_template_id: str,
        target_columns: tuple[str, ...],
        plausible_unresolved: int = 1,
        mode: str = "MULTI_CONSTRAINT",
        include_optional_failure: bool = False,
    ) -> dict[str, Any]:
        if candidate.intervention_id != intervention_template_id:
            action_admissible = False
        else:
            action_admissible = True
        before = self.boundary.execute(
            incident_id=incident_id, candidate_id=candidate.candidate_id,
            action_id="OBSERVE_BEFORE", template_id=observed_template_id,
            schema=schema, family=family, required_constraint_ids=("TARGET",),
        )
        after = self.boundary.execute(
            incident_id=incident_id, candidate_id=candidate.candidate_id,
            action_id="APPLY_QUERY_INTERVENTION", template_id=intervention_template_id,
            schema=schema, family=family, required_constraint_ids=("TARGET", "ALL_REGISTERED_METRICS"),
        )
        reference = self.boundary.execute(
            incident_id=incident_id, candidate_id=candidate.candidate_id,
            action_id="INDEPENDENT_REFERENCE", template_id=reference_template_id,
            schema=schema, family=family, required_constraint_ids=("REFERENCE_MATCH",),
        )
        checks = []
        if include_optional_failure:
            checks.append(self.boundary.execute(
                incident_id=incident_id, candidate_id=candidate.candidate_id,
                action_id="OPTIONAL_NEGATIVE_CONTROL", template_id="Q2-C-902",
                schema=schema, family=family, mandatory=False,
            ))
        decision = self.policy.evaluate(
            boundary=self.boundary, incident_id=incident_id, candidate_id=candidate.candidate_id,
            before=before, after=after, reference=reference, checks=checks,
            action_admissible=action_admissible, target_columns=target_columns,
            plausible_unresolved=plausible_unresolved, mode=mode,
        )
        return {
            "incident_id": incident_id,
            "family": family,
            "candidate": candidate.public_dict(),
            "observed_template_id": observed_template_id,
            "intervention_template_id": intervention_template_id,
            "reference_template_id": reference_template_id,
            "receipts": [row.public_dict() for row in (before, after, reference, *checks)],
            "decision": asdict(decision),
            "actual_underlying_query_count": sum(row.underlying_query_count for row in (before, after, reference, *checks)),
        }
