"""Allowlisted cohort providers for the canonical evaluation runner.

Provider selection is admitted from a signed cohort manifest.  The runner
never imports an arbitrary manifest-supplied module: each identifier below is
mapped to a reviewed adapter.  This keeps one execution core while allowing
cohort-specific provisioning and independently constructed references.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Mapping, Protocol, Sequence

from research.canonical_reference_v1 import engineering_reference_spec
from research.independent_engine_v1.engineering import (
    engineering_cases,
    provision,
    public_incident,
    snapshot_attestation,
)
from research.remaining_workstreams_v1.olist_provider import (
    OlistRealDataProvider, PROVIDER_ID as OLIST_PROVIDER_ID,
)


ENGINEERING_PROVIDER_ID = "research.independent_engine_v1.engineering.engineering_cases"


class CohortProvider(Protocol):
    provider_id: str
    connector_id: str
    source_type: str

    def load_cases(self, schema: str, case_ids: Sequence[str]) -> list[Any]: ...
    def provision(self, connection: Any, schema: str) -> Mapping[str, Any]: ...
    def attest(self, connection: Any, schema: str) -> Mapping[str, Any]: ...
    def public_incidents(
        self, cases: Sequence[Any], attestation: Mapping[str, Any], connection: Any,
    ) -> list[dict[str, Any]]: ...
    def reference_spec(self, case: Any, incident: Mapping[str, Any]) -> dict[str, Any]: ...
    def case_id(self, case: Any) -> str: ...


@dataclass(frozen=True)
class EngineeringProvider:
    provider_id: str = ENGINEERING_PROVIDER_ID
    connector_id: str = "IE1-ENGINEERING"
    source_type: str = "SYNTHETIC_LOCAL"

    def load_cases(self, schema: str, case_ids: Sequence[str]) -> list[Any]:
        available = {case.case_id: case for case in engineering_cases(schema)}
        missing = sorted(set(case_ids) - set(available))
        if missing:
            raise RuntimeError("COHORT_INCIDENT_SOURCE_MISSING:" + ",".join(missing))
        return [available[value] for value in case_ids]

    def provision(self, connection: Any, schema: str) -> Mapping[str, Any]:
        return provision(connection, schema)

    def attest(self, connection: Any, schema: str) -> Mapping[str, Any]:
        return snapshot_attestation(connection, schema)

    def public_incidents(
        self, cases: Sequence[Any], attestation: Mapping[str, Any], connection: Any,
    ) -> list[dict[str, Any]]:
        return [public_incident(case, attestation, connection) for case in cases]

    def reference_spec(self, case: Any, incident: Mapping[str, Any]) -> dict[str, Any]:
        return engineering_reference_spec(case, incident)

    def case_id(self, case: Any) -> str:
        return str(case.case_id)


_PROVIDERS: dict[str, Callable[[], CohortProvider]] = {
    ENGINEERING_PROVIDER_ID: EngineeringProvider,
    OLIST_PROVIDER_ID: OlistRealDataProvider,
}


def allowed_provider_ids() -> frozenset[str]:
    return frozenset(_PROVIDERS)


def provider_for(provider_id: str) -> CohortProvider:
    try:
        factory = _PROVIDERS[provider_id]
    except KeyError as exc:
        raise RuntimeError("COHORT_SOURCE_PROVIDER_NOT_ALLOWLISTED") from exc
    return factory()
