"""Typed, dependency-aware and fail-closed CEPE planning.

This module contains no reference-label or mutation-oracle input.  Plans are
derived from a public incident, its contract/catalog and runtime candidates.
Execution is delegated to the authorized connector through ``extract_subgraph``.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Iterable, Mapping, Sequence

import sqlglot
from sqlglot import exp

from .identity import digest


@dataclass(frozen=True)
class ExtractionLimits:
    max_rounds: int = 3
    max_rows: int = 100_000
    max_bytes: int = 64 * 1024 * 1024
    max_sql_attempts: int = 100
    minimum_cleanup_reserve: int = 5
    max_dependency_depth: int = 4

    def __post_init__(self) -> None:
        if min(
            self.max_rounds, self.max_rows, self.max_bytes,
            self.max_sql_attempts, self.minimum_cleanup_reserve,
            self.max_dependency_depth,
        ) <= 0:
            raise ValueError("EXTRACTION_LIMITS_INVALID")
        if self.minimum_cleanup_reserve >= self.max_sql_attempts:
            raise ValueError("EXTRACTION_CLEANUP_RESERVE_INVALID")


@dataclass(frozen=True)
class RelationPlan:
    role: str
    table: str
    columns: tuple[str, ...]
    key_columns: tuple[str, ...]
    parent_key_columns: tuple[str, ...]
    event_key_columns: tuple[str, ...]
    predicates: tuple[str, ...]


@dataclass(frozen=True)
class ExtractionPlan:
    schema_version: str
    incident_id: str
    source_snapshot: str
    contract_commitment_sha256: str
    policy_id: str
    seed_source: str
    seed_business_keys: tuple[tuple[str, ...], ...]
    seed_metric_groups: tuple[str, ...]
    relations: tuple[RelationPlan, ...]
    join_dependencies: tuple[tuple[str, str], ...]
    filter_domains: tuple[str, ...]
    aggregation_grain: tuple[str, ...]
    protected_obligations: tuple[str, ...]
    alternative_candidate_commitments: tuple[str, ...]
    closure_rules: tuple[str, ...]
    limits: ExtractionLimits
    expansion_round: int = 0
    requested_obligations: tuple[str, ...] = ()
    plan_commitment_sha256: str = field(default="")

    def __post_init__(self) -> None:
        body = asdict(self)
        body.pop("plan_commitment_sha256", None)
        commitment = digest(body)
        if self.plan_commitment_sha256 and self.plan_commitment_sha256 != commitment:
            raise ValueError("EXTRACTION_PLAN_COMMITMENT_INVALID")
        object.__setattr__(self, "plan_commitment_sha256", commitment)


@dataclass(frozen=True)
class ClosureCertificate:
    schema_version: str
    source_snapshot: str
    incident_id: str
    contract_commitment_sha256: str
    extraction_plan_sha256: str
    extracted_data_commitment_sha256: str
    extracted_relation_rows: Mapping[str, int]
    business_key_closure: str
    join_closure: str
    grain_closure: str
    duplicate_multiplicity_preserved: str
    missing_key_evidence: str
    protected_constraint_coverage: Mapping[str, str]
    alternative_coverage: Mapping[str, str]
    unresolved_obligations: tuple[str, ...]
    scope: str
    validation_evidence: tuple[Mapping[str, Any], ...]
    certificate_commitment_sha256: str = field(default="")

    def __post_init__(self) -> None:
        body = asdict(self)
        body.pop("certificate_commitment_sha256", None)
        commitment = digest(body)
        if self.certificate_commitment_sha256 and self.certificate_commitment_sha256 != commitment:
            raise ValueError("CLOSURE_CERTIFICATE_COMMITMENT_INVALID")
        object.__setattr__(self, "certificate_commitment_sha256", commitment)

    @property
    def complete(self) -> bool:
        return (
            not self.unresolved_obligations
            and self.business_key_closure == "PASS"
            and self.join_closure == "PASS"
            and self.grain_closure == "PASS"
            and self.duplicate_multiplicity_preserved == "PASS"
            and self.missing_key_evidence in {"PASS", "NOT_APPLICABLE"}
            and all(value in {"PASS", "NOT_APPLICABLE"} for value in self.protected_constraint_coverage.values())
            and all(value in {"PASS", "EXCLUDED_WITH_EVIDENCE"} for value in self.alternative_coverage.values())
            and bool(self.validation_evidence)
        )


@dataclass(frozen=True)
class ExtractionResult:
    plan: ExtractionPlan
    relations: Mapping[str, tuple[Mapping[str, Any], ...]]
    source_rows_read: int
    rows_materialized: int
    extracted_bytes: int
    sql_attempts: int
    wall_ms: float
    certificate: ClosureCertificate


def _columns(expression: exp.Expression) -> set[str]:
    return {str(row.name).lower() for row in expression.find_all(exp.Column)}


def _tables(expression: exp.Expression) -> set[str]:
    return {str(row.name).lower() for row in expression.find_all(exp.Table)}


def _observable_seeds(incident: Mapping[str, Any]) -> tuple[tuple[str, ...], ...]:
    symptom = incident.get("symptom", {})
    values = symptom.get("affected_business_keys", [])
    if not isinstance(values, list):
        return ()
    result = []
    for item in values:
        if isinstance(item, (list, tuple)) and item:
            result.append(tuple(map(str, item)))
        elif isinstance(item, (str, int, float)):
            result.append((str(item),))
    return tuple(sorted(set(result)))


class ExtractionPlanner:
    """Build typed extraction plans from runtime-observable inputs only."""

    def __init__(self, limits: ExtractionLimits) -> None:
        self.limits = limits

    def plan(
        self, *, incident: Mapping[str, Any], catalog: Mapping[str, Any],
        candidates: Sequence[Mapping[str, Any]], policy_id: str = "S2_CEPE",
        expansion_round: int = 0, requested_obligations: Iterable[str] = (),
    ) -> ExtractionPlan:
        if any(name in incident for name in ("gold", "private_label", "mutation_row_id", "reference_sql")):
            raise ValueError("PRIVATE_ORACLE_INPUT_REJECTED")
        observed_sql = str(incident.get("observed_sql", ""))
        try:
            tree = sqlglot.parse_one(observed_sql, read="postgres")
        except Exception as exc:
            raise ValueError("OBSERVED_SQL_UNSUPPORTED") from exc
        if tree.find(exp.Select) is None:
            raise ValueError("OBSERVED_SELECT_REQUIRED")
        contract = incident.get("contract")
        source = incident.get("source")
        if not isinstance(contract, Mapping) or not isinstance(source, Mapping):
            raise ValueError("PUBLIC_INCIDENT_BINDING_REQUIRED")
        catalog_tables = {
            str(row.get("table", row.get("name", ""))).lower(): row
            for row in catalog.get("tables", []) if isinstance(row, Mapping)
        }
        sql_tables = _tables(tree)
        relations: list[RelationPlan] = []
        join_dependencies: list[tuple[str, str]] = []
        roles = {str(row.get("role")): row for row in contract.get("relations", [])}
        by_table = {str(row.get("table", "")).lower(): row for row in roles.values()}
        used_columns = _columns(tree)
        for table_name in sorted(sql_tables | set(by_table)):
            declaration = by_table.get(table_name)
            if declaration is None:
                raise ValueError("UNREGISTERED_RELATION:" + table_name)
            catalog_entry = catalog_tables.get(table_name)
            if catalog_entry is None:
                # Some catalogs qualify names; match the terminal component.
                catalog_entry = next((row for key, row in catalog_tables.items() if key.endswith("." + table_name)), None)
            if catalog_entry is None:
                raise ValueError("CATALOG_RELATION_MISSING:" + table_name)
            declared_columns = {
                str(row.get("name", row)).lower()
                for row in catalog_entry.get("columns", [])
            }
            keys = tuple(map(str, declaration.get("key_columns", [])))
            parents = tuple(map(str, declaration.get("parent_key_columns", [])))
            events = tuple(map(str, declaration.get("event_key_columns", [])))
            protected_columns = {
                str(value).lower()
                for metric in contract.get("metrics", [])
                for value in metric.get("sources", [])
                if str(declaration.get("role")) in metric.get("source_roles", [])
            }
            required = {column for column in used_columns | set(map(str.lower, keys + parents + events)) | protected_columns if column in declared_columns}
            relations.append(RelationPlan(
                role=str(declaration.get("role")), table=str(declaration.get("table")),
                columns=tuple(sorted(required or declared_columns)),
                key_columns=keys, parent_key_columns=parents,
                event_key_columns=events, predicates=(),
            ))
        for join in tree.find_all(exp.Join):
            for predicate in join.find_all(exp.EQ):
                columns = list(predicate.find_all(exp.Column))
                if len(columns) == 2:
                    join_dependencies.append((columns[0].sql(), columns[1].sql()))
        protected = tuple(sorted(map(str, contract.get("protected_metrics", []))))
        alternatives = tuple(sorted({
            digest({
                key: row.get(key)
                for key in ("family", "mechanism", "operator_path", "resolved_objects", "relation_roles", "details")
            }) for row in candidates
        }))
        metric_groups = tuple(sorted({str(row.get("metric_id")) for row in contract.get("metrics", [])}))
        return ExtractionPlan(
            schema_version="datasentinel-cepe-typed-plan-1.0.0",
            incident_id=str(incident.get("incident_id")),
            source_snapshot=str(source.get("snapshot_digest")),
            contract_commitment_sha256=digest(contract), policy_id=str(policy_id),
            seed_source="RUNTIME_OBSERVED_SYMPTOM_AND_CONTRACT",
            seed_business_keys=_observable_seeds(incident),
            seed_metric_groups=metric_groups,
            relations=tuple(relations),
            join_dependencies=tuple(sorted(set(join_dependencies))),
            filter_domains=tuple(sorted(
                predicate.sql(dialect="postgres", normalize=True)
                for predicate in tree.find_all(exp.Where)
            )),
            aggregation_grain=tuple(sorted(
                item.sql(dialect="postgres", normalize=True)
                for group in tree.find_all(exp.Group)
                for item in group.expressions
            )),
            protected_obligations=protected,
            alternative_candidate_commitments=alternatives,
            closure_rules=(
                "COMPLETE_BUSINESS_KEY_GROUPS", "PRESERVE_BAG_MULTIPLICITY",
                "PRESERVE_JOIN_COUNTERPARTS", "PRESERVE_AGGREGATION_GRAIN",
                "SOURCE_BOUND_MISSING_EVIDENCE", "PROTECTED_CONSTRAINT_COVERAGE",
                "COMPETING_ALTERNATIVE_COVERAGE",
            ),
            limits=self.limits, expansion_round=int(expansion_round),
            requested_obligations=tuple(sorted(set(map(str, requested_obligations)))),
        )

    def expand(self, plan: ExtractionPlan, certificate: ClosureCertificate) -> ExtractionPlan:
        if certificate.extraction_plan_sha256 != plan.plan_commitment_sha256:
            raise ValueError("EXPANSION_CERTIFICATE_PLAN_MISMATCH")
        if certificate.complete:
            raise ValueError("EXPANSION_NOT_REQUIRED")
        if plan.expansion_round >= plan.limits.max_rounds:
            raise RuntimeError("MAX_EXPANSION_ROUNDS")
        missing = tuple(sorted(set(certificate.unresolved_obligations)))
        if not missing:
            raise RuntimeError("NO_PROGRESS_NO_IDENTIFIED_OBLIGATION")
        if set(missing).issubset(set(plan.requested_obligations)):
            raise RuntimeError("NO_PROGRESS_REPEATED_SCOPE")
        body = asdict(plan)
        body.pop("plan_commitment_sha256", None)
        body["expansion_round"] = plan.expansion_round + 1
        body["requested_obligations"] = tuple(sorted(set(plan.requested_obligations) | set(missing)))
        body["relations"] = tuple(RelationPlan(**row) if isinstance(row, dict) else row for row in body["relations"])
        body["limits"] = plan.limits
        return ExtractionPlan(**body)


def validate_closure_certificate(
    certificate: ClosureCertificate, *, plan: ExtractionPlan,
    source_snapshot: str, contract: Mapping[str, Any],
) -> tuple[bool, tuple[str, ...]]:
    reasons: list[str] = []
    if certificate.source_snapshot != source_snapshot or plan.source_snapshot != source_snapshot:
        reasons.append("SOURCE_SNAPSHOT_MISMATCH")
    if certificate.incident_id != plan.incident_id:
        reasons.append("INCIDENT_MISMATCH")
    if certificate.contract_commitment_sha256 != digest(contract):
        reasons.append("CONTRACT_MISMATCH")
    if certificate.extraction_plan_sha256 != plan.plan_commitment_sha256:
        reasons.append("PLAN_MISMATCH")
    if not certificate.validation_evidence:
        reasons.append("VALIDATION_EVIDENCE_MISSING")
    if not certificate.complete:
        reasons.append("PROOF_OBLIGATIONS_INCOMPLETE")
    return not reasons, tuple(sorted(set(reasons)))
