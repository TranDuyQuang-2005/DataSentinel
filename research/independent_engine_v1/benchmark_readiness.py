"""Prospective B-D/R3 benchmark design with a fail-closed B-T guard.

This module contains metadata blueprints and audits only.  It does not create
schemas, worlds, labels, database rows, models, or pilots.  Any future
materialization entry point must first obtain an authorization by validating a
committed *actual-pipeline* B-T artefact.  The earlier software-boundary
rehearsal is intentionally insufficient.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Iterable, Mapping

from .public import digest


ROOT = Path(__file__).resolve().parents[2]
PROTOCOL_PATH = ROOT / "research" / "protocol" / "independent_engine_v1_protocol.json"
AMENDMENT_PATH = ROOT / "research" / "protocol" / "independent_engine_gate_b_amendment_02.json"
DEFAULT_GATE_B_ACTUAL_ARTIFACT = (
    ROOT / "runs" / "20261205_independent_engine_gate_b_amendment_02_01"
    / "gate_b_actual_pipeline.json"
)

FAMILIES = ("F01", "F02", "F03", "F04", "F05")
TRAIN_CAP = 80
VALIDATION_CAP = 40
PILOT_CAP = 60
DEVELOPMENT_CAP = TRAIN_CAP + VALIDATION_CAP
STRICT_USABLE_MIN = 45
TRAIN_USABLE_MIN = 30
VALIDATION_USABLE_MIN = 15
USABLE_PER_FAMILY_MIN = 5

_REQUIRED_TECHNICAL_CHECKS = {
    "separate_container_mounts_verified",
    "runtime_gold_reference_private_evaluator_access_denied",
    "separate_credentials_verified_by_distinct_digest",
    "internal_network_topology_verified",
    "docker_socket_absent_all_roles",
    "non_root_read_only_no_new_privileges_all_roles",
    "prediction_commitment_before_reference_access_verified",
    "actual_postgresql_receipt_graph_verified",
    "baseline_intervention_shared_snapshot_verified",
}
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


class BenchmarkGateBlocked(RuntimeError):
    """Raised before any materialization when B-T actual execution is absent."""


def _canonical_digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str,
    ).encode("ascii")).hexdigest()


def _file_sha256(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


@dataclass(frozen=True)
class ActualPipelineAuthorization:
    artifact_path: str
    artifact_sha256: str
    artifact_commitment_sha256: str
    run_id: str
    protocol_id: str
    amendment_id: str
    claim_status: str = "MEASURED"


def require_actual_pipeline_b_t_pass(
    artifact_path: str | Path = DEFAULT_GATE_B_ACTUAL_ARTIFACT,
) -> ActualPipelineAuthorization:
    """Validate the locked, measured actual-pipeline B-T artefact.

    A rehearsal status, self-declared flag, missing command evidence, or an
    invalid commitment blocks the caller.  Independent human custody is not
    invented here; B-I remains orthogonal under the locked amendment.
    """

    path = Path(artifact_path).resolve()
    reasons: list[str] = []
    if not path.is_file():
        raise BenchmarkGateBlocked("B_T_ACTUAL_ARTIFACT_MISSING")
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise BenchmarkGateBlocked("B_T_ACTUAL_ARTIFACT_INVALID:" + type(exc).__name__) from exc
    if not isinstance(value, Mapping):
        raise BenchmarkGateBlocked("B_T_ACTUAL_ARTIFACT_NOT_OBJECT")

    commitment = value.get("artifact_commitment_sha256")
    body = dict(value)
    body.pop("artifact_commitment_sha256", None)
    if not isinstance(commitment, str) or commitment != _canonical_digest(body):
        reasons.append("ARTIFACT_COMMITMENT_INVALID")
    if value.get("schema_version") != "datasentinel-independent-engine-gate-b-actual-pipeline-1.0.0":
        reasons.append("ACTUAL_PIPELINE_SCHEMA_REQUIRED")
    if value.get("claim_status") != "MEASURED":
        reasons.append("MEASURED_STATUS_REQUIRED")
    if value.get("gate_layer") != "B-T":
        reasons.append("B_T_LAYER_REQUIRED")
    if value.get("technical_status") != "PASS_ACTUAL_PIPELINE":
        reasons.append("ACTUAL_PIPELINE_STATUS_REQUIRED")
    if value.get("scope") != "ACTUAL_ISOLATED_PIPELINE_POSTGRESQL_ONE_WAY_SCORING":
        reasons.append("ACTUAL_PIPELINE_SCOPE_INVALID")
    if value.get("benchmark_or_training_run") is not False:
        reasons.append("B_T_MUST_NOT_BE_BENCHMARK_OR_TRAINING")

    protocol_binding = value.get("protocol_binding")
    if not isinstance(protocol_binding, Mapping):
        reasons.append("PROTOCOL_BINDING_MISSING")
        protocol_binding = {}
    if protocol_binding.get("protocol_id") != "IEV1-20261204-01":
        reasons.append("PROTOCOL_ID_MISMATCH")
    if protocol_binding.get("amendment_id") != "IEV1-GATE-B-AMENDMENT-02":
        reasons.append("AMENDMENT_ID_MISMATCH")
    if protocol_binding.get("protocol_sha256") != _file_sha256(PROTOCOL_PATH):
        reasons.append("PROTOCOL_HASH_MISMATCH")
    if protocol_binding.get("amendment_sha256") != _file_sha256(AMENDMENT_PATH):
        reasons.append("AMENDMENT_HASH_MISMATCH")

    technical = value.get("technical_checks")
    if not isinstance(technical, Mapping) or any(technical.get(name) is not True for name in _REQUIRED_TECHNICAL_CHECKS):
        reasons.append("ACTUAL_TECHNICAL_CHECKS_INCOMPLETE")
    actual = value.get("actual_pipeline")
    if not isinstance(actual, Mapping):
        reasons.append("ACTUAL_PIPELINE_EVIDENCE_MISSING")
        actual = {}
    count_requirements = {
        "isolated_role_processes": 4,
        "postgresql_receipt_graphs": 1,
        "locked_prediction_bundles": 1,
        "negative_access_attempts": 5,
    }
    for field, minimum in count_requirements.items():
        item = actual.get(field)
        if isinstance(item, bool) or not isinstance(item, int) or item < minimum:
            reasons.append("ACTUAL_COUNT_INVALID:" + field)
    if actual.get("runtime_reference_accesses") != 0:
        reasons.append("RUNTIME_REFERENCE_ACCESS_DETECTED")
    if actual.get("runtime_private_label_accesses") != 0:
        reasons.append("RUNTIME_PRIVATE_LABEL_ACCESS_DETECTED")
    if actual.get("runtime_reference_sql_accesses") != 0:
        reasons.append("RUNTIME_REFERENCE_SQL_ACCESS_DETECTED")
    if actual.get("evaluator_verdict_creation_count") != 0:
        reasons.append("EVALUATOR_CREATED_VERDICT")
    if actual.get("source_write_attempts") != 0:
        reasons.append("SOURCE_WRITE_ATTEMPT_DETECTED")
    if actual.get("prediction_commitment_precedes_reference_access") is not True:
        reasons.append("PREDICTION_COMMITMENT_ORDER_NOT_VERIFIED")

    if reasons:
        raise BenchmarkGateBlocked("B_T_ACTUAL_PIPELINE_BLOCKED:" + ",".join(sorted(set(reasons))))
    return ActualPipelineAuthorization(
        artifact_path=str(path),
        artifact_sha256=_file_sha256(path),
        artifact_commitment_sha256=str(commitment),
        run_id=str(value.get("run_id")),
        protocol_id=str(protocol_binding["protocol_id"]),
        amendment_id=str(protocol_binding["amendment_id"]),
    )


@dataclass(frozen=True)
class StructuralBlueprint:
    blueprint_id: str
    family: str
    split: str
    dependency_component_id: str
    structure: str
    causal_mechanism: str
    object_topology: str
    contract_shape: str
    observable_discriminators: tuple[str, ...]
    competing_controls: tuple[str, ...]
    candidate_local_action_class: str
    rights_policy: str = "PROJECT_AUTHORED_SYNTHETIC_ONLY"
    initial_label_state: str = "UNKNOWN"
    reference_policy: str = "INDEPENDENT_CONTRACT_CALCULATION_NO_REFERENCE_SQL_REPAIR"

    @property
    def structural_fingerprint(self) -> str:
        value = asdict(self)
        for field in ("blueprint_id", "split", "dependency_component_id"):
            value.pop(field)
        return digest(value)


# Exactly 45 distinct causal/relational designs: 6 TRAIN and 3 VALIDATION per
# family.  These are not worlds and contain no schema, seed, answer, SQL repair,
# or verdict.  A future materializer must construct each design independently.
_BLUEPRINT_ROWS: tuple[tuple[str, str, str, str, str, str, tuple[str, ...], tuple[str, ...]], ...] = (
    # F01 — duplicated contributions/events.
    ("F01", "retry-idempotency", "EVENT_STREAM", "RETRY_WITHOUT_IDEMPOTENCY", "single event fact keyed by business event", "event-count plus amount reconciliation", ("event-key multiplicity", "authorization lineage"), ("legitimate repeated business event", "same-count substitution")),
    ("F01", "cdc-overlap", "CDC_STAGING", "OVERLAPPING_CDC_WINDOWS", "source log joined to overlapping ingestion windows", "source-offset completeness", ("offset interval overlap", "source authorization"), ("source emitted duplicates", "late replay")),
    ("F01", "bridge-duplicate", "BRIDGE_RELATION", "DUPLICATED_BRIDGE_MEMBERSHIP", "parent to duplicated membership bridge", "membership cardinality contract", ("bridge key multiplicity", "parent coverage"), ("legitimate multi-membership", "join fanout")),
    ("F01", "union-overlap", "UNION_BRANCHES", "OVERLAPPING_UNION_ALL_BRANCHES", "two authorized sources with overlapping natural keys", "disjoint source partition contract", ("cross-branch key overlap", "branch provenance"), ("authorized duplicate across sources", "missing branch")),
    ("F01", "file-reimport", "BATCH_INGESTION", "REIMPORTED_SOURCE_OBJECT", "file ledger to event fact", "object digest uniqueness", ("object commitment reuse", "row lineage"), ("corrected file version", "partial reimport")),
    ("F01", "status-version-duplicate", "TEMPORAL_HISTORY", "MULTIPLE_ACTIVE_VERSIONS", "entity status history with effective intervals", "one active version per instant", ("interval overlap", "version key multiplicity"), ("legitimate bitemporal record", "wrong as-of filter")),
    ("F01", "timezone-bucket-overlap", "TIME_BUCKETS", "OVERLAPPING_LOCAL_DAY_WINDOWS", "events assigned through local/UTC day windows", "exclusive temporal partition", ("boundary event multiplicity", "timezone lineage"), ("DST repeated hour", "wrong date predicate")),
    ("F01", "recursive-replay", "RECURSIVE_LEDGER", "ANCESTOR_REPLAY_DUPLICATION", "ledger edges traversed through replay ancestry", "unique causal event path", ("path multiplicity", "cycle inventory"), ("legitimate multi-parent event", "recursive cycle")),
    ("F01", "snapshot-append-overlap", "SNAPSHOT_PLUS_DELTA", "SNAPSHOT_DELTA_OVERLAP", "period snapshot combined with incremental deltas", "cutover watermark contract", ("watermark overlap", "row source class"), ("late correction", "missing delta interval")),
    # F02 — missing contributions/events.
    ("F02", "cdc-gap", "CDC_STAGING", "MISSING_CDC_OFFSET_RANGE", "source log and noncontiguous captured offsets", "contiguous authorized offsets", ("offset gap", "source range commitment"), ("source-side deletion", "empty authorized interval")),
    ("F02", "orphan-inner-join", "PARENT_CHILD", "INNER_JOIN_DROPS_PARENT", "complete parent cohort with optional child", "parent preservation contract", ("unmatched parent keys", "child authorization"), ("required-child semantics", "wrong cohort")),
    ("F02", "null-filter-loss", "NULLABLE_ATTRIBUTE", "NULL_ROWS_EXCLUDED", "nullable status dimension on event fact", "three-valued predicate contract", ("null key inventory", "predicate truth table"), ("null means out of scope", "missing dimension")),
    ("F02", "timezone-boundary-loss", "TIME_BUCKETS", "TEMPORAL_GAP_AT_BOUNDARY", "adjacent UTC/local reporting windows", "gapless half-open windows", ("boundary key absence", "timezone conversion"), ("authorized blackout", "late event")),
    ("F02", "pagination-gap", "PAGED_EXTRACTION", "CURSOR_ADVANCE_SKIPS_KEYS", "ordered source keys and page checkpoints", "monotonic complete cursor coverage", ("key-range gap", "page commitment"), ("deleted source key", "nonunique ordering")),
    ("F02", "partition-omission", "PARTITIONED_FACT", "UNMOUNTED_PARTITION", "contract-declared temporal partitions", "partition inventory contract", ("partition absence", "cohort date coverage"), ("retention expiry", "empty partition")),
    ("F02", "late-cutoff", "WATERMARK_WINDOW", "PREMATURE_WATERMARK", "event time and ingestion time dual clocks", "allowed lateness contract", ("late authorized keys", "watermark evidence"), ("out-of-window event", "source delay")),
    ("F02", "dedup-wrong-survivor", "VERSIONED_EVENTS", "VALID_VERSION_REMOVED", "natural key with validity-ranked versions", "survivor ordering contract", ("missing valid version", "version order"), ("legitimate tombstone", "duplicate active version")),
    ("F02", "anti-join-overreach", "EXCLUSION_RELATION", "OVERBROAD_ANTI_JOIN", "fact cohort with scoped exclusions", "exclusion key and time scope", ("excluded authorized keys", "exclusion provenance"), ("valid exclusion", "predicate mismatch")),
    # F03 — relational fan-out.
    ("F03", "two-child", "DIRECT_TWO_CHILD", "TWO_CHILD_FANOUT", "parent with two independently repeating children", "per-parent child aggregation", ("joint multiplicity", "child marginals"), ("legitimate cross product", "duplicate child")),
    ("F03", "three-child", "DIRECT_THREE_CHILD", "THREE_CHILD_FANOUT", "parent with three independently repeating children", "per-parent three-measure aggregation", ("three-way multiplicity", "child marginals"), ("two-child-only fault", "duplicate event")),
    ("F03", "composite-partial-join", "COMPOSITE_KEY", "PARTIAL_COMPOSITE_KEY_JOIN", "two child facts sharing composite parent key", "complete composite-key lineage", ("cross-component matches", "key projection"), ("valid wildcard component", "grain mismatch")),
    ("F03", "nonunique-scd", "TEMPORAL_DIMENSION", "NONUNIQUE_EFFECTIVE_DIMENSION_JOIN", "fact joined to overlapping effective dimension rows", "one dimension version per fact instant", ("effective interval overlap", "fact multiplicity"), ("legitimate bitemporal views", "wrong as-of predicate")),
    ("F03", "range-overlap", "RANGE_JOIN", "MULTIPLE_RANGE_MATCHES", "fact value joined to overlapping contract ranges", "disjoint range partition", ("matching range count", "range boundary inventory"), ("intentional tier overlap", "filter error")),
    ("F03", "bridge-fanout", "BRIDGE_AMBIGUOUS", "MANY_TO_MANY_BRIDGE_EXPANSION", "two measures connected through membership bridge", "allocation-weighted relation", ("bridge degree", "allocation sum"), ("valid many-to-many", "bridge duplicate")),
    ("F03", "self-join-version", "SELF_JOIN", "VERSION_PAIR_EXPLOSION", "version history self-joined for transitions", "adjacent-version contract", ("predecessor count", "successor count"), ("valid all-pairs analysis", "duplicate version")),
    ("F03", "nested-aggregate", "NESTED_AGGREGATION", "PREAGGREGATE_REEXPANSION", "child aggregate joined below a second repeating child", "aggregate grain preservation", ("aggregate row replication", "downstream child count"), ("intentional weighting", "wrong group grain")),
    ("F03", "polymorphic-join", "POLYMORPHIC_RELATION", "TYPE_KEY_OMITTED_JOIN", "typed parent keys joined without discriminator", "type plus key identity", ("cross-type matches", "type lineage"), ("globally unique key", "missing type predicate")),
    # F04 — predicate/filter semantics.
    ("F04", "status-equality", "SIMPLE_FILTER", "WRONG_STATUS_EQUALITY", "document fact with enumerated status", "included-status set", ("status cohort counts", "predicate AST"), ("status mapping change", "missing records")),
    ("F04", "inequality-inversion", "SIMPLE_FILTER", "INVERTED_INEQUALITY", "numeric threshold over authorized measure", "threshold direction and unit", ("boundary buckets", "operator identity"), ("unit conversion", "inclusive boundary")),
    ("F04", "boolean-precedence", "COMPOUND_BOOLEAN", "AND_OR_PRECEDENCE", "multi-status and region predicate", "parenthesized truth table", ("truth-table cells", "AST boolean shape"), ("valid distributive rewrite", "missing predicate")),
    ("F04", "tenant-scope", "TENANT_FILTER", "MISSING_TENANT_PREDICATE", "shared fact table with tenant lineage", "authorized tenant cohort", ("tenant key inventory", "authorization binding"), ("global report", "wrong tenant mapping")),
    ("F04", "date-boundary", "TEMPORAL_FILTER", "INCLUSIVE_EXCLUSIVE_BOUNDARY", "timestamp fact and reporting interval", "half-open interval contract", ("boundary timestamp inventory", "timezone"), ("inclusive business rule", "timezone loss")),
    ("F04", "null-semantics", "NULLABLE_FILTER", "NULL_PREDICATE_SEMANTICS", "nullable classification with explicit unknown cohort", "three-valued truth contract", ("null cohort", "IS NULL AST"), ("unknown excluded by policy", "dimension missing")),
    ("F04", "case-normalization", "TEXT_FILTER", "CASE_SENSITIVE_COMPARISON", "normalized business codes and raw text", "collation/normalization contract", ("normalized value inventory", "collation identity"), ("case-distinct codes", "source corruption")),
    ("F04", "correlated-exists", "CORRELATED_SUBQUERY", "CORRELATION_SCOPE_ERROR", "parent cohort filtered by authorized child existence", "parent-key correlation", ("uncorrelated match control", "parent coverage"), ("global existence rule", "join fanout")),
    ("F04", "pushdown-loss", "OUTER_JOIN_FILTER", "FILTER_PUSHDOWN_CHANGES_OUTER_JOIN", "optional child with post-join predicate", "null-preserving placement", ("unmatched parent cohort", "predicate location"), ("required child", "inner join semantics")),
    # F05 — grain mismatches.
    ("F05", "missing-dimension", "GROUP_BY", "REQUIRED_DIMENSION_OMITTED", "region/product metric collapsed to region", "declared dimensional grain", ("distinct product count", "group AST"), ("intentional rollup", "filter error")),
    ("F05", "extra-dimension", "GROUP_BY", "UNDECLARED_DIMENSION_INCLUDED", "monthly metric split by internal status", "published grain projection", ("rows per published key", "dimension inventory"), ("intentional drilldown", "duplicate contribution")),
    ("F05", "day-month", "TIME_GRAIN", "DAILY_MONTHLY_GRAIN_MISMATCH", "daily events expected at calendar month", "calendar hierarchy grain", ("days per month key", "calendar identity"), ("fiscal period", "timezone boundary")),
    ("F05", "account-household", "ENTITY_HIERARCHY", "ACCOUNT_HOUSEHOLD_GRAIN_MISMATCH", "accounts mapped to household hierarchy", "household reporting grain", ("accounts per household", "mapping completeness"), ("account-level report", "bridge fanout")),
    ("F05", "order-line", "TRANSACTION_GRAIN", "ORDER_LINE_GRAIN_MISMATCH", "order headers with repeating lines", "order-level metric contract", ("lines per order", "measure additivity"), ("line-level metric", "join fanout")),
    ("F05", "currency-grain", "UNIT_GRAIN", "CURRENCY_DIMENSION_OMITTED", "amounts in multiple currencies", "currency-preserving aggregation", ("currencies per key", "unit inventory"), ("pre-converted amounts", "missing FX rows")),
    ("F05", "scd-version-grain", "TEMPORAL_GRAIN", "VERSION_GRAIN_EXPOSED", "entity facts grouped by dimension version", "entity/as-of grain", ("versions per entity", "effective interval"), ("version-level audit", "nonunique dimension join")),
    ("F05", "window-partition", "WINDOW_GRAIN", "WRONG_WINDOW_PARTITION", "running metric partitioned below contract grain", "declared partition keys", ("partition restart inventory", "window AST"), ("intentional subgroup window", "ordering error")),
    ("F05", "entity-event", "IDENTITY_GRAIN", "EVENT_COUNT_USED_FOR_ENTITY_COUNT", "multiple events per business entity", "distinct entity grain", ("events per entity", "entity key completeness"), ("event-volume metric", "duplicate event")),
)


def structural_blueprints() -> tuple[StructuralBlueprint, ...]:
    rows: list[StructuralBlueprint] = []
    per_family: dict[str, int] = {family: 0 for family in FAMILIES}
    family_index = {family: index for index, family in enumerate(FAMILIES)}
    for family, slug, structure, mechanism, topology, contract, discriminators, controls in _BLUEPRINT_ROWS:
        position = per_family[family]
        per_family[family] += 1
        split = "TRAIN" if position < 6 else "VALIDATION"
        component_prefix = "TRAIN" if split == "TRAIN" else "VALIDATION"
        component = f"{component_prefix}-COMP-{(family_index[family] + position) % 3 + 1}"
        rows.append(StructuralBlueprint(
            blueprint_id=f"IE1-BP-{family}-{position + 1:02d}-{slug.upper()}",
            family=family,
            split=split,
            dependency_component_id=component,
            structure=structure,
            causal_mechanism=mechanism,
            object_topology=topology,
            contract_shape=contract,
            observable_discriminators=discriminators,
            competing_controls=controls,
            candidate_local_action_class="CONTRACT_DERIVED_CANDIDATE_LOCAL_ACTION",
        ))
    return tuple(rows)


def audit_blueprint_plan(
    blueprints: Iterable[StructuralBlueprint] | None = None,
) -> dict[str, Any]:
    rows = list(blueprints if blueprints is not None else structural_blueprints())
    reasons: list[str] = []
    ids = [row.blueprint_id for row in rows]
    fingerprints = [row.structural_fingerprint for row in rows]
    if len(ids) != len(set(ids)):
        reasons.append("DUPLICATE_BLUEPRINT_ID")
    if len(fingerprints) != len(set(fingerprints)):
        reasons.append("STRUCTURAL_TEMPLATE_CLONE_DETECTED")
    if len(rows) > DEVELOPMENT_CAP:
        reasons.append("DEVELOPMENT_CAP_EXCEEDED")
    split_counts = {split: sum(row.split == split for row in rows) for split in ("TRAIN", "VALIDATION")}
    if split_counts["TRAIN"] > TRAIN_CAP or split_counts["VALIDATION"] > VALIDATION_CAP:
        reasons.append("SPLIT_CAP_EXCEEDED")
    if split_counts["TRAIN"] < TRAIN_USABLE_MIN or split_counts["VALIDATION"] < VALIDATION_USABLE_MIN:
        reasons.append("R3_SPLIT_FLOOR_NOT_PLANNED")
    train_components = {row.dependency_component_id for row in rows if row.split == "TRAIN"}
    validation_components = {row.dependency_component_id for row in rows if row.split == "VALIDATION"}
    if train_components & validation_components:
        reasons.append("DEPENDENCY_COMPONENT_SPLIT_LEAKAGE")
    if len(train_components) < 3 or len(validation_components) < 2:
        reasons.append("DEPENDENCY_COMPONENT_FLOOR_NOT_PLANNED")
    family_split_counts: dict[str, dict[str, int]] = {}
    for family in FAMILIES:
        family_split_counts[family] = {
            split: sum(row.family == family and row.split == split for row in rows)
            for split in ("TRAIN", "VALIDATION")
        }
        if sum(family_split_counts[family].values()) < USABLE_PER_FAMILY_MIN:
            reasons.append("FAMILY_FLOOR_NOT_PLANNED:" + family)
        if 0 in family_split_counts[family].values():
            reasons.append("FAMILY_SPLIT_COVERAGE_MISSING:" + family)
    for row in rows:
        if row.family not in FAMILIES:
            reasons.append("FAMILY_INVALID:" + row.blueprint_id)
        if row.initial_label_state != "UNKNOWN":
            reasons.append("PREASSIGNED_LABEL_FORBIDDEN:" + row.blueprint_id)
        if row.rights_policy != "PROJECT_AUTHORED_SYNTHETIC_ONLY":
            reasons.append("RIGHTS_POLICY_INVALID:" + row.blueprint_id)
        if "REFERENCE_SQL" not in row.reference_policy or "NO_REFERENCE_SQL_REPAIR" not in row.reference_policy:
            reasons.append("REFERENCE_POLICY_INVALID:" + row.blueprint_id)
    return {
        "schema_version": "independent-engine-benchmark-blueprint-audit-1.0.0",
        "claim_status": "PROJECT_DESIGN",
        "status": "PASS_DESIGN_ONLY" if not reasons else "FAIL_DESIGN",
        "reasons": sorted(set(reasons)),
        "blueprint_count": len(rows),
        "unique_structural_fingerprints": len(set(fingerprints)),
        "split_counts": split_counts,
        "family_split_counts": family_split_counts,
        "dependency_components": {
            "TRAIN": sorted(train_components),
            "VALIDATION": sorted(validation_components),
        },
        "worlds_materialized": 0,
        "labels_admitted": 0,
        "models_fitted": 0,
        "pilot_groups_opened": 0,
    }


def guarded_materialization_request(
    artifact_path: str | Path,
    *,
    requested_train_groups: int,
    requested_validation_groups: int,
) -> dict[str, Any]:
    """Return an authorization request, never materialized data.

    The B-T artefact is re-read on every call.  Downstream code must treat this
    result as permission to start a separately logged process, not as evidence
    that any world, label, database, or model already exists.
    """

    authorization = require_actual_pipeline_b_t_pass(artifact_path)
    if requested_train_groups < TRAIN_USABLE_MIN or requested_train_groups > TRAIN_CAP:
        raise ValueError("TRAIN_GROUP_REQUEST_OUT_OF_BOUNDS")
    if requested_validation_groups < VALIDATION_USABLE_MIN or requested_validation_groups > VALIDATION_CAP:
        raise ValueError("VALIDATION_GROUP_REQUEST_OUT_OF_BOUNDS")
    if requested_train_groups + requested_validation_groups > DEVELOPMENT_CAP:
        raise ValueError("DEVELOPMENT_GROUP_CAP_EXCEEDED")
    plan_audit = audit_blueprint_plan()
    if plan_audit["status"] != "PASS_DESIGN_ONLY":
        raise ValueError("BLUEPRINT_PLAN_NOT_READY")
    if requested_train_groups > int(plan_audit["split_counts"]["TRAIN"]):
        raise ValueError("INSUFFICIENT_UNIQUE_TRAIN_BLUEPRINTS")
    if requested_validation_groups > int(plan_audit["split_counts"]["VALIDATION"]):
        raise ValueError("INSUFFICIENT_UNIQUE_VALIDATION_BLUEPRINTS")
    return {
        "schema_version": "independent-engine-materialization-request-1.0.0",
        "claim_status": "PROJECT_DESIGN",
        "authorization": asdict(authorization),
        "requested": {
            "TRAIN": requested_train_groups,
            "VALIDATION": requested_validation_groups,
            "PILOT": 0,
        },
        "caps": {"TRAIN": TRAIN_CAP, "VALIDATION": VALIDATION_CAP, "PILOT": PILOT_CAP},
        "blueprint_audit_sha256": digest(plan_audit),
        "worlds_materialized": 0,
        "labels_admitted": 0,
        "models_fitted": 0,
        "pilot_groups_opened": 0,
    }


def audit_b_d_manifest(
    manifest: Mapping[str, Any],
    *,
    artifact_path: str | Path,
) -> dict[str, Any]:
    """Audit future metadata for B-D/R3 without fitting or scoring a model."""

    require_actual_pipeline_b_t_pass(artifact_path)
    reasons: list[str] = []
    groups = manifest.get("groups")
    if not isinstance(groups, list) or not all(isinstance(row, Mapping) for row in groups):
        return {
            "claim_status": "MEASURED", "status": "FAIL",
            "reasons": ["GROUP_MANIFEST_INVALID"], "strict_usable_groups": 0,
        }
    if len(groups) > DEVELOPMENT_CAP:
        reasons.append("DEVELOPMENT_CAP_EXCEEDED")
    blueprint_by_id = {row.blueprint_id: row for row in structural_blueprints()}
    group_ids: set[str] = set()
    structural_fingerprints: set[str] = set()
    split_components = {"TRAIN": set(), "VALIDATION": set()}
    strict_rows: list[Mapping[str, Any]] = []
    unknown_count = 0
    for index, row in enumerate(groups):
        prefix = f"GROUP_{index:03d}"
        group_id = row.get("group_id")
        if not isinstance(group_id, str) or not group_id or group_id in group_ids:
            reasons.append(prefix + ":GROUP_ID_INVALID")
        else:
            group_ids.add(group_id)
        blueprint = blueprint_by_id.get(str(row.get("blueprint_id")))
        if blueprint is None:
            reasons.append(prefix + ":BLUEPRINT_NOT_REGISTERED")
            continue
        split = row.get("split")
        if split not in {"TRAIN", "VALIDATION"} or split != blueprint.split:
            reasons.append(prefix + ":SPLIT_INVALID")
            continue
        component = row.get("dependency_component_id")
        if isinstance(component, str) and component:
            split_components[split].add(component)
        component_pass = isinstance(component, str) and component == blueprint.dependency_component_id
        if not component_pass:
            reasons.append(prefix + ":DEPENDENCY_COMPONENT_INVALID")
        fingerprint = row.get("structural_fingerprint")
        structural_pass = fingerprint == blueprint.structural_fingerprint and fingerprint not in structural_fingerprints
        if not structural_pass:
            reasons.append(prefix + ":STRUCTURAL_FINGERPRINT_INVALID_OR_CLONED")
        else:
            structural_fingerprints.add(str(fingerprint))
        family_pass = row.get("family") == blueprint.family
        if not family_pass:
            reasons.append(prefix + ":FAMILY_BLUEPRINT_BINDING_INVALID")

        rights = row.get("rights_audit")
        rights_pass = isinstance(rights, Mapping) and all((
            rights.get("status") == "PASS",
            rights.get("data_class") == "PROJECT_AUTHORED_SYNTHETIC",
            rights.get("redistribution_allowed") is True,
            isinstance(rights.get("manifest_sha256"), str) and _SHA256.fullmatch(str(rights.get("manifest_sha256"))) is not None,
        ))
        if not rights_pass:
            reasons.append(prefix + ":RIGHTS_AUDIT_FAILED")
        reference = row.get("reference_audit")
        reference_pass = isinstance(reference, Mapping) and all((
            reference.get("status") == "PASS",
            reference.get("independent_contract_calculation") is True,
            reference.get("reference_sql_used_as_repair") is False,
            reference.get("committed_before_prediction") is True,
            isinstance(reference.get("commitment_sha256"), str) and _SHA256.fullmatch(str(reference.get("commitment_sha256"))) is not None,
        ))
        if not reference_pass:
            reasons.append(prefix + ":REFERENCE_VALIDITY_FAILED")
        leakage = row.get("leakage_audit")
        leakage_pass = isinstance(leakage, Mapping) and all((
            leakage.get("status") == "PASS",
            leakage.get("runtime_gold_accesses") == 0,
            leakage.get("runtime_private_label_accesses") == 0,
            leakage.get("runtime_reference_sql_accesses") == 0,
            leakage.get("post_replay_features_present") is False,
            leakage.get("prediction_committed_before_scoring") is True,
        ))
        if not leakage_pass:
            reasons.append(prefix + ":LEAKAGE_AUDIT_FAILED")
        admission = row.get("label_admission")
        label = admission.get("label") if isinstance(admission, Mapping) else None
        if label == "UNKNOWN":
            unknown_count += 1
        causal_admitted = isinstance(admission, Mapping) and all((
            admission.get("status") == "PASS",
            label in {"VERIFIED_POSITIVE", "VERIFIED_NEGATIVE"},
            admission.get("candidate_local_proof_valid") is True,
            admission.get("signed_receipt_graph_valid") is True,
            admission.get("same_transaction_snapshot_valid") is True,
            admission.get("unknown_treated_as_negative") is False,
        ))
        if label not in {"VERIFIED_POSITIVE", "VERIFIED_NEGATIVE", "UNKNOWN", "AMBIGUOUS", "CONFLICT"}:
            reasons.append(prefix + ":LABEL_STATE_INVALID")
        if (
            causal_admitted and rights_pass and reference_pass and leakage_pass
            and component_pass and structural_pass and family_pass
        ):
            strict_rows.append(row)

    if split_components["TRAIN"] & split_components["VALIDATION"]:
        reasons.append("DEPENDENCY_COMPONENT_SPLIT_LEAKAGE")
    split_counts = {
        split: sum(row.get("split") == split for row in strict_rows)
        for split in ("TRAIN", "VALIDATION")
    }
    if split_counts["TRAIN"] > TRAIN_CAP or split_counts["VALIDATION"] > VALIDATION_CAP:
        reasons.append("SPLIT_CAP_EXCEEDED")
    if len(strict_rows) < STRICT_USABLE_MIN:
        reasons.append("R3_STRICT_USABLE_FLOOR_FAILED")
    if split_counts["TRAIN"] < TRAIN_USABLE_MIN:
        reasons.append("R3_TRAIN_FLOOR_FAILED")
    if split_counts["VALIDATION"] < VALIDATION_USABLE_MIN:
        reasons.append("R3_VALIDATION_FLOOR_FAILED")
    if len(split_components["TRAIN"]) < 3 or len(split_components["VALIDATION"]) < 2:
        reasons.append("R3_COMPONENT_FLOOR_FAILED")
    family_counts = {
        family: sum(row.get("family") == family for row in strict_rows)
        for family in FAMILIES
    }
    for family, count in family_counts.items():
        if count < USABLE_PER_FAMILY_MIN:
            reasons.append("R3_FAMILY_FLOOR_FAILED:" + family)
        if not all(any(row.get("family") == family and row.get("split") == split for row in strict_rows)
                   for split in ("TRAIN", "VALIDATION")):
            reasons.append("R3_FAMILY_SPLIT_COVERAGE_FAILED:" + family)
    return {
        "schema_version": "independent-engine-b-d-r3-audit-1.0.0",
        "claim_status": "MEASURED",
        "status": "PASS" if not reasons else "FAIL",
        "reasons": sorted(set(reasons)),
        "group_count": len(groups),
        "strict_usable_groups": len(strict_rows),
        "strict_split_counts": split_counts,
        "strict_family_counts": family_counts,
        "unknown_count": unknown_count,
        "unknown_treated_as_negative": False,
        "model_fit_authorized": not reasons,
        "pilot_authorized": False,
    }
