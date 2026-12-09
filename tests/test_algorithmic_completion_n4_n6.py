from datetime import datetime, timedelta, timezone
from hashlib import sha256

from research.algorithmic_completion_v1.identity import CausalIdentity
from research.algorithmic_completion_v1.n4 import (
    CombinedInterventionCompiler,
    HypothesisGenerator,
    RuntimeCandidate,
)
from research.algorithmic_completion_v1.n6 import (
    EvidenceCache,
    IncrementalInvestigationSession,
    ProbeReceipt,
)


def identity(family, obj="events"):
    return CausalIdentity(
        family, "DUPLICATE" if family == "F01" else "MISSING",
        "scan-events", "query/events/scan", obj, "event_key", "events",
        sha256(f"{family}|{obj}".encode()).hexdigest(),
    )


def candidate(name, family, kind, state="SUPPORTED", obj="events"):
    return RuntimeCandidate(
        name, identity(family, obj), state, ("R-" + name,), kind,
        {"object_id": obj, "writes": {name: family}}, ("dep-events",),
    )


def test_oracle_blind_generator_builds_combined_hypothesis():
    rows = [
        candidate("C-DUP", "F01", "DELETE_DUPLICATE_ROWS"),
        candidate("C-MISS", "F02", "INSERT_MISSING_ROWS"),
    ]
    output = HypothesisGenerator(maximum_size=2, search_budget=8).generate(rows)
    assert any(row["combined"] for row in output["hypotheses"])
    assert output["reference_input_accepted"] is False
    assert len(output["runtime_output_commitment_sha256"]) == 64


def test_combined_compiler_orders_delete_before_insert():
    compiled = CombinedInterventionCompiler().compile([
        candidate("C-MISS", "F02", "INSERT_MISSING_ROWS"),
        candidate("C-DUP", "F01", "DELETE_DUPLICATE_ROWS"),
    ])
    assert compiled.supported is True
    assert compiled.ordered_candidate_ids == ("C-DUP", "C-MISS")


def test_cross_object_combination_fails_closed():
    compiled = CombinedInterventionCompiler().compile([
        candidate("C-DUP", "F01", "DELETE_DUPLICATE_ROWS", obj="events_a"),
        candidate("C-MISS", "F02", "INSERT_MISSING_ROWS", obj="events_b"),
    ])
    assert compiled.supported is False
    assert compiled.reason == "CROSS_OBJECT_COMPOSITION_NOT_SUPPORTED"


def receipt(key, state="SUPPORTED", cost=2):
    now = datetime.now(timezone.utc)
    return ProbeReceipt(key, "R-1", state, "a" * 64, now, now + timedelta(minutes=5), 1, cost)


def test_incremental_session_reuses_only_exact_binding():
    item = identity("F01")
    cache = EvidenceCache()
    session = IncrementalInvestigationSession(
        incident_id="I1", source_id="S1", snapshot_id="SN1", scope="LOCAL",
        authority_id="A1", candidates=[item], budget_units=5, cache=cache,
    )
    assert session.consume_probe(item, "P1", estimated_units=2, executor=lambda key: receipt(key))
    assert session.consume_probe(item, "P1", estimated_units=2, executor=lambda _key: (_ for _ in ()).throw(AssertionError()))
    result = session.decision()
    assert result["receipt_reuse_count"] == 1
    assert result["executed_probe_count"] == 1
    assert result["can_issue_verified_in_scope"] is False


def test_incremental_session_abstains_when_budget_cannot_resolve_alternatives():
    a, b = identity("F01"), identity("F02")
    session = IncrementalInvestigationSession(
        incident_id="I1", source_id="S1", snapshot_id="SN1", scope="LOCAL",
        authority_id="A1", candidates=[a, b], budget_units=2,
    )
    session.consume_probe(a, "P1", estimated_units=2, executor=lambda key: receipt(key))
    assert session.consume_probe(b, "P2", estimated_units=2, executor=lambda key: receipt(key, "REFUTED")) is None
    assert session.decision()["action"] == "CONTINUE_OR_ABSTAIN_BUDGET"
