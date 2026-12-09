"""Static regressions for the Batch 10 public/runtime trust boundary."""
from __future__ import annotations

import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def _json(path: str) -> dict:
    return json.loads((ROOT / path).read_text(encoding="utf-8"))


def test_public_bundle_has_no_answer_fields_or_family_encoded_handles() -> None:
    bundle = _json("data/derived/ds_rca_v4_development/public_incidents.json")
    assert bundle["expected_verdicts_embedded"] is False
    assert bundle["training_performed"] is False
    forbidden = {"label", "fault", "mechanism", "correct_candidate", "reference_sql", "repair_sql"}
    for incident in bundle["incidents"]:
        assert not forbidden.intersection(incident)
        handle = incident["incident_handle"].lower()
        assert all(token not in handle for token in ("f01", "f02", "f03", "f04", "f05", "o2c", "fulfillment"))


def test_broker_registry_is_routing_only() -> None:
    registry = _json("data/derived/ds_rca_v4_development/broker_registry.json")
    assert registry["contains_gold"] is False
    allowed = {"db_role", "incident_handle", "public_artifact_sha256", "schema"}
    assert registry["bindings"]
    assert all(set(binding) == allowed for binding in registry["bindings"])


def test_runtime_images_do_not_copy_private_evaluator_material() -> None:
    for relative in (
        "docker/batch09/Dockerfile.broker",
        "docker/batch09/Dockerfile.runtime",
        "docker/batch09/Dockerfile.mvp-batch10",
    ):
        text = (ROOT / relative).read_text(encoding="utf-8").lower()
        assert "research/private" not in text
        assert "private/labels" not in text


def test_mvp_has_broker_route_but_no_database_network_or_secret() -> None:
    text = (ROOT / "compose.batch10.yaml").read_text(encoding="utf-8")
    section = text.split("  batch10-mvp:", 1)[1].split("\nnetworks:", 1)[0]
    assert "DS_BROKER_URL:" in section
    assert "batch09_runtime_net" in section
    assert "batch09_broker_db_net" not in section
    assert "DS_SANDBOX_ADMIN_PASSWORD" not in section
    assert "secrets:" not in section
