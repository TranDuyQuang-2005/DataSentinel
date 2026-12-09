from __future__ import annotations

import pytest

from research.n4_canonical_policy_v1 import bounded_equivalence_decision


def _world(public: str, discriminator: str) -> dict:
    return {
        "PUBLIC": {"result_sha256": public * 64},
        "DISC": {"result_sha256": discriminator * 64},
    }


def test_equal_public_probes_abstain_without_causal_claim() -> None:
    result = bounded_equivalence_decision(
        _world("a", "b"), _world("a", "c"), registered_public_probes=["PUBLIC"],
    )
    assert result["decision"] == "ABSTAIN_BOUNDED_OBSERVATIONAL_EQUIVALENCE"
    assert result["abstained"] is True
    assert result["causal_equivalence_established"] is False


def test_authorized_discriminator_separates_equal_public_pair() -> None:
    result = bounded_equivalence_decision(
        _world("a", "b"), _world("a", "c"),
        registered_public_probes=["PUBLIC"], authorized_discriminator="DISC",
    )
    assert result["decision"] == "DISTINGUISHABLE_BY_AUTHORIZED_DISCRIMINATOR"
    assert result["abstained"] is False


def test_public_difference_does_not_abstain() -> None:
    result = bounded_equivalence_decision(
        _world("a", "b"), _world("d", "b"), registered_public_probes=["PUBLIC"],
    )
    assert result["decision"] == "DISTINGUISHABLE_BY_REGISTERED_PUBLIC_PROBES"
    assert result["abstained"] is False


def test_missing_or_forged_probe_fails_closed() -> None:
    with pytest.raises(ValueError, match="N4_PROBE_MISSING"):
        bounded_equivalence_decision({}, _world("a", "b"), registered_public_probes=["PUBLIC"])
    with pytest.raises(ValueError, match="N4_PROBE_DIGEST_INVALID"):
        bounded_equivalence_decision(
            {"PUBLIC": {"result_sha256": "forged"}},
            _world("a", "b"),
            registered_public_probes=["PUBLIC"],
        )
