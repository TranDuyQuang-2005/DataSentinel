"""Bounded N4 observational-equivalence decision policy.

The policy never turns observational equality into a causal verdict. It may
only report distinguishability under named probes or abstain.
"""
from __future__ import annotations

from typing import Any, Mapping, Sequence


def _probe_digest(world: Mapping[str, Any], probe: str) -> str:
    value = world.get(probe)
    if not isinstance(value, Mapping):
        raise ValueError("N4_PROBE_MISSING:" + probe)
    digest = value.get("result_sha256")
    if not isinstance(digest, str) or len(digest) != 64:
        raise ValueError("N4_PROBE_DIGEST_INVALID:" + probe)
    return digest


def bounded_equivalence_decision(
    left: Mapping[str, Any],
    right: Mapping[str, Any],
    *,
    registered_public_probes: Sequence[str],
    authorized_discriminator: str | None = None,
) -> dict[str, Any]:
    probes = tuple(map(str, registered_public_probes))
    if not probes or len(set(probes)) != len(probes):
        raise ValueError("N4_REGISTERED_PROBE_SET_INVALID")
    equal = all(_probe_digest(left, probe) == _probe_digest(right, probe) for probe in probes)
    if not equal:
        return {
            "decision": "DISTINGUISHABLE_BY_REGISTERED_PUBLIC_PROBES",
            "abstained": False,
            "causal_equivalence_established": False,
            "universal_equivalence_established": False,
            "probe_scope": list(probes),
        }
    if authorized_discriminator is None:
        return {
            "decision": "ABSTAIN_BOUNDED_OBSERVATIONAL_EQUIVALENCE",
            "abstained": True,
            "causal_equivalence_established": False,
            "universal_equivalence_established": False,
            "probe_scope": list(probes),
        }
    discriminator_equal = _probe_digest(left, authorized_discriminator) == _probe_digest(
        right, authorized_discriminator,
    )
    return {
        "decision": (
            "ABSTAIN_AFTER_AUTHORIZED_DISCRIMINATOR"
            if discriminator_equal else "DISTINGUISHABLE_BY_AUTHORIZED_DISCRIMINATOR"
        ),
        "abstained": discriminator_equal,
        "causal_equivalence_established": False,
        "universal_equivalence_established": False,
        "probe_scope": [*probes, authorized_discriminator],
    }
