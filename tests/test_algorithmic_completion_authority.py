from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import hmac

import pytest

from research.algorithmic_completion_v1.authority import (
    AuthorityBinding,
    DurableOneShotLedger,
    canonical,
)


def binding(auth="AUTH-1"):
    return AuthorityBinding(
        auth, "COHORT-1", "a" * 64, "b" * 64, "c" * 40,
        "d" * 64, "e" * 64, "EVAL-1", "BOUNDED_DESCRIPTIVE", 100,
        "f" * 64, "PROJECT_OWNER", "ONE_SHOT_NO_RETRY",
    )


def register(path, auth="AUTH-1"):
    ledger = DurableOneShotLedger(path)
    value = binding(auth)
    key = b"rehearsal-only-key"
    signature = hmac.new(key, canonical(value.body()), sha256).hexdigest()
    ledger.register(value, issuer_signature=signature, issuer_key=key)
    commitment = sha256(canonical(value.body())).hexdigest()
    return ledger, commitment


def test_replay_is_rejected_after_consumption(tmp_path):
    ledger, commitment = register(tmp_path / "authority.sqlite")
    token = ledger.claim("AUTH-1", expected_binding_sha256=commitment)
    ledger.consume_before_ddl("AUTH-1", token)
    with pytest.raises(RuntimeError, match="AUTHORITY_NOT_UNCONSUMED"):
        ledger.claim("AUTH-1", expected_binding_sha256=commitment)


def test_concurrent_claim_has_exactly_one_winner(tmp_path):
    path = tmp_path / "authority.sqlite"
    _ledger, commitment = register(path)

    def attempt():
        try:
            return DurableOneShotLedger(path).claim("AUTH-1", expected_binding_sha256=commitment)
        except RuntimeError:
            return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _value: attempt(), range(2)))
    assert sum(value is not None for value in results) == 1


def test_uncertain_crash_is_terminal_and_never_reopens(tmp_path):
    ledger, commitment = register(tmp_path / "authority.sqlite")
    token = ledger.claim("AUTH-1", expected_binding_sha256=commitment)
    ledger.reconcile_uncertain("AUTH-1", token, "CRASH_BEFORE_TERMINAL_RECEIPT")
    assert ledger.status("AUTH-1")["state"] == "FAILED_TERMINAL"
    with pytest.raises(RuntimeError, match="AUTHORITY_NOT_UNCONSUMED"):
        ledger.claim("AUTH-1", expected_binding_sha256=commitment)


def test_copied_or_modified_binding_is_rejected(tmp_path):
    ledger, commitment = register(tmp_path / "authority.sqlite")
    with pytest.raises(RuntimeError, match="AUTHORITY_BINDING_MISMATCH_OR_MISSING"):
        ledger.claim("AUTH-1", expected_binding_sha256="0" * 64)


def test_invalid_issuer_signature_is_rejected(tmp_path):
    ledger = DurableOneShotLedger(tmp_path / "authority.sqlite")
    with pytest.raises(ValueError, match="AUTHORITY_ISSUER_SIGNATURE_INVALID"):
        ledger.register(binding(), issuer_signature="0" * 64, issuer_key=b"key")
