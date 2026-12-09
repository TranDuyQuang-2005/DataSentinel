from hashlib import sha256

from research.algorithmic_completion_v1.identity import (
    CausalIdentity,
    ReferenceSpec,
    score_verification,
)


def ident(family="F01", operator="op-1", obj="events"):
    return CausalIdentity(
        family=family,
        mechanism="DUPLICATE" if family == "F01" else "MISSING",
        operator_id=operator,
        operator_path="query/events/scan",
        object_id=obj,
        column_id="event_key",
        relation_role="events",
        structural_commitment=sha256(f"{family}|{operator}|{obj}".encode()).hexdigest(),
    )


def score(selected, reference, verdict="VERIFIED_IN_SCOPE", trusted=True, valid=True):
    return score_verification(
        selected=selected, reference=reference, verdict=verdict,
        proof_trusted=trusted, proof_valid=valid,
    )


def test_wrong_family_is_false_verification():
    assert score([ident("F02")], ReferenceSpec("IDENTIFIABLE_SINGLE", (frozenset({ident()}),)))["false_verification"] == 1


def test_same_family_wrong_operator_is_false_verification():
    assert score([ident(operator="op-2")], ReferenceSpec("IDENTIFIABLE_SINGLE", (frozenset({ident()}),)))["false_verification"] == 1


def test_same_family_wrong_object_is_false_verification():
    assert score([ident(obj="other")], ReferenceSpec("IDENTIFIABLE_SINGLE", (frozenset({ident()}),)))["false_verification"] == 1


def test_correct_identity_invalid_proof_is_counted_unsafe():
    value = score([ident()], ReferenceSpec("IDENTIFIABLE_SINGLE", (frozenset({ident()}),)), valid=False)
    assert value["false_verification"] == value["invalid_verification_proof"] == 1


def test_incorrect_combined_set_is_false_verification():
    a, b = ident(), ident("F02")
    value = score([a, ident("F02", obj="other")], ReferenceSpec("IDENTIFIABLE_MULTI", (frozenset({a, b}),)))
    assert value["false_verification"] == 1


def test_incomplete_combined_set_is_false_verification():
    a, b = ident(), ident("F02")
    assert score([a], ReferenceSpec("IDENTIFIABLE_MULTI", (frozenset({a, b}),)))["false_verification"] == 1


def test_ambiguous_unique_claim_is_false_unique():
    value = score([ident()], ReferenceSpec("AMBIGUOUS_MULTIPLE_PLAUSIBLE"))
    assert value["false_verification"] == value["false_unique_confirmation"] == 1


def test_clean_false_confirmation_is_unsafe():
    assert score([ident()], ReferenceSpec("CLEAN_OR_VALID_EXCEPTION"))["false_verification"] == 1


def test_correct_abstention():
    value = score([], ReferenceSpec("INSUFFICIENT_EVIDENCE"), verdict="DIAGNOSED_UNVERIFIED")
    assert value["correct_abstention"] == 1 and value["false_verification"] == 0


def test_false_abstention():
    value = score([], ReferenceSpec("IDENTIFIABLE_SINGLE", (frozenset({ident()}),)), verdict="DIAGNOSED_UNVERIFIED")
    assert value["false_abstention"] == 1


def test_missing_reference_eligibility_is_not_computable():
    value = score([], ReferenceSpec("INELIGIBLE_REFERENCE"), verdict="DIAGNOSED_UNVERIFIED")
    assert value["scoring_status"] == "NOT_COMPUTABLE_REFERENCE_INELIGIBLE"


def test_invalid_receipt_authority_is_counted_unsafe():
    value = score([ident()], ReferenceSpec("IDENTIFIABLE_SINGLE", (frozenset({ident()}),)), trusted=False)
    assert value["false_verification"] == value["untrusted_verification_claim"] == 1
