"""Regression tests for candidate-specific patch binding."""
from dataclasses import replace
import pytest
from research.bcrv_v3.candidates import derive_candidates
from research.bcrv_v3.patches import PatchValidationError,validate_scoped_join_patch
from research.bcrv_v3.registry import FANOUT_RANK_SQL,FANOUT_SQL,SAFE_RANK_SQL,SAFE_SQL

def incident(sql):
    return {"observed_sql":sql.format(schema="incident"),"contract":{"one_to_many_aliases":["i","p"]}}

def candidate(sql):
    return next(x for x in derive_candidates(incident(sql)) if x.mechanism=="JOIN_INTERACTION_FANOUT")

def test_exact_patch_is_bound_and_preserves_filter():
    meta=validate_scoped_join_patch(FANOUT_SQL,SAFE_SQL,candidate(FANOUT_SQL))
    assert meta["full_query_replacement"] is False
    assert meta["resolved_aliases"]==("i","p")
    assert "status = 'delivered'" in meta["preserved_filter_sql"]
    rank=validate_scoped_join_patch(FANOUT_RANK_SQL,SAFE_RANK_SQL,candidate(FANOUT_RANK_SQL))
    assert "order_id" in rank["preserved_filter_sql"] and "NULL" in rank["preserved_filter_sql"]

@pytest.mark.parametrize("change,code",[
 (lambda c:replace(c,mechanism="FILTER_MISMATCH"),"WRONG_MECHANISM"),
 (lambda c:replace(c,relation_aliases=("wrong","p")),"WRONG_OBJECT_OR_OPERATOR_SET")])
def test_wrong_candidate_rejected(change,code):
    with pytest.raises(PatchValidationError,match=code):
        validate_scoped_join_patch(FANOUT_SQL,SAFE_SQL,change(candidate(FANOUT_SQL)))

def test_global_replacement_sum_distinct_and_filter_change_rejected():
    current=candidate(FANOUT_SQL)
    with pytest.raises(PatchValidationError,match="FULL_REPLACEMENT"):
        validate_scoped_join_patch(FANOUT_SQL,FANOUT_SQL,current)
    with pytest.raises(PatchValidationError,match="SUM_DISTINCT"):
        validate_scoped_join_patch(FANOUT_SQL,SAFE_SQL.replace("sum(price_cents)","sum(DISTINCT price_cents)"),current)
    with pytest.raises(PatchValidationError,match="UNRELATED_FILTER_CHANGE"):
        validate_scoped_join_patch(FANOUT_RANK_SQL,SAFE_SQL,candidate(FANOUT_RANK_SQL))
