"""Candidate-bound validation for the supported local join-interaction patch."""
from __future__ import annotations
from typing import Any
import sqlglot
from sqlglot import exp
from .candidates import CandidateV3

class PatchValidationError(ValueError):
    pass

def _parse(sql: str):
    return sqlglot.parse_one(sql.replace("{schema}", "incident"), read="postgres")

def validate_scoped_join_patch(before_sql: str, after_sql: str, candidate: CandidateV3) -> dict[str, Any]:
    if candidate.mechanism != "JOIN_INTERACTION_FANOUT":
        raise PatchValidationError("WRONG_MECHANISM")
    if set(candidate.relation_aliases) != {"i", "p"} or len(candidate.operator_paths) != 2:
        raise PatchValidationError("WRONG_OBJECT_OR_OPERATOR_SET")
    before=_parse(before_sql); after=_parse(after_sql)
    before_joins={node.this.alias_or_name for node in before.find_all(exp.Join)}
    if not {"i","p"}.issubset(before_joins):
        raise PatchValidationError("CANDIDATE_ALIASES_NOT_IN_ARTIFACT")
    ctes={node.alias_or_name for node in after.find_all(exp.CTE)}
    if not {"eligible","item_agg","pay_agg"}.issubset(ctes):
        raise PatchValidationError("FULL_REPLACEMENT_OR_MISSING_LOCAL_PREAGG")
    for node in after.find_all(exp.Sum):
        if node.args.get("distinct") or isinstance(node.this, exp.Distinct):
            raise PatchValidationError("SUM_DISTINCT_FORBIDDEN")
    before_where=next(before.find_all(exp.Where),None)
    eligible=next((node for node in after.find_all(exp.CTE) if node.alias_or_name=="eligible"),None)
    after_where=next(eligible.this.find_all(exp.Where),None) if eligible is not None else None
    if before_where is None or after_where is None:
        raise PatchValidationError("FILTER_CONTEXT_MISSING")
    before_pred=before_where.this.sql(dialect="postgres",normalize=True).replace("o.","")
    after_pred=after_where.this.sql(dialect="postgres",normalize=True)
    if before_pred != after_pred:
        raise PatchValidationError("UNRELATED_FILTER_CHANGE")
    return {
      "transformation":"PREAGGREGATE_TWO_DECLARED_ONE_TO_MANY_CHILDREN",
      "touched_operator_paths":candidate.operator_paths,
      "resolved_aliases":candidate.relation_aliases,
      "preserved_filter_sql":after_pred,
      "forbids_sum_distinct":True,
      "full_query_replacement":False,
    }
