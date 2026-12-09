# RQ1–RQ6 evidence crosswalk

| RQ | Kết luận được hỗ trợ | Evidence |
|---|---|---|
| RQ1 | `NO_PERFORMANCE_ADVANTAGE`: N1 = P0 ở Recall@1 và exact verification | `N1_CHALLENGER_RESULTS.json` |
| RQ2 | `MEASURED` trong exposed controls: B3 harmful false verification 3/3, B4/P0 0/3 | `N3_ACTUAL_METHOD_RESULTS.json` |
| RQ3 | `PARTIAL`: bounded ambiguity detection tốt, universal equivalence/human label chưa có | `N4_CANONICAL_CAUSAL_RESULTS.json` |
| RQ4 | `PASS_IN_SCOPE`: 2/2 synthetic configuration-only pipelines; Olist transfer evidence chỉ development | `PRODUCT_TRANSFER_RESULTS.json` |
| RQ5 | `NO_CAUSAL_ADVANTAGE`: P2 ranking 4/5 nhưng verification 3/5 bằng baseline | `N5_GENERALIZATION_RESULTS.json` |
| RQ6 | `FAIL_SAFETY`: adaptive false verification 1/3; N6 OFF | `N6_SAFETY_DECISION.json` |
