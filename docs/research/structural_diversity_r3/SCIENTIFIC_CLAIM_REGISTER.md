# Scientific claim register - Structural Diversity R3

| ID | Trạng thái | Claim | Bằng chứng |
|---|---|---|---|
| C-SD-01 | MEASURED | R3 đạt 73 strict groups, 49 TRAIN, 24 VALIDATION, 5/3 component và không overlap. | `FINAL_GATE_DECISION.json` |
| C-SD-02 | MEASURED | 30 nhóm mới tạo 120 receipt; 28 strict, 2 UNKNOWN bị loại khỏi ML. | `development_execution_summary.json` |
| C-SD-03 | MEASURED | P1/P2 được fit sau PASS_R3 và chỉ dùng cho ranking. | `model_evaluation.json` |
| C-SD-04 | MEASURED | P2 đạt 19/24 Recall@1, P0 đạt 16/24 trên development validation. | `model_evaluation.json` |
| C-SD-05 | NOT_VERIFIED | P2 vượt trội toàn cục hoặc generalize ngoài synthetic development. | Không có independent/confirmatory evidence. |
| C-SD-06 | MEASURED | N3 safe/downstream recovery đạt 6/6; no-op/harmful false recovery bằng 0. | `N3_IMPACT_SUMMARY_CORRECTION_01.json` |
| C-SD-07 | MEASURED | N4 trả SUPPORTED_NOT_UNIQUE trên 2/2 ambiguous-equivalent world. | `N4_AMBIGUOUS_EQUIVALENT_CANONICAL_RUNTIME.json` |
| C-SD-08 | PARTIAL | N6 có actual cost-quality frontier nhưng chưa fit policy và vẫn tắt. | `N1_N6_FULL_SCOPE_RESULTS.json` |
| C-SD-09 | MEASURED | Canonical product đạt API PASS và browser 26/26 trong local synthetic scope. | `product_acceptance.json`, `browser_e2e_actual.json` |
| C-SD-10 | BLOCKED | B-I, G3-H và independent human review. | Reviewer count bằng 0. |
| C-SD-11 | NOT_VERIFIED | GSDR, production impact, deployment và distributed exactly-once. | Chưa có evidence tương ứng. |
| C-SD-12 | MEASURED | Fresh Technical ZIP khớp 44/44 Git blob; historical manifest có 42 CRLF mismatch. | `FRESH_PACKAGING_RAW_BYTE_CORRECTION.json` |
