# Reviewer Stage 1 packet — final validity

Trạng thái: `PROJECT_DESIGN`; human reviewer count = **0**. Tài liệu này không ghi phản hồi hoặc xác nhận thay con người.

## Phạm vi blind Stage 1

Reviewer kiểm tra contract, observed KPI, public catalog/key inventory, registered report mapping và expected/observed fields đã công khai. Packet không chứa private exact-candidate labels, signing keys, evaluator secret, reviewer mapping hoặc reference SQL riêng.

## Evidence index

- Exact-cause public audit: `runs/20261207_final_reproducibility_scientific_validity_01/EXACT_CAUSE_EVALUATOR_AUDIT.json`
- N3 matched controls: `runs/20261207_final_reproducibility_scientific_validity_01/N3_MATCHED_ACTUAL_VERIFIER_CONTROLS.json`
- N4 controls: `runs/20261207_final_reproducibility_scientific_validity_01/N4_DISTINCT_HISTORY_CANONICAL_CONTROLS.json`
- N6 equal-budget public results: `runs/20261207_final_reproducibility_scientific_validity_01/N6_EQUAL_BUDGET_EVALUATION.json`
- Product/browser evidence: `runs/20261207_final_reproducibility_scientific_validity_01/PRODUCT_BROWSER_E2E_ACTUAL.json`
- Clean setup: `runs/20261207_final_reproducibility_scientific_validity_01/CLEAN_SETUP_REPRODUCIBILITY_ACTUAL.json`

## Câu hỏi cho reviewer thật

1. Contract và key inventory có đủ để hiểu KPI và cohort không?
2. Có candidate/operator nào không thể phân biệt bằng public evidence hiện có không?
3. Verdict/abstention có phù hợp với bằng chứng được trình bày không?
4. Có claim nào vượt khỏi exposed synthetic engineering scope không?

Stage 2 không được tự mở. B-I và G3-H giữ `BLOCKED` cho đến khi có custodian/reviewer độc lập thực sự và form được khóa hash.
