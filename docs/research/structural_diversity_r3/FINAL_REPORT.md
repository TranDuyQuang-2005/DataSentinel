# DataSentinel - Structural Diversity, R3 Recovery & Full-Scope Completion

`MEASURED` Chương trình hữu hạn `20261206_structural_diversity_r3_recovery_01` đã hoàn tất phần kỹ thuật khả thi. Tên đề tài, BCRV/P0 và N1-N6 được giữ nguyên. Không pilot nào được retry; không mở B-P, R4, confirmatory holdout, deploy hoặc push.

## Kết luận nghiệm thu

- `MEASURED` R3 đạt `PASS_R3` từ quyết định canonical có commitment: 73 strict groups, 49 TRAIN, 24 VALIDATION, 5/3 component TRAIN/VALIDATION và overlap bằng 0.
- `MEASURED` Benchmark mới tạo đúng 30 nhóm, 120 PostgreSQL receipt, 30/30 incident cùng snapshot và 0 source write. Có 28 nhóm strict; 2 nhóm F04 giữ `UNKNOWN` và bị loại khỏi ML.
- `MEASURED` P1/P2 mới được huấn luyện sau R3. Gate model là `PASS_RANKING_ONLY`. P0 và broker tiếp tục quyết định verification; N6 vẫn tắt.
- `BLOCKED` B-I và G3-H chưa có custodian/reviewer độc lập; reviewer count bằng 0. GSDR và superiority vẫn `NOT_ESTABLISHED`.

## Benchmark và causal evidence

30 nhóm mới gồm 20 TRAIN và 10 VALIDATION, phủ F01-F05. Đồ thị thực tế được nối với 45 nhóm fresh trước đó. Quyết định cuối dùng global canonical graph và có thẩm quyền cao hơn các audit sơ bộ. Tổng admission cho ML là 73 nhóm strict; 2 nhóm UNKNOWN vẫn nằm trong registry/graph nhưng không đi vào training.

Nguồn chính: `FINAL_GATE_DECISION.json`, `ACTUAL_DEPENDENCY_GRAPH.json`, `GLOBAL_BENCHMARK_REGISTRY.json`, `LABEL_ADMISSION_PARTIAL_REPRODUCIBILITY.json`.

## Machine Learning

| Phương pháp | Recall@1 | Recall@3 | MRR | Mẫu số |
|---|---:|---:|---:|---:|
| P0 | 0.6667 (16/24) | 1.0000 | 0.8333 | 24 groups |
| P1 Logistic | 0.6667 (16/24) | 1.0000 | 0.8333 | 24 groups |
| P2 LightGBM | 0.7917 (19/24) | 1.0000 | 0.8958 | 24 groups |

`MEASURED` P2 có Recall@1 19/24 so với P0 16/24 trên synthetic development validation. Đây không phải independent test và không tạo claim superiority. P1/P2 chỉ sắp hạng candidate.

## N1-N6 và Impact Analysis

- `MEASURED` N1 đo technical-only và business-aware baseline trên cùng candidate pool, verifier và budget.
- `MEASURED` N2 chấm exact operator/object bằng reference độc lập. Trên 9 nhóm chưa dùng fit, P0 đạt 6/9 và P2 đạt 7/9.
- `MEASURED` N3 chạy riêng safe, no-op và harmful control. Đính chính append-only xác nhận safe recovery 6/6, protected controls 6/6, downstream repaired 6/6, no-op và harmful false recovery đều 0/6. Raw summary sai vẫn được giữ.
- `MEASURED` N4 chạy 2 ambiguous-equivalent world qua canonical runtime, có 6 receipt. Cả 2 trả `SUPPORTED_NOT_UNIQUE`; unsupported không bị tính là ambiguous.
- `MEASURED` N5 đạt gate ranking-only. Hash P1 `8c92deba157d423f6fbab2c7c3483a5b0ece535602b14fa7af6755a3017e626f`; hash P2 `de98bcd614ad387a47057d28d60db0c7a173c7d3a82b5f2ee79ad6fb9eef864b`.
- `MEASURED` N6 dùng actual receipt cost trên 9 nhóm và có cost-quality frontier. Policy fit bằng 0; product enabled bằng false.

## Sản phẩm canonical

`MEASURED` API acceptance đạt `PASS` với 12 receipt. Browser E2E đạt 26/26, bốn ảnh chụp đã kiểm tra trực quan. Server cấp session/token có TTL; token không nằm trong payload; signing/store key tồn tại riêng dưới `.state`. Health đọc R3 từ commitment thay vì hardcode. Arbitrary SQL, credential, incident ngoài scope và yêu cầu P2 verdict bị từ chối.

`PARTIAL` Product vẫn dùng reviewed synthetic registry. Live source onboarding ngoài registry, atomic reconciliation xuyên SQLite/network/PostgreSQL và external business impact chưa được đo.

## Đóng gói raw byte

`MEASURED` Đính chính append-only Fresh packaging xác định 42/44 dòng trong historical `FINAL_MANIFEST` đã ghi working-copy CRLF. Git blob và Technical ZIP khớp raw byte 44/44. Historical manifest và ZIP giữ nguyên.

## Hạng mục đã đo, proxy và chưa đo

| Nhóm | Trạng thái | Nội dung |
|---|---|---|
| Đã đo | MEASURED | PostgreSQL receipts, same snapshot, causal admission, dependency graph, R3, model development validation, N1-N6 development controls, API/browser acceptance |
| Proxy | PROJECT_DESIGN hoặc PARTIAL | Synthetic development đại diện cho workflow; report mapping chỉ là potential impact khi thiếu direct report query |
| Chưa đo | NOT_VERIFIED hoặc BLOCKED | Independent custody, human review, external/live-source generalization, GSDR, global superiority, production deployment, distributed exactly-once |

## Giới hạn và quyết định khoa học

Chương trình giải quyết blocker dependency component và cho phép đánh giá/fit model trong development scope. Kết quả chưa đủ để tuyên bố hiệu quả độc lập hoặc tác động doanh nghiệp. Không tự mở benchmark, pilot, R4 hoặc Batch mới. Nghiên cứu tiếp theo cần phê duyệt riêng và evidence ngoài nội bộ.

## Bằng chứng chính

- `runs/20261206_structural_diversity_r3_recovery_01/FINAL_GATE_DECISION.json`
- `runs/20261206_structural_diversity_r3_recovery_01/model_evaluation.json`
- `runs/20261206_structural_diversity_r3_recovery_01/N1_N6_FULL_SCOPE_RESULTS.json`
- `runs/20261206_structural_diversity_r3_recovery_01/N3_IMPACT_SUMMARY_CORRECTION_01.json`
- `runs/20261206_structural_diversity_r3_recovery_01/N4_AMBIGUOUS_EQUIVALENT_CANONICAL_RUNTIME.json`
- `runs/20261206_structural_diversity_r3_recovery_01/product_acceptance.json`
- `runs/20261206_structural_diversity_r3_recovery_01/browser_e2e_actual.json`
- `runs/20261206_structural_diversity_r3_recovery_01/FRESH_PACKAGING_RAW_BYTE_CORRECTION.json`
