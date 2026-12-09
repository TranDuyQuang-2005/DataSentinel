# Nguồn thuyết trình cuối

Định dạng đề xuất: 16:9, nền sáng, màu chính `#17324D`, màu nhấn `#2F6B8A`, Arial hoặc Aptos. Nội dung này là nguồn dựng, chưa phải PPTX.

## Slide 1. DataSentinel

**Phụ đề:** Chẩn đoán sai lệch KPI bằng bằng chứng PostgreSQL có receipt

**Dòng phạm vi:** Ứng viên SSIIC phạm vi một phần, 2026-12-07

**Visual:** `figures/architecture.svg`

**Source:** `REPORT_FINAL_VI.md`

## Slide 2. BCRV giữ quyền xác minh

**Phụ đề:** P1 và P2 chỉ sắp thứ tự candidate, P0 cùng broker quyết định verdict

- Contract và typed lineage tạo candidate từ dữ liệu quan sát được.
- Broker chạy candidate-local intervention trong sandbox PostgreSQL.
- BCRV kiểm tra target, protected constraints, alternatives và evidence validity.
- N6 tắt trong sản phẩm.

**Visual:** `figures/pipeline.svg`

**Source:** thiết kế sản phẩm và model card

## Slide 3. Development dataset có 73 nhóm

**Phụ đề:** 49 TRAIN, 24 VALIDATION, không có independent TEST hoặc R4

| Thuộc tính | Giá trị |
|---|---:|
| Strict-usable groups | 73 |
| TRAIN | 49 |
| VALIDATION | 24 |
| Candidate present | 24/24 |

**Callout:** VALIDATION đã lộ trong development và model selection.

**Source:** `R3_VALIDATION_INVENTORY_AND_ADMISSION_AUDIT.json`

## Slide 4. Common-pool có 24 broker executions

**Phụ đề:** 192 cells là accounting grid, không phải 192 independent executions

- 24 incident groups.
- 24 actual broker receipt graphs.
- 120 verification policy cells trên shared evidence.
- 97 receipt SQL cho receipt graphs dùng chung.

**Visual:** `figures/verification_scope.svg`

**Source:** `ACTUAL_COMMON_POOL_DEVELOPMENT_RESULTS_CORRECTED.json`

## Slide 5. P2 tăng Recall@1 trên development

**Phụ đề:** P2 đạt 19/24, P0 và P1 đạt 16/24

**Visual:** `figures/ranking_recall_at_1.svg`

**Callout:** B2 đạt 9/24, thấp hơn B1 16/24. Kết quả bất lợi được giữ nguyên.

**Source:** common-pool corrected result

## Slide 6. Ranking chưa chứng minh final verification benefit

**Phụ đề:** B4, P0, P1 và P2 dùng full shared evidence và cùng đạt 24/24

| Method | Recall@1 | Exact verification |
|---|---:|---:|
| P0 | 16/24 | 24/24 |
| P1 | 16/24 | 24/24 |
| P2 | 19/24 | 24/24 |

**Callout:** Ranking order không thay đổi receipt execution trong thiết kế này.

**Source:** common-pool corrected result

## Slide 7. B3 và B4 có investigation scope khác nhau

**Phụ đề:** B3 đánh giá candidate đầu theo target-only, B4 dùng full shared evidence

| Method | Exact operator | Object identity |
|---|---:|---:|
| B3 | 16/24 | 13/21 |
| B4 | 24/24 | 21/21 |

**Callout:** Không quy toàn bộ chênh lệch cho protected constraints.

**Source:** common-pool corrected result và denominator correction

## Slide 8. N3 cô lập harmful repair

**Phụ đề:** Ba broker executions tạo chín matched policy rows

**Visual:** `figures/n3_harmful_controls.svg`

**Callout:** B3 chấp nhận 3/3 harmful repairs. B4 và P0 chấp nhận 0/3.

**Source:** `N3_INDEPENDENT_ACTUAL_CONTROL_COMPARISON.json`

## Slide 9. N4 partial và N6 không chạy

**N4**

- Initial abstention đúng 1/1.
- Authorized discriminator tách được 1/1.
- Probe set không exhaustive và chưa có human adjudication.

**N6**

- N6 v2 `NOT_RUN` do cohort/reference mismatch.
- Historical adaptive final causal verification bằng 0.
- N6 product OFF.

**Source:** N4 policy và N6 decision artefacts

## Slide 10. Demo local hoàn thành luồng chính

**Phụ đề:** Scan, candidate, P0 diagnosis, Impact query và evidence export

**Visual:** ảnh `PRODUCT_DEMO_BROWSER_ACCEPTANCE.png`

- Entrypoint `scripts/datasentinel_demo.py`.
- Loopback-only, synthetic PostgreSQL.
- API không nhận arbitrary SQL hoặc credential.

**Source:** `PRODUCT_DEMO_BROWSER_ACCEPTANCE.json`

## Slide 11. Reproducibility có giới hạn công khai

**Phụ đề:** Clean extraction 16/16 không thay thế full live PostgreSQL reproduction

- Bundle public nạp đúng frozen P1/P2 hashes.
- Recorded-only loopback surface khởi động được.
- Private reference scorer, labels và signing secrets bị loại.
- Technical và Reproducibility ZIP giữ raw-byte hashes riêng.

**Source:** `REPRODUCIBILITY_VERIFICATION_RECEIPT.json`

## Slide 12. Kết luận giữ phạm vi một phần

| Trạng thái | Kết luận |
|---|---|
| `MEASURED` | P2 ranking 19/24, N3 harmful controls 3/3 so với 0/3 |
| `PARTIAL` | N4, transfer qua hai exposed structures, ledger durability |
| `NOT_VERIFIED` | GSDR, superiority, final verification benefit, global novelty |
| `BLOCKED` | B-I, G3-H, human review, reviewer count 0 |

**Dòng kết:** `COMPETITION_CANDIDATE_PARTIAL_SCOPE`

**Source:** claim register và limitations
