# DataSentinel - Final SSIIC Dossier Freeze

Trạng thái phát hành: `COMPETITION_CANDIDATE_PARTIAL_SCOPE`

Ngày chốt nguồn: 2026-12-07

Checkpoint đầu vào: `3b632b12ecb5fcdc753be3c57127a0b2b15e3a21`

Đây là bộ nguồn cuối để chủ dự án dựng và kiểm tra Word/PowerPoint ở môi trường Office khác. Bộ hồ sơ chỉ tổng hợp bằng chứng đã có. Chương trình này không tạo benchmark, không retrain, không thay verifier, không chạy causal experiment, không retry pilot và không mở R4/confirmatory evaluation.

## Kết luận ngắn

- `MEASURED`: 73 strict-usable development groups, gồm 49 TRAIN và 24 VALIDATION, được bảo toàn.
- `MEASURED`: 24 actual broker receipt graphs phục vụ 120 shared-receipt verification policy cells. Ma trận 192 ô không phải 192 execution độc lập.
- `MEASURED`: P2 đạt Recall@1 19/24, P0 và P1 đạt 16/24. Kết quả này chỉ đo ranking trên development đã lộ.
- `MEASURED`: B3 target-only đánh giá candidate đầu đạt exact verification 16/24. B4/P0/P1/P2 dùng full shared evidence đạt 24/24. Khác biệt phạm vi điều tra ngăn việc quy toàn bộ chênh lệch cho protected constraints.
- `MEASURED`: lane N3 tách biệt có 3 broker executions và 9 policy rows dùng chung receipt graphs. B3 chấp nhận harmful repair 3/3, B4 và P0 chấp nhận 0/3.
- `PARTIAL`: N4 chỉ có bounded exposed controls. `NOT_RUN`: N6 v2. N6 tiếp tục tắt trong sản phẩm.
- `NOT_VERIFIED`: GSDR và superiority. `BLOCKED`: B-I, G3-H và human review, với reviewer count bằng 0.

## Thành phần

- `REPORT_FINAL_VI.md`: báo cáo khoa học tiếng Việt.
- `ABSTRACT_VI_EN.md`: tóm tắt Việt và Anh.
- `REFERENCES.md`: tài liệu tham khảo sinh từ `docs/research/sources.csv`.
- `DATA_CARD.md`, `MODEL_CARD.md`: phạm vi dữ liệu và model frozen.
- `tables/`: bảng kết quả CSV/JSON có mẫu số và classification.
- `figures/`: SVG nguồn cho kiến trúc, pipeline và biểu đồ.
- `PRESENTATION_FINAL.md`, `SPEAKER_NOTES.md`: nguồn dựng slide và lời thuyết trình.
- `VIDEO_DEMO_SCRIPT.md`, `DEMO_GUIDE.md`, `REHEARSAL_CHECKLIST.md`: demo cục bộ.
- `SCIENTIFIC_CLAIM_REGISTER.md`, `LIMITATIONS.md`: claim và giới hạn.
- `REVIEWER_STAGE1_AUDIT.md`: audit packet mù, không có phản hồi người thật.
- `OWNER_CHECKLIST.md`: các mục chỉ chủ dự án được xác nhận.
- `OFFICE_BUILD_HANDOFF.md`: hướng dẫn dựng DOCX/PPTX ngoài môi trường hiện tại.
- `EVIDENCE_INDEX.md`, `MANIFEST.json`, `SHA256SUMS.txt`: truy vết và checksum.

## Ranh giới gói phát hành

Competition Package chỉ chứa bộ nguồn hồ sơ, bảng, hình và demo guide. Technical evidence, Reproducibility ZIP và Reviewer Stage 1 ZIP được bàn giao riêng. Private reference store, causal labels, signing keys, reviewer mapping, private worlds và restricted data không thuộc gói công khai.

`MEASURED`: clean extraction 16/16 của Reproducibility ZIP chỉ chứng minh kiểm tra gói recorded-only, import/model hash và các check đã đăng ký. Nó không chứng minh full live PostgreSQL reproducibility hoặc full research reproducibility.

`PROJECT_DESIGN`: DOCX/PPTX phải được dựng từ các nguồn Markdown/SVG ở đây và kiểm tra trực quan trong Word/PowerPoint. Không có DOCX/PPTX giả lập trong checkpoint này.
