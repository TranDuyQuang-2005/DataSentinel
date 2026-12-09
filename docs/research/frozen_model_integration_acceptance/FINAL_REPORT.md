# DataSentinel — Frozen Model Integration & Full-Scope Engine Acceptance

`MEASURED` Chương trình hữu hạn `20261206_frozen_model_integration_acceptance_01` đã tích hợp hai model frozen vào canonical runtime theo vai trò **ranking-only**. Không tạo benchmark chính mới, không fit/retrain/update model, không retry pilot, không mở B-P/marker/R4/confirmatory, không deploy và không push.

## Kết luận chính

- `MEASURED` Authority mới chỉ cho phép `MODEL_EVALUATION` và `PRODUCT_RANKING_ACTIVATION`; `MODEL_FIT`, `PRODUCT_VERDICT` và `PILOT_EXECUTION` bị từ chối. Store, issuer, revision, commit, decision, graph, evidence bundle và model hash được bind.
- `MEASURED` P1 SHA-256 `8c92deba157d423f6fbab2c7c3483a5b0ece535602b14fa7af6755a3017e626f`; P2 SHA-256 `de98bcd614ad387a47057d28d60db0c7a173c7d3a82b5f2ee79ad6fb9eef864b`.
- `MEASURED` Canonical runtime thực hiện 36 broker call và 135 SQL trên 12 exposed engineering controls. Mỗi P0/P1/P2 đúng final diagnosis 12/12, correct verification 8/8, false verification 0, unsupported verification 0 và receipt graph 12/12.
- `MEASURED` Sau correction N2, exact localization top-1 là P0 6/8, P1 6/8, P2 7/8; top-3 đều 8/8. Reference do dự án soạn, không phải independent expert label.
- `MEASURED` P1 không cải thiện P0 trên lane này; P2 cải thiện exact top-1 1 ca nhưng final diagnosis không đổi. Không có superiority/generalization claim.
- `BLOCKED` B-I và G3-H; reviewer count = 0. GSDR không được thiết lập trong chương trình này.

## N1–N6

### N1 — baseline và ablation

Business-aware score chỉ dùng public contract, relation semantics, registered SQL shape và candidate operator path; không dùng family frequency hay training prior. Technical P0 và business-aware cùng đạt exact top-1 6/8, top-3 8/8. `NO_GAIN` là kết quả bất lợi được giữ.

### N2 — exact operator/object localization

Raw evaluator ban đầu đưa ba clean/hard-negative control vào mẫu số causal localization. Correction append-only giữ raw artifact và đặt mẫu số đúng là tám positive identifiable control. P2 đạt 7/8; P0/P1 đạt 6/8. Reference là project-authored engineering reference, không phải đánh giá độc lập.

### N3 — recovery và protected KPI

Sáu F03 control chạy safe, no-op và harmful query trong repeatable-read snapshot. Safe target/protected constraints đạt 6/6; no-op false recovery = 0. Harmful control cố ý giữ target đúng nhưng phá protected KPI: 6/6. Không broker verdict nào được cấp cho harmful lane. Raw summary đã nhầm `valid` (document evaluable) với `all constraints passed`; correction append-only sửa đúng nghĩa.

### N4 — ambiguous-equivalent

Hai world có latent primary cause khác nhau nhưng observed/reference output tương đương được chạy qua canonical runtime; cả hai trả `SUPPORTED_NOT_UNIQUE`. Kết quả chỉ đạt control scope, không thiết lập universal equivalence hay human label.

### N5 — frozen ranking

P1/P2 dùng đúng 16 public pre-replay feature. Sai hash, authority hoặc feature schema đều fallback P0. Model không thể đặt verdict; P0/BCRV và trusted broker giữ verification authority.

### N6 — live adaptive probes

| Policy | Causal found | Positive denominator | SQL | Broker calls | False verification |
|---|---:|---:|---:|---:|---:|
| Fixed P0 | 6 | 8 | 23 | 12 | 0 |
| Cheapest static | 4 | 8 | 24 | 12 | 0 |
| Greedy P2 | 7 | 8 | 24 | 12 | 0 |
| Adaptive live | 8 | 8 | 49 | 20 | 0 |

Adaptive đạt 8/8 nhưng tốn nhiều SQL/broker call hơn greedy P2 7/8. Chi phí probe lặp ở bước adaptive được tính đầy đủ. N6 không fit policy và tiếp tục tắt trong sản phẩm.

## Sản phẩm canonical

- `MEASURED` Browser E2E đạt 18/18; ba screenshot được lưu và kiểm tra.
- `MEASURED` P2 UI gọi broker thật, receipt graph và same-transaction snapshot hợp lệ; source write = 0.
- `MEASURED` Hai profile server-reviewed (`EVENT_MULTISET`, `COMPOSITE_KEY`) được catalog validation trên PostgreSQL. Caller không gửi SQL/credential; profile tái dùng exposed rows và không tạo benchmark group mới. Đây chưa phải onboarding tùy ý/live source.
- `MEASURED` Completed-request crash reconciliation đạt 10/10: process bị kill, replacement process xác thực session/store và trả idempotent result không re-execute broker.
- `NOT_VERIFIED` Distributed exactly-once không được tuyên bố; pending-at-crash vẫn fail closed.
- `PARTIAL` Impact endpoint không suy verdict thành downstream/financial impact. Synthetic constraint recovery đã đo; external business impact chưa đo.

## Đã đo, proxy và chưa đo

| Phân loại | Nội dung |
|---|---|
| `MEASURED` | Authority, model hash/schema, canonical broker calls, receipts, exact localization correction, N3/N4/N6 controls, browser/security, local crash recovery |
| `PROJECT_DESIGN` / `PARTIAL` | Server-reviewed onboarding tái dùng exposed rows; potential report mappings; local single-host durability |
| `NOT_VERIFIED` / `BLOCKED` | Independent custody, human review, external/live-source generalization, GSDR, global superiority, external impact, distributed exactly-once, deployment |

## Artefact Office

PDF được tạo cục bộ và render/kiểm tra từng trang. DOCX/PPTX không được phát hành vì máy không có LibreOffice, Microsoft Office hoặc `@oai/artifact-tool` renderer để kiểm tra trực quan. Storyboard và video demo script được bàn giao; không dùng dịch vụ ngoài.

## Quyết định khoa học

Engine chấp nhận model frozen an toàn ở vai trò ranking-only trong exposed synthetic engineering scope. P2 có lợi ích định vị nhỏ trên tám positive controls nhưng không thay đổi final verification, còn adaptive N6 đổi chất lượng lấy chi phí cao hơn. Các kết quả này không đủ cho claim independent effectiveness hoặc superiority. Chương trình kết thúc sau checkpoint/ZIP; không tự mở chương trình tiếp theo.
