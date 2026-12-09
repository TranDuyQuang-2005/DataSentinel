# DataSentinel PROJECT_SPEC v1.1

Trạng thái: `ACTIVE_SPECIFICATION`  
Ngày áp dụng: 2026-12-03  
Nguồn chuẩn đã đọc đầy đủ: `C:\Users\Lenovo\Downloads\DataSentinel_Codex_Master_Prompt_v1.1.md`  
SHA-256 nguồn chuẩn: `6E54788F6AA3660E0230F96404BFA5788963DAE306DD723931B70E32B48BEF12`

File này là liên kết phiên bản và bản tóm lược điều hành; nội dung đầy đủ của nguồn chuẩn có hiệu lực. Nó thay thế v1.0 đối với N5, N6, DS-RCA, chống rò rỉ và gate model. Không phần v1.0 nào đã được kiểm chứng được phép làm lại hoặc xóa nếu vẫn tương thích.

## Phạm vi bị khóa

- Core: BCRV N1–N4, pipeline phân tích SQL/PostgreSQL cho Order-to-Cash, KPI vận hành liên quan order (không phải doanh thu kế toán).
- N5: supervised learning-to-rank candidate nguyên nhân theo incident, logistic baseline và LightGBM `LGBMRanker`; verifier BCRV độc lập là thẩm quyền quyết định.
- N6: lựa chọn probe/replay thích ứng theo ngân sách, chỉ làm sau core ổn định và quyết định N5 đã được ghi.
- DS-RCA là benchmark được đề xuất, hiện chưa phải dataset đã thu thập.

## Các ràng buộc bắt buộc v1.1

1. Kiểm tra readiness R0–R4 riêng theo từng nguồn và DS-RCA.
2. Không fit trước `G-ML-DATA` (R3 có bằng chứng); R4 mới hỗ trợ claim xác nhận.
3. Không dùng ML trong sản phẩm chính trước `G-ML-MODEL PASS`; luôn giữ P0 deterministic fallback.
4. Feature N5 chỉ dùng evidence pre-replay cùng ngân sách; cấm ID/fingerprint/gold/post-replay/clean-reference leakage.
5. Split theo incident và cụm phụ thuộc cấp cao; final test labels bị khóa và việc truy cập phải được ghi.
6. So sánh P0/P1/P2 trên candidate pool, evidence và ngân sách bằng nhau; báo cáo candidate miss trong mẫu số vô điều kiện.
7. N6 so sánh fixed/lowest-cost/greedy dưới ngân sách bằng nhau; không coi score ranker là xác suất.
8. Bảo toàn kết quả âm, lỗi, timeout, rejected cases và giới hạn; không tự khẳng định tính mới/ưu thế.

## Nguồn và dữ liệu ưu tiên

Xác minh nguồn gốc, giấy phép và khả năng dùng Olist, DataTrace, Jaffle Shop, OTEB và BPI Challenge 2019 trước acquisition. Không tải hoặc phân phối khi quyền chưa rõ. Lane tổng hợp cục bộ được phép phát triển độc lập.

## Artefact và gate

Các artefact, phase và tiêu chí chi tiết được theo dõi trong `docs/roadmap.md`, `docs/STATUS.md`, `docs/research/dataset_readiness.md`, `docs/research/ml_protocol.md` và `docs/research/novelty_matrix.md`. Nếu có khác biệt, nguồn chuẩn có SHA-256 ở trên là tài liệu quyết định.
