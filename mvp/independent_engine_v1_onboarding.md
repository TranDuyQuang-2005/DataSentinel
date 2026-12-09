# Hướng dẫn DataSentinel RCA Engine v1 cục bộ

> Cập nhật 06/12/2026: client phải tạo session bằng `POST /api/session` và dùng
> `X-DataSentinel-Session` cùng `X-DataSentinel-Token` cho `/api/register`,
> `/api/diagnose` và evidence theo session. Trạng thái hiện hành lấy từ commitment
> R3, không lấy từ chuỗi hardcode.

`PROJECT_DESIGN` — Hướng dẫn này áp dụng cho sản phẩm synthetic engineering cục bộ. Nó không phải benchmark độc lập, sealed pilot hay triển khai production.

1. Mở `/api/health` và đọc đúng trạng thái gate. Gate chưa đạt không được diễn giải thành `PASS`.
2. Chỉ đăng ký profile `IE1-ENGINEERING` do server cung cấp. Không nhập DSN, credential hoặc SQL tùy ý.
3. Chọn incident từ `/api/incidents`, sau đó chạy `P0`. P2 và N6 vẫn tắt.
4. Đọc verdict cùng reason, receipt count và receipt-graph status. Receipt ID, chữ ký hoặc ranking riêng lẻ không phải causal proof.
5. Report mapping trong Impact Analysis chỉ là `PROJECT_DESIGN`. Downstream effect là `NOT_VERIFIED` cho tới khi có lineage do report owner xác nhận, receipt before/after trong sandbox được phép và protected-metric checks.

## Human review

`MEASURED` — Stage 1 hiện có packet bằng chứng công khai và phiếu trống; reviewer count vẫn là 0. Hệ thống không được điền hoặc xác nhận thay người thật.

## Browser E2E

`BLOCKED` — Server loopback đã sẵn sàng tại `http://127.0.0.1:18085`, nhưng lần
đo này Computer Use không có native pipe và browser access host nên không tạo được
tab. HTTP/PostgreSQL acceptance đã PASS nhưng không được gọi là visual E2E.

## Kết quả hiện hành

`MEASURED` Dòng Browser E2E lịch sử phía trên đã được supersede. Local Playwright
Chromium đạt 26/26, gồm verified flow, abstention, stale-state protection,
idempotent replay, negative access và mobile layout. B-D là `PASS_R3` và
G-ML-MODEL là `PASS_RANKING_ONLY`; P2/N6 vẫn tắt trong sản phẩm. B-I và G3-H giữ
`BLOCKED`, reviewer count bằng 0.
