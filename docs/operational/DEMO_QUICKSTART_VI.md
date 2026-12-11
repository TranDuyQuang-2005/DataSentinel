# Demo DataSentinel — quickstart

## Chuẩn bị

1. Cài dependency theo `FINAL_QUICKSTART_VI.md`.
2. Chạy setup, app và worker.
3. Xác nhận `smoke` báo `PASS_IN_SCOPE`.
4. Ghi rõ: dữ liệu dùng trong demo là synthetic development fixture.

Demo A dùng normal browser workflow để tạo F03, chạy detection và RCA. Demo B dùng PostgreSQL F01 lifecycle fixture; mutation/correction do fixture admin bên ngoài DataSentinel thực hiện.

Sau demo, chạy `stop` và `datasentinel_enterprise.py stop`.
