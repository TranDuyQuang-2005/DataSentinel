# Hướng dẫn sử dụng DataSentinel

Tài liệu này là lối vào công khai cho hướng dẫn vận hành tiếng Việt của Runnable RC v2.1. Phạm vi là candidate cục bộ, không phải triển khai production.

1. Cài dependency theo [QUICKSTART.md](QUICKSTART.md).
2. Chạy `setup`, `start` và `start-worker`.
3. Mở `http://127.0.0.1:18109`.
4. Đăng ký nguồn được cấp quyền, khai báo metric/contract, chạy kiểm tra thủ công hoặc lịch monitoring.
5. Xem incident, evidence và recheck trong UI.
6. Dừng app bằng `scripts\datasentinel_monitor.py stop`.

Hướng dẫn chi tiết hiện có tại [FINAL_USER_GUIDE_VI.md](operational/FINAL_USER_GUIDE_VI.md) và [FINAL_OPERATOR_GUIDE.md](operational/FINAL_OPERATOR_GUIDE.md).
