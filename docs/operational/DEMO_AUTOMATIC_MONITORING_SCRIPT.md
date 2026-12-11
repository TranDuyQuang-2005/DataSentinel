# Demo B — giám sát tự động

1. Khởi động app và worker; tạo policy F01 cadence hữu hạn.
2. Đóng browser ít nhất một scheduled slot. Worker phải tạo actual query/job.
3. Fixture admin bên ngoài DataSentinel tạo duplicate row trong PostgreSQL disposable.
4. Mở lại browser, xem notification, incident, repeated occurrence và RCA nếu eligible.
5. Fixture admin xóa duplicate row. Đây là công cụ chuẩn bị dữ liệu minh họa, không phải chức năng sửa source của DataSentinel.
6. Chọn **Kiểm tra lại**. Fresh valid query phải chuyển incident sang `Đã xác nhận hết sai lệch`.
7. Nếu reference thiếu/hết hạn, source unavailable hoặc discrepancy còn tồn tại, trình bày đúng trạng thái chưa đóng.

Workflow acceptance tự động tương ứng: `python scripts/phase09b_clean_workflow.py`; chỉ dùng với disposable fixture được tạo bởi setup.
