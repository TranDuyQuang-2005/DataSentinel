# Demo A — kiểm tra thủ công

1. Mở Tổng quan và nói rõ đây là dữ liệu minh họa.
2. Mở Nguồn dữ liệu, đăng ký DuckDB đã được cấp quyền và xem catalog.
3. Mở Chỉ số & quy tắc; chọn `sales`, `sale_lines`, `cash_entries`, khóa `sale_id`, khóa riêng `line_id`/`cash_id`, chỉ số và điều kiện bảo toàn.
4. Kích hoạt lịch với fixed reference của fixture.
5. Chạy **Kiểm tra sai lệch**, xem 250 đối chiếu và 450 quan sát.
6. Chạy **Kiểm tra và điều tra**.
7. Mở sự cố và báo cáo; xem hai join operator được tô theo exact identity.
8. Xem bảng/biểu đồ 250 — 450 — 250 và sai lệch còn lại 0.
9. Nhấn mạnh can thiệp thử không sửa dữ liệu nguồn và verdict sản phẩm không phải independent scientific ground truth.
