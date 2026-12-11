# Hướng dẫn sử dụng DataSentinel

## 1. Bắt đầu

Sau khi app và worker đã chạy, mở `http://127.0.0.1:18109`. Trang Tổng quan cho biết số nguồn, lịch kiểm tra, sự cố và trạng thái worker. Nhãn “Dữ liệu minh họa” xuất hiện khi dùng fixture synthetic.

## 2. Kết nối nguồn dữ liệu

Mở **Nguồn dữ liệu**, chọn DuckDB, PostgreSQL hoặc Parquet, nhập tên nguồn và phạm vi bảng được phép. Người triển khai phải chuẩn bị quyền chỉ đọc và credential reference trước. Không nhập password vào giao diện.

## 3. Tạo chỉ số và quy tắc

Mở **Chỉ số & quy tắc**. Chọn bảng chính, khóa nghiệp vụ, bảng liên quan, quan hệ, chỉ số, điều kiện cần bảo toàn và nguồn đối chiếu. Cấu hình đủ business keys/cardinality cho F03 mới đủ điều kiện điều tra; cấu hình khác có thể chỉ hỗ trợ phát hiện sai lệch.

## 4. Kiểm tra thủ công

Mở **Kiểm tra dữ liệu**, chọn lịch/quy tắc và chọn “Kiểm tra sai lệch” hoặc “Kiểm tra và điều tra”. Chế độ thứ hai chỉ chạy khi cấu hình đủ điều kiện; người dùng không nhập nhãn nguyên nhân hay chọn thuật toán.

## 5. Giám sát tự động

Mở **Giám sát tự động**, chọn chỉ số, nguồn đối chiếu, cadence và ngưỡng. Worker thực thi lịch kể cả khi đóng browser. Nút “Kiểm tra ngay” tạo job thật; không phải frontend timer.

## 6. Thông báo và sự cố

Thông báo trong ứng dụng được tạo khi có sai lệch, điều tra hoặc resolution. Mở **Sự cố** để xem mức độ, số lần lặp, trạng thái xử lý và bằng chứng. External email/Teams/Slack chưa được nghiệm thu.

## 7. Nguyên nhân và bằng chứng

Trang **Báo cáo** hiển thị đối chiếu, quan sát, chênh lệch, giá trị sau can thiệp thử và sai lệch còn lại theo từng group/metric. Đồ thị chỉ tô các operator identity mà evidence đánh dấu. Can thiệp thử không sửa source và không đồng nghĩa sự cố ngoài đời đã được xử lý.

## 8. Kiểm tra lại sau xử lý

Sau khi người phụ trách sửa source bằng quy trình bên ngoài DataSentinel, chọn **Kiểm tra lại**. Sự cố chỉ chuyển `Đã xác nhận hết sai lệch` khi fresh query thành công, reference còn hiệu lực và comparison `MATCH`/`WITHIN_TOLERANCE`. Nếu job đang bận, recheck được bind với đúng incident và chờ worker.

## 9. Xuất báo cáo

Nút **Xuất báo cáo** tải bản JSON đã loại credential, signing key, private label, hidden gold và raw restricted data. Advanced diagnostics chỉ dùng khi cần điều tra kỹ thuật.

## 10. Lỗi thường gặp

- **Dịch vụ giám sát đang dừng:** khởi động worker.
- **Nguồn đối chiếu thiếu/hết hạn:** bổ sung hoặc gia hạn bằng authority hợp lệ; sự cố không tự đóng.
- **Chưa đủ bằng chứng:** giữ nguyên trạng thái; không coi là thành công.
- **Dynamic reference:** detection được hỗ trợ bằng same-session execution; causal RCA vẫn fail closed nếu broker chưa dùng cùng atomic snapshot.
- **Nguồn không truy cập được:** kiểm tra Docker, quyền chỉ đọc và credential reference; không đưa secret vào UI.
