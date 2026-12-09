# Checklist rehearsal cho chủ dự án

## Trước buổi trình bày

- [ ] Máy chạy local PostgreSQL và đủ dung lượng.
- [ ] `python scripts/datasentinel_demo.py setup` thành công.
- [ ] `start`, `status`, `smoke`, `stop` đều chạy trên port đã chọn.
- [ ] Browser mở loopback, không dùng public tunnel.
- [ ] N6 hiển thị OFF.
- [ ] Không có secret, credential, private reference path hoặc reviewer mapping trên màn hình.
- [ ] Slide số liệu dùng 24 broker graphs và 120 shared-receipt cells, không gọi 192 executions.
- [ ] Nêu B2 9/24 và historical N6 adverse result.
- [ ] Nêu P2 19/24 chỉ là ranking.
- [ ] Nêu B-I/G3-H blocked và reviewer count 0.

## Sau rehearsal

- [ ] Chạy `stop`.
- [ ] Xóa file export tạm có thể chứa local path.
- [ ] Giữ log local ngoài submission package.
- [ ] Ghi lại phiên bản Python/PostgreSQL và commit đã dùng.
- [ ] Nếu demo khác evidence đã đo, không sửa claim. Dùng recorded screenshot và công bố lỗi demo.
