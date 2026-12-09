# Pipeline Olist nghiên cứu cục bộ

`PROJECT_DESIGN` — cohort 120 order được chọn bằng thứ tự SHA-256 của `order_id`, không dùng outcome label. Bốn bảng orders/customers/items/payments được nạp vào PostgreSQL disposable; năm nhóm injected F01–F05 dùng contract về payment reconciliation, item/payment fan-out, delivered scope và state grain.

`MEASURED` — source hashes và cohort commitment nằm trong `REAL_DATA_PROFILE.json`. Đây là real-data-based controlled injection, không phải naturally occurring incident và không phải nghiệp vụ chính thức của Olist.
