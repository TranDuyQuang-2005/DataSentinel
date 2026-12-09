# Demo guide

Entrypoint chính thức: `python scripts/datasentinel_demo.py`.

## Lệnh

```text
python scripts/datasentinel_demo.py setup
python scripts/datasentinel_demo.py start --port 18092
python scripts/datasentinel_demo.py status
python scripts/datasentinel_demo.py smoke --port 18092
python scripts/datasentinel_demo.py stop
```

Mở `http://127.0.0.1:18092`, chọn Service composite và chạy luồng live.

## Trình tự kiểm tra

1. Status xác nhận server bind loopback.
2. Scan trả trạng thái KPI/contract.
3. Candidate list không chứa hidden gold.
4. P0 diagnosis tạo receipt graph và verdict.
5. Impact dùng report query riêng.
6. Export không chứa private reference, key hoặc credential.
7. UI hiển thị N6 OFF.

## Troubleshooting

- `DEMO_SETUP_REQUIRED`: chạy `setup`.
- `DEMO_SERVER_EXITED_EARLY`: đọc `.state/datasentinel_demo_v1/server.log` tại máy local. Không đưa file state vào package.
- Port bận: dùng port loopback khác, ví dụ `18093`.
- PostgreSQL chưa sẵn sàng: kiểm tra service local và biến `DS_FULL_SCOPE_DB_*`. Không chụp hoặc xuất giá trị credential.
- Server cũ còn chạy: chạy `stop`, kiểm tra `status`, rồi `start`.
- Smoke thất bại sau crash: chạy `stop` và `setup` để tạo lại schema/role demo định danh sẵn.

## Phân loại reproducibility

Live demo local cần PostgreSQL và local credentials tách biệt. Public Reproducibility ZIP chỉ recorded-only. Clean extraction 16/16 không thay thế live PostgreSQL setup hoặc private-reference research scoring.
