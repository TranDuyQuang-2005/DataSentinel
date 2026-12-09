# DataSentinel Full-Scope Remediation v2

## Chạy demo local

Mở PowerShell tại repository. Broker và product phải ở hai terminal riêng.

Terminal 1:

```powershell
python -m mvp.remediation_v2_broker
```

Terminal 2 (không đặt `PGPASSWORD`, `DATABASE_URL`, `DSN` hoặc signing key):

```powershell
$env:DS_REMEDIATION_V2_BROKER_URL='http://127.0.0.1:18189'
$env:DS_REMEDIATION_V2_PORT='18089'
python -m mvp.remediation_v2_app
```

Mở `http://127.0.0.1:18089`. P0 là mặc định. P2 chỉ xếp hạng; N6 tắt. Demo chỉ dùng scenario synthetic đã đăng ký và không có arbitrary SQL endpoint.

## Kiểm tra

```powershell
python -m pytest -q
python research\remediation_v2_product_acceptance.py
```

Kết quả chốt: 388 pass, 32 skip; product acceptance P0/P2 đều có 11 PostgreSQL receipt hợp lệ. Không chạy lại pilot đã mở hoặc training đã khóa.

## Dừng

Nhấn `Ctrl+C` ở hai terminal. Không deploy hoặc push từ hướng dẫn này.

## Giới hạn

Local synthetic only; human reviewer 0; G3 overall và G5 tổng thể còn partial; confirmatory/R4 chưa được phê duyệt.
