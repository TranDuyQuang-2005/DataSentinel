# DataSentinel — hướng dẫn bản Live Reproducibility độc lập

Trạng thái: `PROJECT_DESIGN` cho hướng dẫn; kết quả cài đặt và browser acceptance được ghi trong run tương ứng.

## Phạm vi

- Sản phẩm chạy cục bộ trên PostgreSQL sandbox được chủ dự án cấp quyền.
- P0/BCRV và broker là nơi duy nhất cấp verdict xác minh.
- P1/P2 chỉ xếp hạng; model đóng băng được kiểm tra hash trước khi dùng.
- N4 chỉ hiển thị capability đã đo: F01 duplicate + F02 missing trên cùng object với complete key inventory. Cause-set mode chưa kích hoạt trong workflow live single-cause.
- N6 luôn `OFF`.
- Không có public SQL endpoint, credential endpoint, deploy hoặc external service.

## Yêu cầu

- Windows x64, Python 3.10 và PostgreSQL sandbox cục bộ theo cấu hình đã được phê duyệt.
- File mật khẩu evaluator nằm ngoài ZIP. Trỏ `DS_FULL_SCOPE_DB_PASSWORD_FILE` tới file này.
- Giải nén ZIP vào thư mục mới; không chạy từ repository gốc.

## Cài offline

```powershell
py -3.10 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --no-index --find-links wheelhouse -r requirements-final-reproducibility.lock
```

## Vòng đời demo

```powershell
.\.venv\Scripts\python.exe scripts\datasentinel_demo.py setup
.\.venv\Scripts\python.exe scripts\datasentinel_demo.py start --host 127.0.0.1 --port 18097
.\.venv\Scripts\python.exe scripts\datasentinel_demo.py status
.\.venv\Scripts\python.exe scripts\datasentinel_demo.py smoke --host 127.0.0.1 --port 18097 --output .state\smoke.json
.\.venv\Scripts\python.exe scripts\datasentinel_demo.py stop
```

`smoke` cần Playwright để điều khiển browser và không phải dependency runtime của server. Nếu môi trường QA không có Playwright, có thể chạy setup/start/status/stop và thực hiện browser checklist thủ công; không được ghi browser `PASS` khi chưa chạy browser thật.

## Troubleshooting

- `DS_FULL_SCOPE_DB_PASSWORD_FILE_*`: kiểm tra biến môi trường trỏ tới credential sandbox, không sao chép credential vào ZIP.
- `DEMO_SETUP_REQUIRED`: chạy `setup` trước `start`.
- `LOOPBACK_ONLY`: chỉ dùng `127.0.0.1` hoặc `localhost`.
- `MODEL_ACTION_NOT_AUTHORIZED`: kiểm tra model binaries và authorization metadata chưa bị thay đổi.
- `STALE_REFERENCE` hoặc `NOT_VERIFIED`: không sửa TTL hoặc bypass evidence gate; provision lại fixture development nếu workflow cho phép.
- Sau lỗi, chạy `stop`; nếu trạng thái còn `STALE`, kiểm tra process cục bộ rồi chạy cleanup được ghi trong owner checklist.

## Rehearsal checklist cho chủ dự án

1. Xác nhận ZIP SHA-256 theo external manifest.
2. Giải nén vào thư mục trống và kiểm tra không có secret/private reference.
3. Tạo venv và cài offline từ wheelhouse.
4. Cấp credential PostgreSQL sandbox bằng biến môi trường.
5. Chạy setup/start/status.
6. Chạy cả Service composite và Invoice events trên browser.
7. Kiểm tra P0 authority, P1/P2 ranking-only, N6 OFF và capability N4 PARTIAL.
8. Kiểm tra Impact Analysis phân biệt affected/partial/unaffected/unresolved/not measured/not verified.
9. Export evidence, thử idempotent replay và xác nhận arbitrary SQL bị từ chối.
10. Chạy stop và xác minh cleanup.
