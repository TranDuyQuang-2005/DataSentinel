# DataSentinel — hướng dẫn cài đặt và khởi chạy

Trạng thái nội dung: `PROJECT_DESIGN`, được đối chiếu bằng clean acceptance của exact archive sau đóng gói.

## Môi trường hỗ trợ đã khai báo

- Windows và PowerShell.
- Python 3.10.
- Docker Engine; lần đầu có thể cần tải image `postgres:16-alpine`.
- Kết nối package index hoặc cache dependency để cài file lock.
- Chromium của Playwright chỉ cần cho browser acceptance hoặc rehearsal tự động.

Không gọi quy trình cài lần đầu là hoàn toàn offline.

## Cài dependency

Giải nén archive vào thư mục mới, mở PowerShell tại thư mục chứa `README.md`, rồi chạy:

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install --disable-pip-version-check -r requirements-final-rc-runtime.lock
.venv\Scripts\python.exe -m playwright install chromium
```

## Khởi tạo và chạy

```powershell
.venv\Scripts\python.exe scripts\datasentinel_monitor.py setup
.venv\Scripts\python.exe scripts\datasentinel_monitor.py start
.venv\Scripts\python.exe scripts\datasentinel_monitor.py start-worker --interval 1
.venv\Scripts\python.exe scripts\datasentinel_monitor.py status
.venv\Scripts\python.exe scripts\datasentinel_monitor.py smoke
```

Mở `http://127.0.0.1:18109`. Ứng dụng chỉ bind loopback. App và worker là hai process riêng; worker vẫn thực thi lịch khi browser đóng.

## Dừng

```powershell
.venv\Scripts\python.exe scripts\datasentinel_monitor.py stop
.venv\Scripts\python.exe scripts\datasentinel_enterprise.py stop
```

Lệnh thứ hai chỉ dừng container PostgreSQL disposable do demo tạo. Không dùng các lệnh này cho dịch vụ ngoài phạm vi DataSentinel.

## Kiểm tra nhanh khi có lỗi

1. `status` phải báo app và worker `RUNNING`.
2. Docker Engine phải hoạt động và cổng `18109`, `55439` chưa bị chiếm.
3. Nếu thiếu package hoặc Chromium, cài lại từ file lock và lệnh Playwright phía trên.
4. Không đưa password/DSN vào browser; PostgreSQL enrollment cần credential reference đã được người triển khai cấp quyền.
