# Hướng dẫn vận hành cục bộ

## Process và state

- App: `python scripts/datasentinel_monitor.py start`.
- Worker: `python scripts/datasentinel_monitor.py start-worker --interval 1`.
- URL: `http://127.0.0.1:18109`.
- State mặc định: `.state/datasentinel_phase09c` trong extraction; có thể đặt `DATASENTINEL_STATE_ROOT` trước khi khởi động cả app và worker.
- PostgreSQL demo: container `datasentinel-phase09a-db`, loopback port `55439`.

## Kiểm tra vận hành

```powershell
python scripts/datasentinel_monitor.py status
python scripts/datasentinel_monitor.py smoke
```

Không chạy hai worker trên cùng state. Không xóa runtime file để “hủy” một job đang chạy. Trước recheck deterministic, tạm dừng policy và chờ job đang chạy kết thúc.

## An toàn

- Không expose loopback ra Internet.
- Không dùng source credential có quyền ghi.
- Không đưa secret, private labels hoặc reviewer mapping vào archive/log/export.
- `UNKNOWN` và thiếu reference không phải PASS.
- Backup state không chứa credential/source rows; restore giữ policy paused và cần revalidation.

## Dừng và khôi phục

```powershell
python scripts/datasentinel_monitor.py stop
python scripts/datasentinel_enterprise.py stop
```

Nếu process stale, kiểm tra PID/log và reconcile job; không đổi job không rõ kết quả thành `SUCCEEDED`. Không dừng service ngoài DataSentinel.
