# Hướng dẫn sản phẩm local — Independent Engine v1

> Cập nhật 06/12/2026: phần trạng thái cũ phía dưới được giữ để truy vết lịch sử.
> Trạng thái hiện hành là `LOCAL_R3_PASS_RANKING_ONLY`; browser E2E đạt 26/26.

`PROJECT_DESIGN` Sản phẩm này là local synthetic development demo, không phải
deployment. Chỉ chạy trên loopback và connector profile đã được server review.

## Khởi động

```powershell
python mvp\independent_engine_v1_server.py --host 127.0.0.1 --port 18085
```

Mở `http://127.0.0.1:18085`. Dừng bằng `Ctrl+C`; server sẽ drop đúng schema
synthetic engineering. Có thể kiểm tra dọn môi trường bằng:

```powershell
python scripts\verify_independent_engine_v1_cleanup.py
```

## Chức năng

- xem health, capability, connector đã đăng ký và exposed incident;
- chạy P0 trên incident ID đã đăng ký;
- xem candidate object/mechanism/operator path, trạng thái evidence và impact
  mapping công khai;
- replay cùng request ID theo idempotency store.

## Giới hạn an toàn

- không nhận DSN, credential, arbitrary SQL, reference/correct SQL, gold/private
  label hoặc signing key;
- P2 và N6 tắt;
- P0/BCRV là nguồn verdict;
- không có route tới production và không được bind host ngoài loopback;
- Gate B hiển thị `BLOCKED_INDEPENDENT_CUSTODIAN` dù software boundary rehearsal
  đã pass; Gate C/E vẫn blocked và không được đổi thành ready/pass.

`MEASURED` HTTP acceptance đã chạy ba incident đại diện với 12 PostgreSQL receipt,
0 source write, receipt graph hợp lệ và idempotent replay; arbitrary SQL/P2 bị từ
chối. Visual browser E2E chưa hoàn tất
(`BLOCKED_BROWSER_ACCESS_HOST_UNAVAILABLE`).

## Cập nhật session và gate hiện hành

`MEASURED` Client phải gọi `POST /api/session` với JSON rỗng trước khi gọi route thay
đổi trạng thái. Server trả `session_id`, token opaque và thời điểm hết hạn. Gửi hai
header `X-DataSentinel-Session` và `X-DataSentinel-Token`; không đưa token hoặc
`session_id` vào diagnosis payload. Token chỉ lưu digest ở server.

`MEASURED` `/api/health` xác minh commitment của `FINAL_GATE_DECISION.json` thay vì
hardcode. B-D hiện là `PASS_R3`; model gate là `PASS_RANKING_ONLY`. P2 vẫn chưa kích
hoạt trong product và không thể cấp verdict. P0/BCRV và broker giữ quyền verification;
N6 vẫn tắt.

`MEASURED` Browser E2E local đạt 26/26 với bốn ảnh kiểm chứng. API acceptance chạy
12 PostgreSQL receipt, source write bằng 0. CSP, no-sniff, frame denial, content-type,
origin, session binding và unauthenticated state-change rejection đều được kiểm tra.

`PARTIAL` Product vẫn chỉ nhận connector profile synthetic do server review. Live
source onboarding ngoài registry, automated reconciliation sau indeterminate boundary
call và distributed exactly-once chưa được thiết lập.
