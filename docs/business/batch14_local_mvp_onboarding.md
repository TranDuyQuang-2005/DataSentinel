# Onboarding MVP cục bộ Batch 14 continuation

`PROJECT_DESIGN`: MVP dùng lại UI giàu evidence của Batch 13 nhưng chạy danh mục 48 ca Batch 14 v2 qua broker và PostgreSQL cục bộ. UI không có DSN/password, không nhận arbitrary SQL và mỗi lần bấm chẩn đoán phải mở một phiên broker mới.

## Khởi động trên Windows PowerShell

```powershell
docker compose -f compose.batch14.yaml -f compose.batch14-mvp.yaml up --build -d
python scripts\batch14_mvp_client.py --base http://127.0.0.1:18084 list
python scripts\batch14_mvp_client.py --base http://127.0.0.1:18084 diagnose --incident INC-B14-...
```

Mở `http://127.0.0.1:18084`. Chọn incident rồi bấm **Chẩn đoán bằng phiên mới**. Kết quả hiển thị metric kèm unit, declared/resolved lineage, candidate, reference theo cohort, expected/observed inventory ở mức key/cohort/multiplicity, safe/harmful/no-op, uncertainty và receipt. Nút export trả evidence JSON bền vững mới nhất cho incident.

## Mẫu schema công khai mới

`SOURCE_VERIFIED`: cấu hình [batch14_o2c_f03_public.json](../../mvp/onboarding/batch14_o2c_f03_public.json) là synthetic fixture công khai nằm trong repository, không phải asset ẩn của benchmark. Nó mô tả namespace `demo_o2c_public`, contract ba relation, fixture nhỏ, direct-join F03, clean control và ví dụ grammar unsupported. Không có verdict, nhãn nguyên nhân hoặc expected replay.

Để đưa một schema khác vào broker, tạo namespace/snapshot mới, bind role chỉ đọc và plan/template đã đăng ký, rồi tạo incident public riêng. Không thêm trực tiếp vào frozen Batch 14 registry. Ca ngoài exact F03 phải abstain.

## Clean, unsupported và timeout

- Clean chỉ được hiển thị khi lần chạy thật trả `NO_OBSERVED_DISCREPANCY_IN_SCOPE`; SQL control không tự chứng minh dữ liệu upstream đầy đủ.
- Unsupported grammar hoặc unresolved lineage phải abstain/fail closed; ví dụ công khai dùng `LIMIT 1`.
- Timeout/network failure được UI báo lỗi. Không được biến timeout, receipt thiếu hoặc broker unavailable thành clean/verified.

## Phạm vi

`NOT_VERIFIED`: chưa có browser E2E/screenshot mới nếu không có browser và stack Docker khả dụng trong phiên kiểm thử. API smoke hoặc DOM contract test không được báo là browser E2E.

`PROJECT_DESIGN`: đây là local exposed synthetic development MVP. SQL repair được kiểm chứng không đồng nghĩa unique upstream cause. Human review vẫn pending; không deploy và không làm G5/G3 overall PASS chỉ từ demo.
