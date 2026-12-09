# B-T actual isolated pipeline

`PROJECT_DESIGN` Lane này chạy đúng một ca engineering đã lộ qua bốn role Docker
tách biệt và PostgreSQL sandbox thật. Nó không tạo benchmark, nhãn R3, model hoặc
pilot mới.

- authoring/reference provision ca đã đăng ký và giữ private reference;
- runtime chỉ đọc public incident, không có DB route/credential, reference SQL,
  private label hoặc evaluator code;
- broker giữ DB/signing credential và phát hành PostgreSQL receipts;
- evaluator chỉ mở private reference sau khi prediction commitment đã tồn tại và
  được kiểm tra.

Chạy cục bộ:

```powershell
python -B scripts/run_independent_engine_v1_bt_actual_pipeline.py
python -B -m pytest -p no:cacheprovider -q tests/test_independent_engine_bt_actual_pipeline.py
```

Kết quả `PASS_ACTUAL_PIPELINE` chỉ mở quyền bắt đầu B-D theo amendment. Nó không
thay B-I, không tạo independent custodian/human reviewer và không hồi tố Gate B cũ.
