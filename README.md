# DataSentinel

DataSentinel hỗ trợ phát hiện sai lệch dữ liệu, định vị ứng viên nguyên nhân và kiểm chứng bằng PostgreSQL sandbox cùng bằng chứng có provenance. Repository tuân theo `PROJECT_SPEC.md` v1.1.

Trạng thái hiện tại: Batch 07 đã có đường chạy development dùng dữ liệu quan hệ và PostgreSQL thật cho O2C/Fulfillment. DS-RCA v2 vẫn chỉ ở R2 development canary; G3 còn partial, G4/ML đóng, không có model và không có tuyên bố ưu thế.

## Chạy kiểm tra

Cài dependency review lane:

```powershell
python -m pip install -r requirements-batch07.lock
python -m pytest -q
```

Chạy PostgreSQL development lane với `.env` cục bộ đã được Batch 02 cấu hình:

```powershell
docker compose -f compose.yaml -f compose.batch07.yaml build batch07-runtime batch07-evaluator
docker compose -f compose.yaml -f compose.batch07.yaml run --rm batch07-evaluator
docker compose -f compose.yaml -f compose.batch07.yaml run --rm batch07-runtime
docker compose -f compose.yaml -f compose.batch07.yaml run --rm --entrypoint python batch07-runtime -m pytest -q tests/test_batch07_execution.py
```

Sandbox role không có quyền tạo schema. Hai mươi schema `b07_case_0001`–`b07_case_0020` phải được provision trước bằng admin lane cục bộ. Không commit `.env`, private labels, raw data hay database volume.

Bắt đầu review tại `docs/handover/REVIEW_INDEX.md`; trạng thái/gate chuẩn ở `docs/STATUS.md`; báo cáo Batch 07 ở `docs/research/batch07_report.md`.


## Batch 08 oracle-free lane

Trạng thái mới nhất: 08A đạt `PASS_SUPPORTED_SUBSET`; 08B và overall G3 vẫn partial. Không có model/N6/superiority claim.

Batch 08 tự provision schema test, không cần tạo tay:

```powershell
docker compose -f compose.yaml -f compose.batch08.yaml up -d sandbox-db
docker compose -f compose.yaml -f compose.batch08.yaml build batch08-provision batch08-broker batch08-runtime batch08-security-audit
docker compose -f compose.yaml -f compose.batch08.yaml run --rm batch08-provision
docker compose -f compose.yaml -f compose.batch08.yaml up -d batch08-broker
python -m pytest -q tests\test_batch08_policy.py tests\test_batch08_patch.py
docker compose -f compose.yaml -f compose.batch08.yaml run --rm --entrypoint python batch08-runtime -m pytest -q -p no:cacheprovider tests/test_batch08_integration.py
docker compose -f compose.yaml -f compose.batch08.yaml run --rm batch08-security-audit
docker compose -f compose.yaml -f compose.batch08.yaml run --rm batch08-runtime
```

Trước khi chạy, tạo secret random local tại `.secrets/batch08_diagnose_password.txt`; thư mục này bị Git và Docker build context ignore. Xem `docs/research/batch08_reproduction.md`.

## Batch 10 local MVP

The development-only MVP uses the real v4 broker and PostgreSQL execution boundary. See `docs/research/batch10_mvp_guide.md`. It is not a deployment, holdout result, or G5 pass.
