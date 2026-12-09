# Tái lập DataSentinel — gói final validity

Trạng thái: `PROJECT_DESIGN` cho quy trình; chỉ receipt của lần chạy cụ thể mới là `MEASURED`.

Gói này chứa đúng raw bytes của authority store, hai model P1/P2 và 11 public evidence paths đã được authority khóa. Bảy Git blob dùng LF khác trusted worktree bytes dùng CRLF được giữ trong `adverse_git_archive_blobs/`; chúng là adverse provenance, không phải evidence có hiệu lực.

## Phạm vi

- Kiểm tra hash manifest và trusted model action authorization.
- Nạp đúng P1 Logistic Regression và P2 LightGBM Ranker; P0 vẫn là thứ tự mặc định.
- Chạy một broker smoke trên PostgreSQL cục bộ, read-only/repeatable-read, không source write.
- Không train/update model, không mở pilot/R4/confirmatory, không deploy và không tạo human review.

## Thiết lập sạch

1. Giải nén ZIP vào thư mục mới. Không chạy trực tiếp từ working tree cũ.
2. Dùng Python 3.10 và cài `requirements-final-reproducibility.lock` vào virtual environment mới.
3. Tạo một mật khẩu cục bộ ngẫu nhiên, lưu vào file ngoài Git, ví dụ `.local-secret/postgres_password.txt`. Không thêm file này vào ZIP.
4. Đặt biến `DS_REPRO_DB_PASSWORD` bằng cùng giá trị, rồi chạy. Compose chỉ publish PostgreSQL trên loopback:

   `docker compose -f deploy/final_reproducibility/compose.reproducibility.yml up -d`

5. Đặt `DS_FULL_SCOPE_DB_PORT=55433` và `DS_FULL_SCOPE_DB_PASSWORD_FILE` trỏ tới file mật khẩu.
6. Chạy:

   `python scripts/verify_final_reproducibility_bundle.py --manifest REPRODUCIBILITY_PAYLOAD_MANIFEST.json --output clean_setup_receipt.json`

7. Sau khi lưu receipt, dừng container bằng `docker compose ... down -v`. Đây chỉ xóa volume của project compose vừa tạo.

PASS chỉ có nghĩa gói tự nhất quán và smoke kỹ thuật chạy được trong môi trường này. Nó không chứng minh independent custody, human review, GSDR, superiority hay production readiness.
