# Audit Reviewer Stage 1

## Packet được chọn

`MEASURED` Bộ `runs/20261204_batch12/stage1_blind/` có:

- 28 exposed synthetic development cases.
- 112 observation receipts.
- Hướng dẫn tiếng Việt.
- Blank CSV response form.
- Frozen manifest với raw-byte hashes.
- `contains_engine_outcome=false`.
- `contains_patch_or_replay=false`.
- `contains_private_labels=false`.
- reviewer count bằng 0.

Packet này là bộ actual sanitized reviewer cases đã tồn tại. Nó không phải independent benchmark, R3 test hoặc sealed pilot.

## Packet bị loại

`BLOCKED_FOR_BLIND_STAGE1` Bộ `docs/research/reviewer_packets/independent_engine_v1_stage1/packet.json` không vào gói cuối. Dù không chứa verdict/ranking/patch/private mapping, identifier và table name có các chuỗi F01-F05, `duplicate`, `missing`, `grain` và `bridge`, có thể gợi family hoặc mechanism cho reviewer.

Không sửa historical packet. Final Reviewer ZIP chỉ dùng raw bytes của Batch 12 Stage 1 packet và audit note này.

## Trạng thái gate

`BLOCKED` Không có response form do người thật nộp. Không có independence/COI attestation hoặc custodian evidence. B-I và G3-H tiếp tục blocked. AI không điền form và không tự xác nhận review.

## Hướng dẫn phát hành

1. Gửi Reviewer ZIP tách khỏi Competition và Technical ZIP.
2. Reviewer chỉ đọc public evidence, hướng dẫn và blank form.
3. Reviewer tự khai identity/COI theo mức đồng ý và giữ UNKNOWN khi evidence thiếu.
4. Khóa SHA-256 form trả về trước mọi Stage 2/adjudication.
5. Không sửa form để đạt kết quả thuận lợi.
