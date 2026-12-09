# Báo cáo cuối — Scientific Generalization, Real-Data RCA & Product Completion

## Kết quả chính

`MEASURED` — chương trình dùng 120 order Olist đã hash-audit để tạo 5 real-data-based controlled-injection development groups F01–F05 trong PostgreSQL. Đây không phải naturally occurring incidents. Initial P0/N1/P1/P2 đều exact verified 3/5; P2 Recall@1 4/5 so với 3/5 nhưng không cải thiện final verification.

`MEASURED` — hai root cause kỹ thuật được sửa append-only. F01 chuyển từ event-key locator sang physical-row locator; F03 giữ outer aggregation/grouping sau child pre-aggregation. Engineering retest trên hai case đã lộ đạt 2/2. Initial 3/5 không bị ghi đè.

`MEASURED` — N3 inherited actual separate graphs giữ adverse result B3 harmful false verification 3/3, B4/P0 0/3. N4 giữ PARTIAL_NON_EXHAUSTIVE. N6 giữ FAIL_SAFETY vì candidate-adaptive có 1/3 false verification; N6 OFF.

`PASS` — regression cuối 607/607 passed, 32 skipped, 0 failure/error. Regression đầu đã giữ riêng với 1 failure và sau đó sửa root cause.

`PASS` — 11 pinned wheels được cài offline vào isolated venv không dùng system site packages. `PARTIAL` — full clean-extraction product + browser workflow chưa chạy trong chương trình này.

## Quyết định evaluation

`BLOCKED` — không materialize one-shot descriptive evaluation: chưa có fresh cohort/reference/protocol lock và Global Registry còn 120 historical UNKNOWN identities. One-shot chưa tiêu tốn; 30 failed designs không được retry; R4/confirmatory không mở.

## Kết luận khoa học

Không có bằng chứng superiority. N1 không vượt P0; P2 cải thiện ranking nhưng không cải thiện verification; N6 không an toàn. GSDR vẫn NOT_ESTABLISHED. Product transfer đạt 2/2 synthetic configuration-only pipelines trong phạm vi cũ; real-data lane chứng minh local controlled RCA nhưng chưa chứng minh external generalization hoặc production readiness.
