# DS-RCA data card

Phiên bản: `0.0.0-design-only`  
Trạng thái: `NOT_COLLECTED / R0`  
Ngày: 2026-12-03

## Mục tiêu

Mỗi group là một incident; mỗi row là một candidate artifact/mechanism dùng cùng evidence pre-replay như investigator. Dataset không phải transaction classifier.

## Thành phần dự kiến

- incidents, candidates, features_pre_replay;
- labels_private do evaluator độc lập xác minh;
- split_manifest_private theo dependency clusters;
- provenance, candidate coverage, accepted/rejected causes và exclusion reasons.

## Hiện trạng đo

- Incident groups: 0
- Candidate rows: 0
- Verified positive labels: 0
- Verified negative labels: 0
- Train/validation/test groups: 0/0/0
- Nguồn acquired: 0
- Model fitted: 0

Không có claim về size, quality, readiness hoặc representativeness. Fixture O2C hiện tại là unit-test foundation và chưa được tính là DS-RCA incident.

## Rủi ro chính

Leakage qua parent/template/pipeline, generator fingerprint, gold path, filenames/IDs, clean outputs và post-replay features; dependence giữa Olist và OTEB; nhiều candidate rows không tạo thêm incident độc lập; natural faults thiếu nhãn nguyên nhân.

## Batch 03 measured canary update

Status: `R2_DEVELOPMENT_CANARY_AUTOMATED_NOT_ML_READY`.

- Incident groups/records: 19 groups / 20 incidents (the two ambiguity worlds share one group).
- Candidate rows: 100 from a fixed five-family catalogue.
- Injected incidents / clean controls: 17 / 3.
- Automated incident-label validation accepted/rejected: 20 / 0.
- Human-adjudicated labels: 0.
- ML-eligible candidate labels: 0.
- Development canary/train/validation/held-out: 20/0/0/0.
- Source/pipeline families represented in the canary: 1/1.

No ML model was fitted. Candidate recall 1.0 is structurally induced by the full fixed catalogue and is not a candidate-generation performance result.

## Batch 09 v4 engineering update

Status: `NOT_DS_RCA_V3 / EXPOSED_ENGINEERING_TEST_ONLY`.

- Parent worlds / incidents: 3 / 4.
- Actual distinct fixture snapshot SHA-256 values: 3.
- PostgreSQL receipts / driver SQL executions: 28 / 88.
- Automated private evaluator labels: 0 (engineering assertions are tests, not benchmark labels).
- Human-adjudicated labels: 0.
- ML-eligible groups: 0.
- Train/validation/test/holdout groups: 0/0/0/0.

The engineering bundle contains no expected verdict and is explicitly not a benchmark. DS-RCA v3 remains pending the independent evaluator and 25+ diverse development worlds.

## Batch 13 checkpoint — 2026-12-04

A39–A41 được sửa theo phạm vi synthetic ledger/broker PG inventory và prediction-independent evaluator; 13A/13B PARTIAL, review 0. 13 ca/8 parent groups, 2/2 eligible confirmed, coverage 2/13; không superiority/GSDR. N4 equivalence NOT_ESTABLISHED, full baseline matrix NOT_RUN. Demo B12 cũ vẫn chạy; chưa nối B13 UI. Human review và owner protocol approval là checkpoint tiếp theo, không mở holdout/ML/N6/deploy hoặc nâng gate. Chi tiết docs/research/batch13_report.md và batch13_protocol_draft.md.
