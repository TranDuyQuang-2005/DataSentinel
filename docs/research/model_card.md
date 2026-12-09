# Model card

- Trạng thái: `NOT_TRAINED`
- Lý do: DS-RCA chưa được thu thập; R3 chưa đạt; `G-ML-DATA BLOCKED`.
- Model dự kiến: logistic regression baseline và LightGBM `LGBMRanker` CPU.
- Quyết định sản phẩm: deterministic P0 duy nhất được phép cho tới `G-ML-MODEL PASS`.
- Training runs/model checksum/metrics: không có.

## Batch 14 continuation — 2026-12-04

- `MEASURED`: 360 public pre-replay feature rows, 25 features, 18 verified positive, 78 evidence-based negative, 264 `UNKNOWN`.
- `MEASURED`: 18 usable groups; grouped proposal TRAIN 9 / VALIDATION 9 / TEST 0, overlap history/dependency/recipe/SQL-recipe đều 0.
- `BLOCKED`: `G-ML-DATA BLOCKED_R3_NOT_MET`; không có independent unexposed test và structural diversity không đủ.
- `NOT_RUN`: P1 logistic, P2 LightGBM, model selection/adoption. Models created = 0; deterministic P0 vẫn là product path.
- Evidence: `docs/research/batch14_continuation_c3_ml_readiness.md` và `runs/20261204_batch14_continuation_c3/r3_assessment.json`.
