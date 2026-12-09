

## Batch 02 evidence update (2026-12-03)

- Repository: branch `main`; no commit and no remote were present at inspection time. Existing verified Batch 01 outputs were preserved.
- G0 Research closure: **PARTIAL**. Primary/official sources were added for adjacent work and controls; Living Context Graphs materially overlaps semantic/context-graph positioning, so no novelty claim is made. OTEB licensing and BPI 2019 downloadable-artifact licensing remain unresolved.
- G1 PostgreSQL foundation: **PASS**. Three PostgreSQL 16.14 boundaries are healthy on separate internal networks. The reference metric fixture matched the prior SQLite/Python result, and eight runtime write/DDL attempts were denied. A reliable source-hash-before/after replay and the corrected all-in-one boundary script still require a clean rerun.
- G-ML-DATA: **FAIL / NOT OPEN**. Olist reached R1 for the local academic lane only; it has no native independently verified RCA labels. DataTrace benchmark artifacts, Jaffle generated data, OTEB, BPI 2019, and DS-RCA remain below training readiness. No model was trained.
- G-ML-MODEL: **NOT EVALUATED**. No model may enter the main product.
- G2: **NOT STARTED** because G1 is not closed.
- G6 competition: **PARTIAL_OFFICIAL_AMBIGUITIES**. Both official PDFs were inspected, but their dates and award counts conflict; the organizer's clarification is needed.

Measured Olist R1 evidence is in `data/manifests/olist_r1_audit.json` (SHA-256 `B19532EE1AA806294A930B018881184E36D3ED9484E0A2AABFDE77AA7279DBD6`). The audit found 99,441 orders, 112,650 order items, 103,886 payments, 99,441 customers, 32,951 products, and 3,095 sellers. All five tested foreign-key orphan counts and the tested candidate/composite-key duplicate counts were zero; missing values remain in orders, products, and reviews.

PostgreSQL reference output: January `(2, 30000, 32500, 32500, 3)` and February `(1, 8000, 9000, 9000, 1)`. The initial compose attempt exposed an `.env` generation defect (only one secret line); those newly created local resources were removed and recreated with six secrets. This negative result is retained as evidence.

Root-level `pytest -q` initially failed during collection because it entered the pinned Jaffle external repository and `faker` was not installed. Scoped repository tests passed 4/4; `pytest.ini` now excludes external dependencies, and the negative collection result remains recorded.

## Batch 03 mirror (2026-12-03)

Canonical status is `docs/STATUS.md`. Current gates: G0 PARTIAL; G1 PASS_REVALIDATED; G2 PASS; G3 PARTIAL; G4/G5 NOT_STARTED; G-ML-DATA FAIL_NOT_OPEN; G-ML-MODEL NOT_EVALUATED; G-PROBE DEFERRED_CONDITIONAL; G6 PARTIAL_OFFICIAL_AMBIGUITIES. DS-RCA is R2 development-canary only; no model was trained.

## Batch 04 mirror (2026-12-03)

Canonical status is `docs/STATUS.md`. Current gates remain G0 PARTIAL; G1 PASS_REVALIDATED; G2 PASS; G3 PARTIAL; G4/G5 NOT_STARTED; G-ML-DATA FAIL_NOT_OPEN; G-ML-MODEL NOT_EVALUATED; G-PROBE DEFERRED_CONDITIONAL; G6 PARTIAL_OFFICIAL_AMBIGUITIES. Batch 04 adds typed graphs, 22 dynamic candidates, actual PostgreSQL replay, actual public-only container isolation and a second reference pipeline. No model was trained.

## Batch 05 mirror (2026-12-03)

Canonical status is `docs/STATUS.md`. Technical frozen-smoke checks passed, but G3 is `PARTIAL_HUMAN_REVIEW_BLOCKER`; G4 is blocked. Holdout P0 grounded-safe is 38/50 versus B1 41/50 and B2 40/50, so no superiority claim is allowed. G-ML-DATA remains closed, no model was trained, and review remains `NOT_REVIEWED`.

## Batch 06 mirror (2026-12-03)

Canonical status is `docs/STATUS.md`. G3 is `PARTIAL_HUMAN_REVIEW_AND_EXECUTION_VALIDITY_BLOCKERS`; G4 is blocked; G-ML-DATA remains R2/closed; no model or N6 work ran. Batch 05 38/50 is preserved as a frozen scenario composite, not GSDR. Holdout PostgreSQL verification is 0/26, review count is 0, and `NO_SUPERIORITY_DEMONSTRATED` applies.

## Batch 07 mirror

Canonical status is `docs/STATUS.md`. Batch 07 demonstrates a genuine PostgreSQL v2 development path on both O2C and Fulfillment, but 07A/07B and overall G3 remain partial. DS-RCA v2 is R2 only (20 cases, 20 automated labels, 0 human labels); no new holdout/full baseline matrix exists. G4 and ML stay closed, N6 remains deferred, GSDR is not established and no superiority is demonstrated.


## Batch 08 mirror (2026-12-03)

Canonical status is `docs/STATUS.md`. 08A is `PASS_SUPPORTED_SUBSET` with 23 pure and 5 PostgreSQL integration tests passing, 28 actual receipts and 5/5 privilege denials. 08B and overall G3 remain partial: the exposed lane has 6 engineering incidents on 1 base world, 0 human labels and no fair baseline matrix/new holdout. GSDR is not established, no superiority is demonstrated, and ML/N6 remain closed.


## Batch 13 checkpoint — 2026-12-04

A39–A41 được sửa theo phạm vi synthetic ledger/broker PG inventory và prediction-independent evaluator; 13A/13B PARTIAL, review 0. 13 ca/8 parent groups, 2/2 eligible confirmed, coverage 2/13; không superiority/GSDR. N4 equivalence NOT_ESTABLISHED, full baseline matrix NOT_RUN. Demo B12 cũ vẫn chạy; chưa nối B13 UI. Human review và owner protocol approval là checkpoint tiếp theo, không mở holdout/ML/N6/deploy hoặc nâng gate. Chi tiết docs/research/batch13_report.md và batch13_protocol_draft.md.

## Batch 13 pre-review closure — 2026-12-04

## Batch 14 integrated checkpoint — 2026-12-04

G3-T `PASS_SUPPORTED_SCOPE`; G3-A `PASS_BOUNDED_SYNTHETIC_PILOT`; G3-H
`HUMAN_REVIEW_PENDING`; G3 overall `PARTIAL_HUMAN_REVIEW_PENDING`. Formal v2
pilot has 48 PostgreSQL cases/48 parent worlds/groups, eligibility frozen before
prediction, D0 48/48, B1/B2 exact 18/18 on 18 eligible, B3/B4 20/48, P0
verified 10/48 with zero false confirmations. N3 harmful controls: 0/8 false
accepts. N4 is equivalent only over a pre-registered non-exhaustive probe set.
Security 240/240 denial, integration 3 pass, MVP smoke 7/7. GSDR remains
`NOT_ESTABLISHED`; `NO_SUPERIORITY_DEMONSTRATED`. No human review, ML training,
N6, confirmatory holdout or deployment.

READY_FOR_HUMAN_REVIEW_AND_OWNER_PROTOCOL_APPROVAL. Reviewer v2 bổ sung original sealed expected ledger theo chỉ thị user, chỉ trong gói reviewer; technical ZIP không chứa private ledger/labels. 21 ca/11 original source records verified; human reviewers 0, protocol v2 DRAFT_PENDING_OWNER_APPROVAL. MVP B13 riêng localhost:18083 đã smoke 8/8 (13 ca, 161 actual receipts); Batch12 vẫn riêng. Không thay frozen runs/gates, không Batch14/holdout/ML/N6/deploy. Chi tiết docs/research/batch13_prereview_closure_report.md và batch13_protocol_prereview_v2.md.

## Full Scope N1–N6 mirror — 2026-12-04

Canonical status is `docs/STATUS.md`. Run `20261204_full_scope_v1_01` có 120 group, R3 development 44 usable (31/13), P2 development model PASS, sealed pilot nhỏ 8 usable và N6 adverse fixed 13/24 so với greedy 10/24. G3 overall vẫn partial vì human reviewer = 0; không GSDR/superiority/confirmatory/deploy/push. Chi tiết: `docs/research/full_scope_v1_final_report.md`.

## Full Scope integration/evidence acceptance mirror — 2026-12-04

Canonical status ở `docs/STATUS.md`. Run `20261204_full_scope_acceptance_01` nối P0 + P2 đóng băng + PostgreSQL replay nhưng P0 vẫn verification driver và N6 tắt. Smoke 12/12 với 15 receipt; product HTTP 13/13; exact-cause/dependency revalidation còn partial; reviewer 0; visual E2E blocked. Full suite 321 pass/32 skip/1 fail. Quyết định `READY_FOR_BOUNDED_INTEGRATED_DEVELOPMENT_DEMO`, không mở Batch/holdout/training/deploy/push.
