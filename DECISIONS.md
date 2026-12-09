

## Batch 02 decisions (2026-12-03)

### D006 — Scope Olist R1 to local academic use
Olist is acquired and structurally audited, but CC BY-NC-SA 4.0 and the absence of native verified RCA labels prevent treating it as product-ready, redistributable DS-RCA, or ML-ready data.

### D007 — Pin and isolate PostgreSQL boundaries
Use `postgres:16-alpine` pinned by the locally verified image digest, with source, metadata, and sandbox on separate internal networks and volumes. Keep G1 partial until a reproducible hash-before/after test and corrected consolidated security run pass.

### D008 — Do not generate a Jaffle snapshot yet
Pin the Apache-2.0 generator source only. Its README states that output is non-idempotent and the rights/status of generated snapshots have not been independently resolved.

### D009 — Treat competition documents as authoritative but ambiguous
Record page-level requirements from both PDFs, preserve the conflicting dates and award counts, and do not invent a resolution without organizer confirmation.

### D010 — Preserve negative execution evidence
Record the malformed first `.env` attempt and the boundary script's premature stop on expected permission errors. A later successful manual check does not erase these failures.

## Batch 03 mirror

See canonical decisions D011–D014 in `docs/DECISIONS.md`: correct MD5 terminology; preserve optional dataset license boundaries; promote DS-RCA only to R2; pass G2 while keeping G3 partial.

## Batch 04 mirror

See canonical D015-D020 in `docs/DECISIONS.md`: D0 is observable-discrepancy only; candidates are dynamic; unresolved graph facts remain explicit; replay is sandbox-only; oracle isolation is an actual container boundary; G3 remains PARTIAL.

## Batch 05 mirror

See canonical D021-D025 in `docs/DECISIONS.md`: causal object follows intervention target; freeze precedes scored holdout; adverse P0 comparisons are preserved; independent review is required for G3; ML/N6 gates remain closed.

## Batch 06 mirror

See canonical D026-D031 in `docs/DECISIONS.md`: Batch 05 holdout is exposed only for post-hoc analysis; 38/50 is a composite rather than GSDR; PostgreSQL replay coverage of the holdout is zero; G3 remains partial; handover is GitHub-first to a verified private destination; ML/N6 remain closed.

## Batch 07 mirror

See canonical D032–D039 in `docs/DECISIONS.md`: genuine execution is versioned separately; verification requires bound successful receipts; missing rows are not invented; DS-RCA v2 stays R2; verifier comparison reuses the same intervention; frozen byte scopes are reconciled without tampering claims; no premature holdout, ML or N6.


## Batch 08 mirror

See D040–D046 in `docs/DECISIONS.md`: oracle-free process boundary; signature plus strict plan semantics; one exact composite patch with abstention elsewhere; target restoration separated from safety; 08A passes only the supported subset; 08B/holdout remain blocked by benchmark quality; ML/N6/superiority remain closed.


## Batch 13 checkpoint — 2026-12-04

A39–A41 được sửa theo phạm vi synthetic ledger/broker PG inventory và prediction-independent evaluator; 13A/13B PARTIAL, review 0. 13 ca/8 parent groups, 2/2 eligible confirmed, coverage 2/13; không superiority/GSDR. N4 equivalence NOT_ESTABLISHED, full baseline matrix NOT_RUN. Demo B12 cũ vẫn chạy; chưa nối B13 UI. Human review và owner protocol approval là checkpoint tiếp theo, không mở holdout/ML/N6/deploy hoặc nâng gate. Chi tiết docs/research/batch13_report.md và batch13_protocol_draft.md.

## Batch 13 pre-review closure — 2026-12-04

READY_FOR_HUMAN_REVIEW_AND_OWNER_PROTOCOL_APPROVAL. Reviewer v2 bổ sung original sealed expected ledger theo chỉ thị user, chỉ trong gói reviewer; technical ZIP không chứa private ledger/labels. 21 ca/11 original source records verified; human reviewers 0, protocol v2 DRAFT_PENDING_OWNER_APPROVAL. MVP B13 riêng localhost:18083 đã smoke 8/8 (13 ca, 161 actual receipts); Batch12 vẫn riêng. Không thay frozen runs/gates, không Batch14/holdout/ML/N6/deploy. Chi tiết docs/research/batch13_prereview_closure_report.md và batch13_protocol_prereview_v2.md.

## Full Scope N1–N6 mirror

Canonical decisions D083–D088 ở `docs/DECISIONS.md`: giữ full N1–N6 additive; chỉ chấp nhận R3 sau correction không đổi nhãn; P2 development-only; giữ adverse N6; N4/product không vượt scope; không tự mở batch/holdout/deploy/push.

## Full Scope integration/evidence acceptance mirror

Xem D089–D093 trong `docs/DECISIONS.md`: tách historical gate khỏi current revalidation; P0 giữ verification authority; P2 chỉ ranking development; sửa metric/N4 additively; reviewer/product không nâng gate; đóng đợt ở `READY_FOR_BOUNDED_INTEGRATED_DEVELOPMENT_DEMO` và không tự mở công việc mới.
