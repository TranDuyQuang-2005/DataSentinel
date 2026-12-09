# Scientific claim register

| ID | Claim | Trạng thái | Evidence | Giới hạn |
|---|---|---|---|---|
| SSIIC-F01 | Frozen development admission có 73 groups, split 49 TRAIN/24 VALIDATION | `MEASURED` | `R3_VALIDATION_INVENTORY_AND_ADMISSION_AUDIT.json` | Development only |
| SSIIC-F02 | Candidate generation đạt 24/24 trên locked VALIDATION | `MEASURED` | `ACTUAL_COMMON_POOL_DEVELOPMENT_RESULTS_CORRECTED.json` | Không phải external recall |
| SSIIC-F03 | Common-pool có 192 cells, 24 actual broker graphs và 120 shared-receipt verification cells | `MEASURED` | cùng artefact corrected | Không phải 192 hoặc 120 independent executions |
| SSIIC-F04 | B1 Recall@1 16/24 và B2 9/24 | `MEASURED` | cùng artefact corrected | B2 adverse result được giữ |
| SSIIC-F05 | P2 Recall@1 19/24, P0/P1 16/24 | `MEASURED` | cùng artefact corrected | Ranking only, không final verification benefit |
| SSIIC-F06 | B3 first-candidate target-only exact verification 16/24 | `MEASURED` | cùng artefact corrected | Scope khác B4, không cô lập protected constraints |
| SSIIC-F07 | B4/P0/P1/P2 exact verification 24/24 trên full shared evidence | `MEASURED` | cùng artefact corrected | Shared receipt policy evaluation |
| SSIIC-F08 | B3 object identity 13/21; B4/P0/P1/P2 21/21 | `MEASURED` | denominator correction | 3 F03 exact candidates unresolved object identity |
| SSIIC-F09 | D0 phát hiện 24/24 causal-positive development incidents | `MEASURED` | cùng artefact corrected | Không phải all-state detection accuracy |
| SSIIC-F10 | N3 có 3 broker executions, 9 policy rows; B3 harmful accept 3/3, B4/P0 0/3 | `MEASURED` | `N3_INDEPENDENT_ACTUAL_CONTROL_COMPARISON.json` | Exposed controls, shared receipts by incident |
| SSIIC-F11 | N4 initial abstain 1/1, discriminator 1/1, false abstain 0/1 | `MEASURED` | `N4_BOUNDED_EQUIVALENCE_CANONICAL_POLICY.json` | `PARTIAL`, non-exhaustive, no human review |
| SSIIC-F12 | N6 v2 đã chạy và cải thiện cost-utility | `NOT_VERIFIED` | `RQ6_N6_EXECUTION_DECISION.json` | Current decision `NOT_RUN`; historical result adverse |
| SSIIC-F13 | Demo browser local hoàn thành scan, candidate, P0 diagnosis, Impact và export | `MEASURED` | `PRODUCT_DEMO_BROWSER_ACCEPTANCE.json` | Local synthetic, không deploy |
| SSIIC-F14 | Reproducibility ZIP đạt 16/16 clean-extraction checks | `MEASURED` | `REPRODUCIBILITY_VERIFICATION_RECEIPT.json` | Recorded-only, không full PG/research reproduction |
| SSIIC-F15 | GSDR và superiority đã được thiết lập | `NOT_VERIFIED` | common-pool limitations | `NOT_ESTABLISHED`, `NO_SUPERIORITY_DEMONSTRATED` |
| SSIIC-F16 | Independent custody và human review đã có | `BLOCKED` | reviewer count 0 | B-I/G3-H blocked |
| SSIIC-F17 | DataSentinel có global novelty hoặc world-first claim | `NOT_VERIFIED` | `REFERENCES.md`, novelty crosswalk | Chỉ nêu đóng góp tích hợp hẹp |
| SSIIC-F18 | Release đã được nộp hoặc deploy | `OUT_OF_SCOPE` | owner checklist | Không submit, deploy hoặc push |
