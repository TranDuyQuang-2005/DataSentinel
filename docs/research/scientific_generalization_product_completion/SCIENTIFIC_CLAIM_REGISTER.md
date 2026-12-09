# Scientific Claim Register

| ID | Trạng thái | Claim | Evidence | Giới hạn |
|---|---|---|---|---|
| SG-C01 | MEASURED | 5 Olist real-data-based injected development groups đã chạy PostgreSQL | `REAL_DATA_RCA_RESULTS.json` | một parent source, không natural incidents |
| SG-C02 | MEASURED | Initial exact verified causal = 3/5 cho P0/N1/P1/P2 | `REAL_DATA_RCA_RESULTS.json` | development exposed |
| SG-C03 | MEASURED | P2 Recall@1 4/5 nhưng final verification không hơn | `N5_GENERALIZATION_RESULTS.json` | không blind generalization |
| SG-C04 | MEASURED | F01/F03 correction đạt 2/2 trên case đã lộ | `REAL_DATA_ENGINEERING_CORRECTION_RESULTS.json` | engineering retest, không thay initial result |
| SG-C05 | MEASURED | N6 adaptive có false verification 1/3 | `N6_ACTUAL_CAUSAL_EVALUATION.json` | N6 OFF, FAIL_SAFETY |
| SG-C06 | NOT_RUN | one-shot descriptive evaluation không mở | `ONE_SHOT_EXECUTION_RECEIPT.json` | admission blocked, one-shot chưa tiêu tốn |
| SG-C07 | BLOCKED | GSDR chưa thiết lập | `GSDR_ELIGIBILITY_AUDIT.json` | B-I/G3-H và blind cohort thiếu |
| SG-C08 | NOT_VERIFIED | Không có superiority/global novelty/production readiness | acceptance matrix | giữ adverse results |
