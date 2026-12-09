# Model card corrigendum - Structural Diversity R3

`MEASURED` Bản này bổ sung append-only; không thay model card lịch sử.

- G-ML-DATA: `PASS_R3`, 49 TRAIN groups và 24 VALIDATION groups, component-disjoint.
- P1 Logistic SHA-256: `8c92deba157d423f6fbab2c7c3483a5b0ece535602b14fa7af6755a3017e626f`.
- P2 LightGBM SHA-256: `de98bcd614ad387a47057d28d60db0c7a173c7d3a82b5f2ee79ad6fb9eef864b`.
- Feature: 16 public pre-replay features; leakage finding bằng 0.
- P0/P1/P2 Recall@1: 16/24, 16/24, 19/24. Recall@3: 24/24 cho cả ba.
- Gate: `PASS_RANKING_ONLY`. Model không được đặt verdict; P0 và broker giữ quyền verification.
- Giới hạn: exposed synthetic development validation; B-I/G3-H blocked; không superiority claim.
