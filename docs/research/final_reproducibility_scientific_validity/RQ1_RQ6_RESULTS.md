# DataSentinel — kết quả RQ1–RQ6

| RQ | Trạng thái | Kết quả có bằng chứng |
| --- | --- | --- |
| RQ1 / N1 | `MEASURED_DEVELOPMENT` | Frozen 24-group validation giữ fair ranking matrix. P0/P1 R@1 = 16/24; P2 = 19/24. Không suy ra superiority. |
| RQ2 / N2 | `MEASURED_ENGINEERING` | Exact-cause lane trên 12 exposed controls: P0/P1/P2 đều đúng candidate và operator/object cho 8/8 dương định danh; false causal = 0. |
| RQ3 / N3 | `MEASURED_ENGINEERING` | Harmful target-only repairs: 3/3 được target-only chấp nhận; multi-constraint final verification = 0/3. |
| RQ4 / N4 | `PARTIAL` | 5 control classes qua canonical runtime với distinct mutation provenance và actual probes; probe set hữu hạn, chưa independent adjudication. |
| RQ5 / N5 | `PASS_RANKING_ONLY` | P1/P2 frozen model load đúng hash; không fit/retrain/update. P0 và broker giữ verification authority. |
| RQ6 / N6 | `PARTIAL_PRODUCT_OFF` | 192 equal-budget investigations, 564 SQL, no duplicate probes. Adaptive có causal support 8/8 ở budget 4–5 nhưng final causal verification 0 vì unresolved alternatives. |

`MEASURED` GSDR = `NOT_ESTABLISHED`. `MEASURED` superiority = `NO_SUPERIORITY_DEMONSTRATED`. `BLOCKED` B-I và G3-H: independent custodian và human reviewer thật chưa có; reviewer count = 0.
