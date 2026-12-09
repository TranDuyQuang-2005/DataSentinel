# Phân tích N1

`MEASURED` — N1 challenger, P0 và P1 cùng đạt Recall@1 3/5; P2 đạt 4/5. Cả bốn chỉ đạt exact verified causal 3/5 trên initial run. N1 không vượt technical baseline. Hai thất bại verification đến từ physical-row identity F01 và outer aggregation F03, không phải từ ranking; correction append-only đạt 2/2 trên chính case đã lộ.

`NOT_RUN` — full ablation không được khóa trước khi mở initial results, nên không chạy post-hoc để tránh tuning trên output đã thấy.
