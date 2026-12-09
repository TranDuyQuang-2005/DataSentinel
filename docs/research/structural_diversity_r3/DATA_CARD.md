# Data card - Structural Diversity R3

`MEASURED` Development dataset hợp nhất có 73 strict groups: 49 TRAIN và 24 VALIDATION. Có 5/3 canonical component và không overlap.

30 nhóm mới có 120 PostgreSQL receipts. 28 nhóm được admission strict; 2 nhóm F04 giữ UNKNOWN vì thiếu causal negative và không được dùng để fit. Split theo incident và canonical component, không random candidate-row split. Private row-level labels ở `.state` và không nằm trong Git/Technical ZIP.

Phạm vi: exposed synthetic development, không phải independent test, sealed pilot, R4 hoặc confirmatory holdout. Quyền dữ liệu là synthetic local. Registry lịch sử vẫn có 120 record UNKNOWN; chúng không trực tiếp nối vào admission/split của 73 strict groups.
