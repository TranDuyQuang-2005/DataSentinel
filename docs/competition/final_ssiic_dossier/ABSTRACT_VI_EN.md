# Tóm tắt Việt - Anh

## Tiếng Việt

`MEASURED` DataSentinel là hệ thống chẩn đoán sai lệch KPI dựa trên contract, typed lineage, candidate động và PostgreSQL replay có receipt. Bộ development gồm 73 strict-usable groups, chia 49 TRAIN và 24 VALIDATION theo incident và dependency component. Trên 24 nhóm VALIDATION đã lộ, candidate generation đạt 24/24. P0, frozen Logistic P1 và frozen LightGBM P2 đạt Recall@1 lần lượt 16/24, 16/24 và 19/24. P1/P2 chỉ xếp hạng; P0/BCRV cùng broker giữ verification authority.

`MEASURED` Common-pool có 192 accounting cells, nhưng chỉ có 24 actual broker receipt graphs và 120 verification policy cells trên shared evidence. B3 target-only đánh giá candidate đầu đạt exact verification 16/24. B4/P0/P1/P2 dùng full shared evidence đạt 24/24. Không thể quy toàn bộ chênh lệch cho protected constraints vì investigation scope khác nhau. Lane N3 riêng có ba broker executions và chín policy rows, trong đó B3 chấp nhận 3/3 harmful repairs còn B4/P0 chấp nhận 0/3.

`PARTIAL` N4 chỉ có bounded exposed controls. `NOT_RUN` N6 v2, và N6 tiếp tục tắt trong sản phẩm. `BLOCKED` Independent custody và human review chưa có, reviewer count bằng 0. GSDR là `NOT_ESTABLISHED`; kết luận khoa học là `NO_SUPERIORITY_DEMONSTRATED`. Trạng thái phát hành là `COMPETITION_CANDIDATE_PARTIAL_SCOPE`.

## English

`MEASURED` DataSentinel diagnoses KPI discrepancies using versioned contracts, typed lineage, dynamic candidates, and receipt-backed PostgreSQL replay. The development dataset contains 73 strict-usable groups split by incident and dependency component into 49 TRAIN and 24 VALIDATION groups. On the exposed 24-group validation cohort, candidate generation reached 24/24. P0, frozen Logistic P1, and frozen LightGBM P2 achieved Recall@1 of 16/24, 16/24, and 19/24. P1 and P2 rank candidates only. P0/BCRV and the broker retain verification authority.

`MEASURED` The common-pool grid contains 192 accounting cells, but only 24 actual broker receipt graphs and 120 verification-policy cells over shared evidence. Target-only B3 evaluated the first candidate and reached exact verification of 16/24. B4/P0/P1/P2 used full shared evidence and reached 24/24. The full difference cannot be attributed to protected constraints because the investigation scopes differ. A separate N3 lane used three broker executions and nine policy rows. B3 accepted 3/3 harmful repairs, while B4 and P0 accepted 0/3.

`PARTIAL` N4 remains limited to bounded exposed controls. `NOT_RUN` N6 v2 did not run, and N6 remains disabled in the product. `BLOCKED` Independent custody and human review do not exist, with reviewer count equal to zero. GSDR remains `NOT_ESTABLISHED`, and the scientific conclusion is `NO_SUPERIORITY_DEMONSTRATED`. The release status is `COMPETITION_CANDIDATE_PARTIAL_SCOPE`.
