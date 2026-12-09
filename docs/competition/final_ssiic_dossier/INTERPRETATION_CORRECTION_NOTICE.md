# Đính chính cách diễn giải kết quả R3CE

Tài liệu này là correction append-only cho hồ sơ dự thi cuối. Raw results, frozen artefacts và tài liệu lịch sử không bị ghi đè.

| Nội dung | Cách diễn giải có hiệu lực |
|---|---|
| Ma trận common-pool | `MEASURED`: 192/192 cells là accounting grid trên 24 incident groups, không phải 192 independent executions. |
| PostgreSQL broker | `MEASURED`: có 24 actual broker receipt graphs và 97 receipt SQL. |
| Verification policies | `MEASURED`: B3/B4/P0/P1/P2 tạo 120 policy cells trên receipt graphs dùng chung. Không cộng 97 SQL cho từng policy. |
| B3 | `MEASURED`: 16/24 exact operator verification khi đánh giá candidate đầu bằng target-only policy. Object identity đúng 13/21. |
| B4/P0/P1/P2 | `MEASURED`: 24/24 exact operator và 21/21 object identity trên full shared evidence. |
| B3 so với B4 | `NOT_VERIFIED`: không thể quy toàn bộ chênh lệch cho protected constraints vì scope điều tra và candidate coverage khác nhau. Lane N3 riêng mới cô lập đối chứng target-only so với multi-constraint trên ba harmful controls. |
| N3 | `MEASURED`: ba broker executions, chín policy rows và receipt graph dùng chung trong từng incident. Không phải chín independent executions. |
| B2 | `MEASURED`: Recall@1 9/24, thấp hơn B1 16/24 trên development common pool. Kết quả bất lợi được giữ nguyên. |
| P2 | `MEASURED`: Recall@1 19/24. `NOT_VERIFIED`: chưa chứng minh cải thiện final verification hoặc grounded-safe diagnostic outcome. |
| D0 | `MEASURED`: phát hiện 24/24 trong causal-positive development cohort. `NOT_VERIFIED`: không phải detection accuracy trên tập gồm mọi trạng thái clean, exception và discrepancy. |
| N4 | `PARTIAL`: bounded exposed probe set, không có universal causal equivalence hoặc human adjudication. |
| N6 | `NOT_RUN`: N6 v2 không chạy. Kết quả lịch sử bất lợi 192 investigations/564 SQL được giữ, adaptive final causal verification bằng 0, sản phẩm tắt N6. |
| Kết luận | GSDR `NOT_ESTABLISHED`; `NO_SUPERIORITY_DEMONSTRATED`; B-I/G3-H `BLOCKED`. |

Đính chính này supersede cách diễn giải rộng hơn trong tài liệu tóm tắt cũ, nhưng không thay thế hay sửa số đo gốc.
