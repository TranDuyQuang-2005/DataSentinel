# Từ điển metric MVP

Các định nghĩa là `PROJECT_DESIGN`, cần version/freeze trước held-out evaluation.

| ID | Định nghĩa | Grain/time | Kiểm soát |
|---|---|---|---|
| M01 | `COUNT DISTINCT order_id` của order delivered | order; nhóm theo purchase month | distinct eligible orders |
| M02 | `SUM(order_items.price)` của delivered cohort | item; mỗi item một lần | preaggregate item/order, identical-value orders |
| M03 | `SUM(price + freight_value)` cùng cohort | item | null policy, item count |
| M04 | `SUM(payment_value)` cùng cohort | payment record; purchase month | không giả định luôn bằng M03 |
| M05 | số payment records cùng cohort | payment record | composite key; multipay hợp lệ |

Tiền dùng integer cents hoặc `Decimal`, không dùng float equality. Empty eligible cohort, NULL, tolerance, currency và status scope phải rõ trong contract version. M02/M03 là metric vận hành, không phải recognized accounting revenue.
