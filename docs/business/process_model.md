# Mô hình nghiệp vụ tham chiếu Order-to-Cash

Trạng thái: `PROJECT_DESIGN`, không phải SOP thực tế của Olist hay doanh nghiệp cụ thể.

```text
Khách hàng/đơn hàng -> tạo order -> ghi line items -> ghi payment records
                                  -> fulfillment/delivery status
                                  -> pipeline phân tích -> KPI/report
```

Swimlane dự kiến: Sales/Order, Fulfillment, Payment Recording, Analytics. Activity là khái niệm nghiệp vụ; event/timestamp trong dataset chỉ là quan sát kỹ thuật. Không suy diễn approval, warehouse movement, bank settlement, refund completeness hay accounting revenue nếu nguồn không cung cấp.

Ngoại lệ cần mô hình: nhiều item hợp lệ, nhiều payment record hợp lệ, canceled/out-of-scope, missing evidence, policy/filter khác nhưng hợp lệ và late event. Business mapping phải khai báo/version, không đoán từ tên bảng.
