# Hướng dẫn tích hợp thử nghiệm doanh nghiệp

Trạng thái: `PROJECT_DESIGN`; chưa phải production deployment.

1. Chỉ định business owner và technical owner.
2. Cấp nguồn read-only, phạm vi schema/table tối thiểu và credential reference ngoài browser.
3. Định nghĩa KPI, grain, business keys, quan hệ/cardinality và điều kiện cần bảo toàn.
4. Chọn reference độc lập có provenance, authority, validity window, unit và grain tương thích.
5. Xác định capability trước khi bật lịch:
   - Connection: PostgreSQL/DuckDB/Parquet trong phạm vi connector đã đo.
   - Detection: typed query + reference hợp lệ.
   - RCA: chỉ cấu hình/cơ chế được canonical verifier hỗ trợ; dynamic-reference RCA hiện fail closed.
   - Automatic monitoring: worker riêng, cadence hữu hạn, in-app notification.
   - Impact: hiện chỉ đo PostgreSQL F01 với registered downstream report query.
6. Cấu hình timeout, row limit, SQL budget và cadence phù hợp.
7. Chỉ định người xử lý; DataSentinel không sửa source.
8. Sau remediation, chạy recheck và lưu resolution evidence.

Pilot dữ liệu thật C2 cần phê duyệt source, quyền dữ liệu, owner, contract/reference và kế hoạch an toàn riêng. Independent evaluation C3B cần custodian/reviewer độc lập thật và protocol được khóa; cả hai vẫn `BLOCKED_EXTERNAL`.
