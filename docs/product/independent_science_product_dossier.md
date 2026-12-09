# Hồ sơ sản phẩm cục bộ — Independent Science 01

`PROJECT_DESIGN` Luồng sản phẩm là: public incident → broker-bound observation → candidate/features outcome-blind → P2 sắp thứ tự → P0 broker thực hiện replay/verification → multi-constraint verdict. P2 không đặt verdict; N6 tắt.

`MEASURED` Server `mvp/independent_science_server.py` chạy cục bộ và smoke đạt 10/10. Một diagnosis record mới được persist, có một PostgreSQL receipt thực và verdict `VERIFIED_IN_SCOPE`. Process HTTP không giữ DSN/password; broker chạy tách process với plan đã đăng ký. Model pin SHA-256 `648b9d5e35b93c032c6fd0cbd27157a0e6f48a81bcb2475a8b1662747077110d` và không retrain.

`MEASURED` Các kiểm tra đạt: health ready; record mới; model hash; no retrain; N6 disabled; P0 verification authority; P2 never sets verdict; product has no DB credentials; actual PostgreSQL receipt; human reviewer count zero.

`BLOCKED` Visual browser inspection không chạy được sau hai lần thử vì helper báo thiếu kernel asset path. API smoke không thay thế bằng chứng UI E2E. Server đã dừng sau smoke; không deploy và không mở network công khai.

`NOT_VERIFIED` Product readiness/G5, tải thực tế, multi-user isolation, accessibility hình ảnh và production security không được xác nhận. Sản phẩm chỉ là local synthetic development demo trong exact supported boundary.
