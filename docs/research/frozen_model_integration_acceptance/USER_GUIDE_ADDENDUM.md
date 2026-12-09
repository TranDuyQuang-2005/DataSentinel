# Hướng dẫn chế độ frozen ranking có kiểm soát

Khởi động cục bộ: `python mvp/independent_engine_v1_server.py --host 127.0.0.1 --port 18086 --enable-frozen-rankers`. Không dùng host ngoài loopback. Chọn P0, P1 hoặc P2 trong UI. P1/P2 chỉ đổi thứ tự điều tra; verdict luôn do P0/BCRV và broker tạo. Nếu authority/hash/schema lỗi, runtime fallback P0 và công khai lý do. N6 không có tùy chọn bật. API không nhận SQL, DSN, password, hidden labels hoặc reference SQL.
