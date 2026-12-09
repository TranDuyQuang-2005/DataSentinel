# Kịch bản video demo

Thời lượng mục tiêu: 5 phút. Demo chạy local trên synthetic PostgreSQL. Không quay private reference store, secret, credential hoặc reviewer material.

## 0:00-0:30 - Phạm vi

Hiển thị trang mở đầu. Nói: DataSentinel là ứng viên phạm vi một phần. P0/BCRV giữ quyền xác minh. P1/P2 chỉ xếp hạng. N6 tắt. Demo không phải deployment hay independent evaluation.

## 0:30-1:00 - Kiểm tra trạng thái

Chạy:

```text
python scripts/datasentinel_demo.py status
```

Xác nhận loopback endpoint, synthetic registration và trạng thái server. Không hiển thị credential.

## 1:00-1:40 - Detection và candidate

Mở UI. Chọn cấu trúc Service composite. Chạy live scan. Chỉ ra metric contract, observed discrepancy và candidate list. Nói rõ D0 24/24 trong báo cáo thuộc causal-positive development cohort, không phải all-state accuracy.

## 1:40-2:40 - P0/BCRV verification

Chạy diagnosis bằng P0. Chỉ ra receipt graph, snapshot binding, target recovery, protected constraints và verdict. Giải thích P2 có thể đổi thứ tự candidate nhưng không được đặt verdict.

## 2:40-3:20 - Impact Analysis

Mở Impact result. Chỉ ra affected và unaffected scope từ report query thực. Nói rõ Impact không được suy từ verdict.

## 3:20-4:00 - Evidence export

Xuất evidence bundle từ UI. Chỉ ra public-safe receipt fields. Không mở private scorer hoặc labels.

## 4:00-4:35 - Kết quả nghiên cứu

Hiển thị bảng hoặc slide kết quả. Nói:

- 24 broker receipt graphs, không phải 192 executions.
- P2 Recall@1 19/24, P0/P1 16/24, chưa chứng minh final verification benefit.
- N3 có ba broker executions. B3 harmful accepts 3/3, B4/P0 0/3.

## 4:35-5:00 - Kết luận

Hiển thị `COMPETITION_CANDIDATE_PARTIAL_SCOPE`. Nêu N4 partial, N6 v2 not run, GSDR not established, no superiority demonstrated, B-I/G3-H blocked và reviewer count bằng 0.
