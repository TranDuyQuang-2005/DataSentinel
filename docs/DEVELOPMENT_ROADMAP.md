# DataSentinel — Development Roadmap sau checkpoint 2026-12-09

Trạng thái tài liệu: `PROJECT_DESIGN`  
Checkpoint nguồn: `db278d7a510f965a8c71062caf5e4cda259df2cd`  
Tag nguồn: `algorithmic-completion-release-20261209.2`

Roadmap này chỉ ghi nhận thứ tự phát triển dự kiến. Nó không mở scientific evaluation,
không cấp quyền materialize cohort, không retrain/update model và không thay đổi các gate
đang bị chặn. P0/BCRV tiếp tục quyết định verification; P1/P2 chỉ ranking; N6 tiếp tục OFF.

## Priority 1 — Fresh Provider & Scientific Evaluation

- Xây dựng general-purpose fresh provider tách khỏi generator/evaluator lịch sử.
- Kiểm chứng development trước khi xin admission cho cohort mới.
- Xây dựng independent reference có provenance, identity và causal binding đầy đủ.
- Hoàn thiện cohort admission, durable authority binding và protocol lock.
- Chỉ chạy actual fresh evaluation khi mọi gate tương ứng thực sự PASS.

Trạng thái hiện tại: `BLOCKED`. Fresh scored groups = 0; GSDR =
`NOT_ESTABLISHED`; independent reviewer/custodian = 0; G3-H/B-I = `BLOCKED`.

## Priority 2 — N4

- Hoàn thiện executable combined-intervention compiler trong supported scope.
- Sửa hypothesis completeness mà không dùng hidden reference ở runtime.
- Tích hợp canonical trusted proof cho từng cause/object/operator.
- Mở rộng cross-object intervention chỉ sau khi có verifier fail-closed phù hợp.

Trạng thái hiện tại: `PARTIAL`; exact multi-fault verification development = 1/2.

## Priority 3 — N6

- Duy trì contradictory evidence qua các bước probe.
- Thực thi actual adaptive probe selection trên canonical broker.
- Bổ sung incremental evidence state, safety verification và replay protection.
- So sánh cost-quality với cùng budget/denominator trước mọi quyết định kích hoạt.

Trạng thái hiện tại: `NOT_VERIFIED` về historical safety,
`NO_PERFORMANCE_ADVANTAGE`; N6 = `OFF`.

## Priority 4 — N1/N2/N3/N5

- Cải thiện business-aware ranking trong vai trò hỗ trợ điều tra.
- Mở rộng SQL grammar và localization nhưng giữ fail-closed.
- Thiết kế fair causal-verification comparison dùng cùng scope và evidence.
- Đánh giá frozen-model generalization mà không retrain hoặc dùng post-replay feature.

Trạng thái hiện tại: `MEASURED` cho các kết quả development đã công bố;
`NO_SUPERIORITY_DEMONSTRATED` cho final verification.

## Priority 5 — Product

- Chỉ tích hợp các cải tiến đã qua nghiệm thu gate tương ứng.
- Mở rộng Causal Impact Analysis bằng actual query và explicit dependency coverage.
- Cập nhật standalone release, offline installation và troubleshooting.
- Duy trì security, credential-boundary và browser regression.

Trạng thái hiện tại: `MEASURED` trong local supported scope; không phải production-ready,
không deploy và không public submission.

## Điều kiện bất biến

- Bảo toàn 73 strict-usable groups, split 49 TRAIN/24 VALIDATION, 191 causal labels,
  16 feature và hai frozen model P1/P2.
- Không dùng raw/restricted Olist data, hidden labels, private reference, reviewer answers
  hoặc sealed material trong runtime hay repository chia sẻ.
- Không mở R4/confirmatory, không retry pilot/one-shot đã đóng và không tự nâng gate.
- Mỗi đợt sau phải có protocol/run ID riêng, claim status, denominator, hash, resource
  accounting và adverse-result preservation.
