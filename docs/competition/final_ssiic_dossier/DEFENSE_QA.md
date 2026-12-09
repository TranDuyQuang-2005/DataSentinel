# Câu hỏi phản biện và trả lời

## DataSentinel có vượt baseline không?

`NOT_VERIFIED`. P2 đạt Recall@1 19/24, cao hơn P0/P1 16/24 trên exposed development validation. B2 có kết quả bất lợi 9/24. Shared-receipt design không đo được lợi ích final verification của ranking. Kết luận là `NO_SUPERIORITY_DEMONSTRATED`.

## 192/192 nghĩa là gì?

Đó là 24 incident groups nhân 8 methods trong accounting grid. Chỉ có 24 actual broker receipt graphs. Năm verification policies tạo 120 cells trên shared evidence. Không có 192 independent executions.

## Vì sao B3 16/24 nhưng B4 24/24?

B3 đánh giá candidate đầu bằng target-only policy. B4 dùng full shared evidence. Investigation scope khác nhau nên common-pool không cô lập tác động của protected constraints. Lane N3 riêng mới so cùng harmful intervention và cùng receipt graph, với B3 3/3 harmful accepts và B4/P0 0/3.

## P2 có cải thiện chẩn đoán cuối không?

Chưa được chứng minh. P2 cải thiện Recall@1 ranking, nhưng B4/P0/P1/P2 cùng đạt 24/24 exact verification trên full shared evidence và ranking không thay receipt execution.

## D0 24/24 có phải detection accuracy 100% không?

Không. Cohort gồm causal-positive development incidents. Con số 24/24 chỉ đo detection trong cohort dương, không có clean/exception denominator để tính all-state accuracy.

## GSDR là bao nhiêu?

`NOT_ESTABLISHED`. Hồ sơ không công bố một tỷ lệ GSDR khi chưa có independent denominator và causal verification phù hợp.

## Dataset có độc lập không?

Không. 73 groups là synthetic development dataset. 24 VALIDATION groups đã lộ trong development/model selection. Không có independent TEST hoặc R4.

## Model có dùng hidden label ở runtime không?

Không theo feature schema và runtime boundary đã kiểm tra. P1/P2 dùng public pre-replay features. Hidden reference chỉ dành cho evaluator tách biệt và không vào public bundle.

## N4 đã giải quyết ambiguity chưa?

Chỉ một phần. N4 có bounded controls, một abstention đúng và một authorized discriminator. Probe set không exhaustive và không có human adjudication.

## N6 có chạy không?

N6 v2 không chạy. Historical one-shot có 192 investigations, 564 SQL và adaptive final causal verification bằng 0. N6 product OFF.

## Demo có chạy trên PostgreSQL thật không?

Local product acceptance trước đó chạy trên synthetic PostgreSQL và browser. Public Reproducibility ZIP chỉ recorded-only. Clean extraction 16/16 không chứng minh full live PostgreSQL reproducibility.

## Reviewer độc lập đã xác nhận chưa?

Chưa. Reviewer count bằng 0. Packet Stage 1 chỉ là artefact chuẩn bị. B-I và G3-H blocked.

## Điểm mới của đề tài là gì?

Chỉ có một đóng góp tích hợp hẹp ở trạng thái `PROJECT_DESIGN`: kết hợp contract có version, typed identity, candidate-local evidence, same-snapshot replay, multi-constraint fail-closed verification và separation giữa ranking với verification authority. Global novelty chưa được kiểm chứng.

## Vì sao không có DOCX/PPTX?

Môi trường checkpoint không có quy trình Office build và visual QA được chấp nhận. Bộ nguồn Markdown/SVG đã đầy đủ để dựng ở môi trường khác. Không phát hành file Office chưa kiểm tra.

## Hồ sơ đã sẵn sàng nộp chưa?

Hồ sơ là `COMPETITION_CANDIDATE_PARTIAL_SCOPE`. Chủ dự án còn phải xác nhận điều lệ, thông tin thành viên, quyền asset, disclosure, build Office và submission.
