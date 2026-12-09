# DataSentinel - báo cáo cuối cho ứng viên SSIIC phạm vi một phần

## 1. Tuyên bố phạm vi

DataSentinel giữ nguyên BCRV/P0 và sáu hướng N1-N6. Checkpoint này đóng băng sản phẩm và hồ sơ tại trạng thái `COMPETITION_CANDIDATE_PARTIAL_SCOPE`. Tất cả kết quả khoa học trong báo cáo thuộc synthetic development hoặc exposed engineering scope. Không có third-party independent evaluation, confirmatory evaluation, production deployment hoặc human adjudication.

## 2. Bài toán và thiết kế

`PROJECT_DESIGN` DataSentinel chẩn đoán sai lệch KPI bằng contract nghiệp vụ có version, typed lineage, candidate động và replay PostgreSQL trong sandbox. Broker tạo receipt bind run, incident, candidate, snapshot, action và kết quả. BCRV/P0 chỉ xác nhận khi target phục hồi, protected constraints đạt, evidence hợp lệ và nguyên nhân cạnh tranh đã được xử lý theo scope hỗ trợ.

P1 Logistic Regression và P2 LightGBM Ranker chỉ sắp hạng candidate. Hai model không có credential chẩn đoán, không tạo causal proof và không đặt verdict. P0/BCRV cùng broker giữ verification authority. N6 tiếp tục tắt.

## 3. Câu hỏi nghiên cứu và baseline

| Ký hiệu | Định nghĩa có hiệu lực |
|---|---|
| D0 | Detection only trên KPI/contract đã đăng ký. |
| B1 | Strong typed technical lineage và rule evidence, không replay. |
| B2 | B1 cộng business/metric context có version, không replay. |
| B3 | Target-only replay trên candidate đầu theo investigation order. |
| B4 | Fixed multi-constraint replay trên full shared evidence. |
| P0 | Deterministic BCRV verifier, là mặc định sản phẩm. |
| P1 | Frozen Logistic ranking cộng cùng verifier P0/BCRV. |
| P2 | Frozen LightGBM ranking cộng cùng verifier P0/BCRV. |

| RQ | Nội dung | Trạng thái cuối |
|---|---|---|
| RQ1 | Business context thay đổi localization so với typed technical baseline như thế nào? | `MEASURED_DEVELOPMENT`: B1 16/24, B2 9/24 Recall@1. Kết quả B2 bất lợi. |
| RQ2 | Multi-constraint verification có chặn harmful target-only repair không? | `MEASURED_EXPOSED_CONTROLS`: lane N3 riêng B3 3/3 harmful accepts, B4/P0 0/3. |
| RQ3 | Hệ thống xử lý observational ambiguity và abstention ra sao? | `PARTIAL`: bounded controls, không có universal equivalence hoặc human label. |
| RQ4 | Contract/configuration chuyển được qua cấu trúc mới tới mức nào? | `PARTIAL`: hai exposed structures, vẫn cần trusted connector/plan/compiler code. |
| RQ5 | Frozen ranking thay đổi thứ tự điều tra và final verification ra sao? | `PASS_RANKING_ONLY`: P2 19/24, P0/P1 16/24 Recall@1. Final verification benefit chưa được thiết lập. |
| RQ6 | Adaptive budgeted probing mang lại cost-utility nào? | `NOT_RUN_CURRENT`: N6 v2 không chạy. Historical adverse result được giữ và product OFF. |

## 4. Dữ liệu và gate

`MEASURED` Dataset development có 73 strict-usable groups, split theo incident và canonical dependency component thành 49 TRAIN, 24 VALIDATION. VALIDATION đã tham gia development/model selection, nên không phải independent TEST. Không có R4/confirmatory set được mở.

`MEASURED` Frozen P1/P2 giữ nguyên hash, số lần fit/retrain/update trong chương trình bằng 0. P0 và verifier không thay đổi.

## 5. Common-pool development

Ma trận có 24 incident groups và 8 methods, tạo 192 accounting cells. Chỉ 24 actual broker receipt graphs được thực thi cho verification, sau đó B3/B4/P0/P1/P2 tạo 120 policy cells trên shared evidence. Do đó, 192 cells không phải 192 independent executions và 120 verification cells không phải 120 broker runs.

| Method | Recall@1 | Recall@3 | MRR | Exact operator verification | Object identity |
|---|---:|---:|---:|---:|---:|
| B1 | 16/24 | 24/24 | 0.8333 | Không áp dụng | Không áp dụng |
| B2 | 9/24 | 24/24 | 0.6667 | Không áp dụng | Không áp dụng |
| B3 | 16/24 | 24/24 | 0.8333 | 16/24 | 13/21 |
| B4 | 14/24 | 24/24 | 0.7917 | 24/24 | 21/21 |
| P0 | 16/24 | 24/24 | 0.8333 | 24/24 | 21/21 |
| P1 | 16/24 | 24/24 | 0.8333 | 24/24 | 21/21 |
| P2 | 19/24 | 24/24 | 0.8958 | 24/24 | 21/21 |

`MEASURED` B2 9/24 là kết quả bất lợi và thấp hơn B1. `MEASURED` P2 tăng ranking Recall@1 lên 19/24. `NOT_VERIFIED` P2 chưa chứng minh cải thiện final verification vì ranking order không thay đổi receipt execution trong thiết kế shared-receipt này.

`MEASURED` B3 chỉ đánh giá candidate đầu bằng target-only policy. B4/P0/P1/P2 dùng full shared evidence. Vì investigation scope khác nhau, không được quy toàn bộ khoảng cách 16/24 và 24/24 cho protected constraints.

`MEASURED` D0 đạt 24/24 trên cohort đã khóa gồm causal-positive incidents. Con số này xác nhận detection trong cohort dương, không phải accuracy trên mọi trạng thái vận hành.

## 6. N3, N4 và N6

`MEASURED` Lane N3 có ba broker executions, mỗi execution tạo receipt graph dùng chung cho B3, B4 và P0. Chín policy rows không phải chín independent executions. B3 target-only chấp nhận 3/3 harmful repairs. B4 và P0 chấp nhận 0/3. Lane này cô lập cơ chế multi-constraint tốt hơn common-pool vì các policy đánh giá cùng một harmful intervention.

`PARTIAL` N4 có một initial abstention đúng trên bounded equivalent pair, một authorized discriminator tách được pair và 0/1 false abstention trên control đã đăng ký. Probe set không exhaustive, không có human adjudication và không thiết lập universal causal equivalence.

`NOT_RUN` N6 v2 không chạy do cohort/reference mismatch. Historical one-shot có 192 investigations, 564 SQL và adaptive final causal verification bằng 0. Kết quả bất lợi được giữ nguyên. Không fit policy, không bật N6.

## 7. Sản phẩm và demo

`MEASURED` Entrypoint chính thức `scripts/datasentinel_demo.py` hỗ trợ `setup`, `start`, `status`, `smoke`, `stop`. Browser acceptance cục bộ đã hoàn thành live scan, candidate generation, P0 diagnosis, Impact query và evidence export trên synthetic PostgreSQL. API chỉ nhận handle đã đăng ký, không nhận arbitrary SQL hoặc credential.

`MEASURED` Impact Analysis dùng report query riêng để đo affected và unaffected scope. Nó không suy impact từ verdict. Demo bind loopback và không phải deployment.

## 8. Reproducibility và bằng chứng

`MEASURED` Technical regression tại checkpoint trước đạt 578 pass, 32 skip, 0 fail; targeted regression 41/41. Public Reproducibility ZIP đạt 16/16 clean-extraction checks, nạp đúng frozen model hashes và khởi động recorded-only loopback surface.

`NOT_VERIFIED` Clean extraction 16/16 không phải full live PostgreSQL reproducibility hoặc full research reproducibility. Private reference scorer, labels, signing secrets và private worlds bị loại có chủ đích.

Technical ZIP và Reproducibility ZIP có thể khác raw bytes ở line endings hoặc frozen evidence representation. Khác biệt đó phải được mô tả và hash riêng, không được chuẩn hóa lại frozen evidence để làm hai ZIP giống nhau.

## 9. Reviewer và custody

`MEASURED` Packet Stage 1 có 28 exposed synthetic development cases và 112 observation receipts đã tồn tại, với manifest ghi không có engine outcome, patch/replay hoặc private labels. Packet 8 case khác bị loại khỏi gói cuối vì identifier gợi family/mechanism.

`BLOCKED` Human reviewer count bằng 0. Independent custodian chưa được xác minh. B-I và G3-H tiếp tục blocked. Packet reviewer chỉ là workflow chuẩn bị, không phải human review hoặc independent custody.

## 10. Vị thế đóng góp

`PROJECT_DESIGN` Đóng góp hẹp cần đánh giá là việc tích hợp contract có version, typed object identity, candidate-local evidence, same-snapshot replay, multi-constraint fail-closed verification và separation giữa ranking với verification authority.

Business semantics, metric contracts, lineage, query causality, learning-to-rank và active probing đều có prior art. `NOT_VERIFIED` DataSentinel không có claim world-first, global novelty hoặc superiority.

## 11. Kết luận

`MEASURED` DataSentinel đã có một local synthetic product flow và development evidence có denominator rõ. P2 cho ranking Recall@1 cao hơn P0 trên 24 exposed validation groups. BCRV multi-constraint từ chối ba harmful repairs trong N3 controls.

`NOT_VERIFIED` GSDR, final verification improvement từ P2, external generalization, production safety và superiority chưa được thiết lập. N4 giữ `PARTIAL`, N6 v2 `NOT_RUN`, N6 product OFF. Ứng viên dự thi được chốt ở `COMPETITION_CANDIDATE_PARTIAL_SCOPE` và chương trình hữu hạn kết thúc tại checkpoint bàn giao này.
