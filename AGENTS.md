# DataSentinel: quy tắc bất biến cho tác nhân

Áp dụng cho toàn repository.

## Toàn vẹn nghiên cứu

- Không bịa nguồn, DOI, giấy phép, dữ liệu, kết quả chạy, số đo, phản hồi hay tính mới.
- Mọi phát biểu phải mang một trong các trạng thái: `SOURCE_VERIFIED`, `PROJECT_DESIGN`, `HYPOTHESIS`, `MEASURED`, `NOT_VERIFIED`, `BLOCKED`, `OUT_OF_SCOPE`.
- Không khẳng định ưu thế hoặc tính mới toàn cầu. Kết luận công khai phải trỏ tới source ID hoặc run ID.
- Giữ cả kết quả bất lợi và ca bị loại; không sửa dữ liệu/kết quả để vượt ngưỡng.

## Dữ liệu và oracle

- Không gọi dataset là đã tải, đã kiểm tra hoặc đủ huấn luyện nếu chưa có file, hash, manifest và kiểm tra tương ứng.
- Không fit model trước khi `G-ML-DATA` đạt ít nhất R3. Không dùng model trong sản phẩm chính trước `G-ML-MODEL PASS`.
- Runtime không được import hoặc đọc generator/evaluator, nhãn riêng, split test riêng, pristine output, tên file/ID tiết lộ đáp án hay kết quả replay hậu nghiệm.
- Chia tập theo incident và cụm phụ thuộc cấp cao (parent case, template, cohort, pipeline); cấm random split candidate rows.
- Nhãn nguyên nhân phải do evaluator độc lập xác minh. Nhãn tự nhiên chưa phân xử là `UNKNOWN`; không dùng LLM làm gold label.

## An toàn

- Source DB chỉ đọc, quyền tối thiểu. Mọi replay/sửa chữa chỉ trong sandbox cục bộ dùng credential tách biệt.
- Không ghi production, không public deploy, không paid API/cloud, không push, không tải/redistribute dữ liệu ngoài khi chưa xác minh quyền và chưa có phê duyệt cần thiết.
- Không đưa record doanh nghiệp, PII, secret, credential, raw restricted data hoặc hidden answers ra dịch vụ ngoài.
- `UNKNOWN` không phải `PASS`; parser SQL không phải biên bảo mật hoàn chỉnh.

## Thứ tự gate

`G0 -> G1 -> G2 -> G3 -> G4 -> G-ML-DATA -> G-ML-MODEL -> G-PROBE (có điều kiện) -> G5 -> G6`.

Khi gate thất bại, dừng phần phụ thuộc nhưng tiếp tục việc cục bộ an toàn và độc lập. N5 là nghiên cứu LTR có điều kiện; N6 chỉ triển khai sau core ổn định. BCRV xác minh quyết định, ranker chỉ sắp hạng.

## Báo cáo

- Cập nhật `docs/STATUS.md`, `docs/DECISIONS.md`, manifest và claim register tại mỗi checkpoint.
- Ghi lệnh thật, exit code, test count, hash, denominator, giới hạn và trạng thái gate. Không biến proposal thành kết quả đo.
- Tài liệu hướng người dùng và báo cáo cuộc thi viết bằng tiếng Việt rõ ràng.

## Batch 02 / spec 1.1

- Preserve BCRV and N1-N4. N5 is supervised learning-to-rank with LightGBM Ranker; N6 is conditional adaptive budgeted test selection.
- DS-RCA requires independently verified causal labels. Dataset checks run from R0 through R4, with leakage controls and grouping by incident and pipeline.
- Do not train before `G-ML-DATA PASS`; do not use a model in the main product before `G-ML-MODEL PASS`.
- Preserve strong baselines, multi-constraint verification, and all experimental results including unfavorable and failed runs.

## Batch 04 invariants

- Dynamic candidates must be derived from observable inputs and typed graph locations; do not restore the fixed five-family catalogue as runtime output.
- Report object, mechanism and joint candidate recall separately, including misses and non-observable faults.
- Replay must reset candidate state, use only the sandbox role, enforce query limits and never read pristine/gold output.
- A clean control is not the same as a non-observable injected fault. D0 measures observable discrepancy unless explicitly evaluated against fault presence.
- G3 remains PARTIAL until the frozen 40-60-case smoke holdout, common-pool D0/B1/B2/B3/B4/P0 matrix and real independent review exist.

## Batch 05 invariants

- `runs/20261203_batch05/FROZEN_LOCK.json` locks the Batch 05 code, protocol, budgets, graphs and holdout hashes. Never edit those frozen inputs; create a new version/run.
- Report candidate recall separately for all injected, observable, identifiable, observable-and-identifiable and ambiguous-plausible denominators.
- Runtime prediction must precede evaluator scoring. Private labels, evaluator code and gold/pristine outputs must not enter the runtime mount.
- Preserve the adverse result that P0 scored below B1 and B2 on the registered frozen-holdout primary metric.
- Batch 05 remains `NOT_REVIEWED`; do not mark G3 PASS without a genuine independent human review.

## Batch 06 invariants

- Keep Batch 05 frozen artifacts immutable. Post-hoc labels opened for failure analysis make that holdout `EXPOSED_FOR_ERROR_ANALYSIS`; it may not be reused as an independent ML or confirmatory test.
- The frozen `grounded_safe_outcome` is a 50-case scenario-decision composite, not spec-defined GSDR. D0 has no RCA/GSDR; B1/B2 have no replay verification.
- Do not call an in-memory delta transformation PostgreSQL replay. Execution type and provenance must be explicit; timeout or missing required evidence cannot silently yield grounded verification.
- `HUMAN_REVIEW_PENDING` remains true and review count remains zero until real independent people submit locked blind forms.
- Use `docs/HANDOVER_POLICY.md`: GitHub-first only to a verified PRIVATE destination after explicit allowlist/security/license/oracle/size checks; otherwise retain a local checkpoint or validated lightweight ZIP fallback. Never stage private labels, future gold, blind answers, raw restricted data, secrets, external repos, caches or environments.

## Batch 07 invariants

- Batch 01–06 code/results/freeze remain historical and immutable. New genuine execution work stays versioned under `bcrv_v2`, generator/evaluator v2 and run `20261203_batch07`.
- A receipt is valid only when issued by the PostgreSQL boundary and bound to run/incident/candidate/snapshot/result. Required failure, timeout, unavailable DB or missing evidence cannot produce `VERIFIED_IN_SCOPE`.
- Never use Batch 05 simulated deltas as SQL-verification evidence. Its exposed holdout cannot be reused for tuning, ML or confirmation.
- DS-RCA v2 is R2 development canary only until grouped freeze/holdout, leakage controls and independent adjudication exist. Private labels stay out of runtime/Git/ZIP.
- G3, G4, G-ML-DATA and G-ML-MODEL remain closed as documented; no N5 training and no N6 implementation.


## Batch 08 invariants

- Runtime chẩn đoán không được nhận hoặc suy ra đáp án từ private label, evaluator registry, clean snapshot, correct mechanism, preselected candidate, patch hoặc reference riêng.
- Chỉ broker tin cậy được giữ diagnosis credential và signing key. Runtime không có DSN/password; không có endpoint SQL tùy ý.
- Signature hợp lệ chỉ là điều kiện cần. Receipt phải khớp plan inventory, action role, template/patch, run/incident/candidate, snapshot, backend và transaction mode.
- Target chỉ được gọi recovered khi trước đó thực sự discrepant và toàn bộ cohort/key được so với independent contract evidence. No-op, target đã đúng, missing cohort và unknown target không được verify.
- Patch supported phải bind exact operator/mechanism, giữ context ngoài scope và reject full replacement/SUM DISTINCT generic. Unsupported mechanism phải abstain.
- 08A technical pass không làm G3 pass. 08B cần 25+ diverse development worlds, fair matrix, holdout mới và human review; không dùng 6-case engineering lane làm benchmark.

## Batch 09 invariants

- `FULL_RELATIONAL` không tự chứng minh uniqueness; mọi alternative phải được exclude/reject bằng evidence có ID hoặc giữ trạng thái chưa kiểm tra.
- Verdict CLEAN phải xét toàn bộ metric contract. Target đúng nhưng KPI liên quan sai là `TARGET_CLEAN_OTHER_DISCREPANCY`, không phải CLEAN hay recovered.
- Runtime chỉ nối broker qua network riêng, không có DB route/credential. Broker chọn incident role và registered plan; không nhận arbitrary SQL/verdict từ caller.
- Lane v4 hiện chỉ support F03 composite two-child fan-out. F01/F02/F04/F05, unsupported SQL grammar và unresolved lineage phải abstain, không được đổi thành verified.
- Ba world/bốn incident Batch 09 là exposed engineering tests, không phải DS-RCA v3 benchmark/holdout. Không nhân ID/schema/seed để tuyên bố đạt 25 independent worlds.
- G3/G4/G-ML-DATA/G-ML-MODEL/G-PROBE giữ đóng như báo cáo Batch 09; không training N5, không N6, không deployment.

## Batch 10 invariants

- Không khôi phục `alternative_policy` hay đáp án riêng vào broker registry. Mọi candidate, alternative và evidence dùng cho verdict phải phát sinh từ public artifact/contract và action plan đã bind.
- `FULL_RELATIONAL` là scope duy nhất được verifier v4 hỗ trợ; `AGGREGATES_ONLY`, evidence thiếu/invented, changed no-op hoặc inventory không đầy đủ phải fail closed.
- F03 local patch chỉ hợp lệ cho exact supported grammar; SQL lệch filter/join/grain/projection/lineage phải abstain. F01/F02/F04/F05 chưa có safe repair runtime.
- Development set 25 parent world và evaluator tự động không phải holdout, R3 hay human adjudication. Chỉ có 8 structural template; giữ hạn chế này trong mọi báo cáo.
- B2 13/13 là development result, không phải bằng chứng generalization. P0 verified 0/5 replay vì ambiguity; không được chọn riêng B3/B4 5/5 để tuyên bố superiority.
- MVP chỉ chạy cục bộ qua broker thật, không có DB route/credential và không phải G5/deployment. A31 còn partial cho tới khi có durable session authorization và ledger recovery.
- Không tạo holdout, training N5 hay triển khai N6 từ Batch 10. GSDR tiếp tục `NOT_ESTABLISHED`; `NO_SUPERIORITY_DEMONSTRATED`.

## Batch 11 invariants

- Runtime detection phải bind exact receipt plan, schema/cohort/metric và phân biệt SQL discrepancy với upstream event integrity; không thấy sai lệch SQL không chứng minh dữ liệu đầy đủ.
- DS-RCA v5 gồm 28 exposed development world, không phải holdout/R3. Private labels, base world, signing/client secret và SQLite ledger không vào Git/ZIP/runtime.
- Evaluator tự động chỉ đọc độc lập không phải human adjudication. Reviewer count giữ 0 cho tới khi người thật nộp form đã khóa; AI không được ghi là reviewer.
- Durable session/token/ledger và MVP chỉ đạt supported local scope. MVP không có DB route/credential, mỗi diagnose mở session mới và không làm G5 PASS.
- Giữ kết quả bất lợi: hai exact candidate miss, B3/B4 bằng nhau, P0 verified 0, GSDR chưa thiết lập và không có superiority.
- Không tạo holdout, train N5, mở N6 hoặc deploy từ Batch 11 khi G3/G-ML-DATA còn đóng.

## Batch 12 invariants

- Giữ engine `bcrv_v4`; không đổi nghĩa `VERIFIED_IN_SCOPE` để tăng coverage. Safe local repair không tự chứng minh upstream completeness hoặc unique cause.
- Chỉ bundle event evidence bind đủ source/authorization/role/object/key/snapshot/cohort/time và phủ mọi relation khai báo mới được dùng làm discriminator. SHA-256 content digest không phải external source authentication.
- Focused v6 có 8 exposed synthetic development world và 2 public-identifiable target-wrong case; không phải holdout, R3, statistical independence hay generalization.
- Giữ mọi kết quả bất lợi: ba target-wrong ca evidence vắng/thiếu/xung đột phải `SUPPORTED_NOT_UNIQUE`; target-clean không được gọi recovered.
- Reviewer count giữ 0 cho tới khi có form Stage 1 của người thật đã khóa hash. Stage 1 không chứa rank/verdict/patch/private label; không tự mở Stage 2.
- P0 recommendation GO chỉ là tiếp tục đánh giá độc lập trong exact F03 scope. GSDR chưa thiết lập, không superiority, G3/G4/G-ML/N6/G5 không tự nâng.


## Batch 13 checkpoint — 2026-12-04

A39–A41 được sửa theo phạm vi synthetic ledger/broker PG inventory và prediction-independent evaluator; 13A/13B PARTIAL, review 0. 13 ca/8 parent groups, 2/2 eligible confirmed, coverage 2/13; không superiority/GSDR. N4 equivalence NOT_ESTABLISHED, full baseline matrix NOT_RUN. Demo B12 cũ vẫn chạy; chưa nối B13 UI. Human review và owner protocol approval là checkpoint tiếp theo, không mở holdout/ML/N6/deploy hoặc nâng gate. Chi tiết docs/research/batch13_report.md và batch13_protocol_draft.md.

Batch13 overrides raw-manifest trust in Batch12: caller expected/observed lists never establish integrity. Source keys do not establish amount/status integrity. Ledger/labels/private worlds/reviewer mapping stay out of Git and technical ZIP.

## Batch 13 pre-review closure — 2026-12-04

## Batch 14 invariants

- G3 is split into G3-T, G3-A and G3-H. A bounded synthetic PostgreSQL pilot may pass G3-T/G3-A while G3-H and overall G3 remain partial until real independent human review.
- Batch14 v2 is 48 exposed synthetic development cases grouped by parent world/dependency group. Runtime never mounts private labels, worlds or evaluator code; eligibility is frozen before prediction.
- Preserve the measured matrix and adverse attempts: D0 48/48, B1/B2 18/18 on 18 eligible, B3/B4 20/48, P0 10/48, harmful controls 0/8 false accepts, GSDR NOT_ESTABLISHED and NO_SUPERIORITY_DEMONSTRATED.
- N4 equivalence is only over its pre-registered non-exhaustive probe set. It does not establish universal causal equivalence or human labels.
- Do not train ML, open N6, create a confirmatory holdout, deploy, or mark G5/G6/G3 overall PASS from Batch14. Human reviewer count remains zero.

READY_FOR_HUMAN_REVIEW_AND_OWNER_PROTOCOL_APPROVAL. Reviewer v2 bổ sung original sealed expected ledger theo chỉ thị user, chỉ trong gói reviewer; technical ZIP không chứa private ledger/labels. 21 ca/11 original source records verified; human reviewers 0, protocol v2 DRAFT_PENDING_OWNER_APPROVAL. MVP B13 riêng localhost:18083 đã smoke 8/8 (13 ca, 161 actual receipts); Batch12 vẫn riêng. Không thay frozen runs/gates, không Batch14/holdout/ML/N6/deploy. Chi tiết docs/research/batch13_prereview_closure_report.md và batch13_protocol_prereview_v2.md.
