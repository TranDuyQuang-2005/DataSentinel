# Data card - frozen development dataset

Trạng thái: `MEASURED_DEVELOPMENT_ONLY`

| Thuộc tính | Giá trị | Diễn giải |
|---|---:|---|
| Strict-usable groups | 73 | Synthetic development groups do dự án sở hữu. |
| TRAIN | 49 | Split theo incident và canonical dependency component. |
| VALIDATION | 24 | Exposed development validation, không phải independent TEST. |
| TRAIN components | 5 | Canonical component grouping hiện hành. |
| VALIDATION components | 3 | Không overlap với TRAIN trong graph hiện hành. |
| Candidate present | 24/24 | Trên locked VALIDATION inventory. |
| Independent TEST / R4 | 0 | Không mở trong chương trình này. |
| Benchmark mới | 0 | Final freeze không tạo dữ liệu. |

## Admission và provenance

`MEASURED` Inventory 24 VALIDATION groups bind parent world, snapshot, mutation provenance, candidate identity, feature schema, rights status và frozen model hashes trước execution. Candidate absence không loại incident khỏi denominator.

`MEASURED` Common-pool classification là `EXPOSED_R3_VALIDATION_DEVELOPMENT_NOT_INDEPENDENT_NOT_CONFIRMATORY`.

`NOT_VERIFIED` Dataset không chứng minh external generalization, production distribution hoặc independent causal labels. Olist, OTEB, BPI, Jaffle output và restricted data không thuộc dataset này.

## Dữ liệu riêng và giới hạn phát hành

`BLOCKED` Private causal reference store, hidden labels, signing keys, private worlds và reviewer mapping không vào Git, Competition Package, Technical ZIP hoặc Reproducibility ZIP công khai.

`PROJECT_DESIGN` Reviewer Stage 1 chỉ nhận public observations/contract evidence đã khử engine outcome. Human reviewer phải tự điền và khóa hash form.
