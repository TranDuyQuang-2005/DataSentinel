# GitHub snapshot provenance

Trạng thái: `MEASURED` đối với hash/path local sau khi validation hoàn tất;
`BLOCKED` đối với remote cho tới khi GitHub authentication và Private visibility được
xác minh.

## Nguồn

- Repository local: `E:\DataSentinel`.
- Source commit khoa học: `db278d7a510f965a8c71062caf5e4cda259df2cd`.
- Source annotated tag: `algorithmic-completion-release-20261209.2`.
- Frozen SSIIC commit được bảo toàn local:
  `6addcc94af07dd74f2a3740f2e2b0a31679b7acf`.
- Working-tree file của chủ dự án
  `docs/research/prerelease_closure_v2_initial_audit.md` không được copy, sửa, stage,
  stash hoặc reset.

## Quyết định lịch sử

Original reachable history không đủ điều kiện upload. Kiểm toán tìm thấy:

- module khai báo chứa design-time private reference/holdout content;
- committed technical/reviewer ZIP;
- committed SQLite resource ledger;
- historical frozen/holdout/evaluator artefacts không phù hợp source backup.

Do đó snapshot dùng independent one-root history. Original repository và 50 local tag
giữ nguyên. Không filter-branch, rebase, force push hoặc xóa object/tag.

## Model

- P1 Logistic: 2.186 byte; SHA-256
  `8c92deba157d423f6fbab2c7c3483a5b0ece535602b14fa7af6755a3017e626f`.
- P2 LightGBM Ranker: 54.265 byte; SHA-256
  `de98bcd614ad387a47057d28d60db0c7a173c7d3a82b5f2ee79ad6fb9eef864b`.

Hai model được giữ nguyên, không retrain/update. Chúng chỉ hỗ trợ ranking và không có
quyền phát hành verification verdict.

## Giới hạn claim

- Dataset lịch sử: 73 strict-usable groups, 49 TRAIN/24 VALIDATION, 191 causal labels,
  16 feature.
- Fresh scored groups: 0; GSDR `NOT_ESTABLISHED`.
- N4 `PARTIAL`; N6 `OFF`; `NO_SUPERIORITY_DEMONSTRATED`.
- Independent reviewer/custodian: 0; G3-H/B-I `BLOCKED`.
- Snapshot không chứng minh production readiness, independent evaluation hoặc public
  redistribution rights.

