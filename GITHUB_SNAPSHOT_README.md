# DataSentinel — sanitized GitHub checkpoint snapshot

Trạng thái: `PROJECT_DESIGN` cho repository snapshot; các kết quả khoa học bên trong
giữ trạng thái được ghi tại tài liệu nguồn.

Snapshot này được chuẩn bị để sao lưu vào **GitHub Private** từ checkpoint local:

- Original source commit: `db278d7a510f965a8c71062caf5e4cda259df2cd`.
- Original annotated tag: `algorithmic-completion-release-20261209.2`.
- Original frozen SSIIC commit: `6addcc94af07dd74f2a3740f2e2b0a31679b7acf`.
- Snapshot type: `SANITIZED_SOURCE_SNAPSHOT_WITH_NEW_INDEPENDENT_HISTORY`.

Original Git history không được sao chép vì lịch sử reachable chứa design-time private
reference/holdout content, ZIP handover và SQLite ledger. Không artefact local nào bị xóa
hoặc rewrite. Snapshot này không được mô tả là original research commit.

Phạm vi gồm canonical engine/product, cấu hình runtime công khai, test regression đã
allowlist, tài liệu khoa học đã sanitize, kết quả aggregate nhỏ và hai frozen ranking
model. P0/BCRV giữ quyền verification; P1/P2 chỉ ranking; N6 OFF.

Không bao gồm raw Olist, private labels/worlds/reference stores, sealed material,
reviewer answers/mapping, credential/signing keys, database dumps, runtime state,
technical/reviewer ZIP hoặc original Git objects.

Xem:

- `docs/handover/GITHUB_SNAPSHOT_PROVENANCE.md`.
- `docs/handover/GITHUB_CHECKPOINT_EXCLUSIONS.md`.
- `docs/handover/GITHUB_CHECKPOINT_ALLOWLIST.txt`.
- `docs/DEVELOPMENT_ROADMAP.md`.

