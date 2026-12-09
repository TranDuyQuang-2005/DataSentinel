# GitHub checkpoint exclusions

Trạng thái: `MEASURED` cho snapshot local.

Các nhóm sau bị loại bằng allowlist, nhưng vẫn được bảo toàn trong repository/workspace
local ban đầu:

- toàn bộ original `.git` objects, commits, branches và historical tags;
- `.env`, `.secrets/`, `.state/`, `research/private/`, `data/private/`;
- `research/bounded_evaluation_v1.py`,
  `research/algorithmic_completion_v1/fresh_designs.py`,
  `research/advanced_research_v1/holdout.py` và reference/oracle modules tương đương;
- raw/restricted Olist hoặc derived row-level data;
- sealed holdout/pilot material, private mutation specs, gold labels, reviewer mappings;
- database dumps, resource-ledger SQLite, local runtime state;
- technical/reviewer handover ZIP, wheelhouse, generated office/PDF archives;
- bulk historical run directories và global registry payload lớn;
- file người dùng đang chỉnh sửa
  `docs/research/prerelease_closure_v2_initial_audit.md`;
- feature branches dự kiến; roadmap chỉ ghi nhận, không tạo branch rỗng.

Việc loại khỏi snapshot không thay đổi hoặc vô hiệu hóa bằng chứng lịch sử trên máy local.

