# Chính sách bàn giao DataSentinel

Hiệu lực từ Batch 06: `GITHUB_FIRST_WITH_ZIP_FALLBACK`.

Chỉ commit/push vào đúng repository GitHub PRIVATE sau khi xác minh account, owner/repo, quyền push, visibility, remote compatibility, workflow safety, license, secrets, oracle boundary, file size và explicit allowlist. Không tạo repository public, không force/mirror/all push, không dùng `git add .` hoặc `git add -A` mù quáng.

Tuyệt đối loại khỏi Git và ZIP chia sẻ: secret/credential/.env thật; private/future holdout labels và evaluator oracle; blind-review answers; raw/restricted/unlicensed external data; PII; database dump; external repository; `.git`, environment, cache/build output, Docker volume/image; archive/binary không kiểm toán được. Private repository không thay thế quyền chia sẻ hay oracle isolation.

Ngưỡng review nội bộ: xem từng file trên 1 MiB; mặc định để generated/binary trên 10 MiB ngoài Git; không né giới hạn bằng chia nhỏ. External dataset chỉ version hóa provenance, license, hash, schema, count, quality audit và acquisition instruction trừ khi quyền redistribute đã rõ.

Mỗi checkpoint cần `docs/handover/REVIEW_INDEX.md`, manifest không tự hash chính nó, allowlist, measured sizes, largest files, exclusions/redactions, scan scope/limitations và staged-tree review. Receipt commit/tag/push nằm ngoài repo tại `E:\\DataSentinel_Exports` để tránh tự tham chiếu.

Trạng thái bàn giao hợp lệ: `LOCAL_CHECKPOINT_ONLY`, `BLOCKED_AUTH`, `BLOCKED_DESTINATION`, `BLOCKED_SECURITY`, `PUSH_FAILED`, hoặc `PUSH_VERIFIED`. Chỉ ghi `PUSH_VERIFIED` sau khi API/remote read-back xác nhận branch SHA, annotated tag và visibility PRIVATE. `PUSH_VERIFIED` không đồng nghĩa `CHATGPT_ACCESS_VERIFIED`.

ZIP chỉ tạo khi GitHub/ChatGPT access chưa dùng được, có supplement hợp lệ không phù hợp Git, hoặc người dùng yêu cầu snapshot. ZIP là allowlisted export, không phải toàn worktree; phải có manifest, hash, validation giải nén, no unsafe path/symlink và security/license/oracle filter. Không tự upload ZIP.


## Batch 13 checkpoint — 2026-12-04

A39–A41 được sửa theo phạm vi synthetic ledger/broker PG inventory và prediction-independent evaluator; 13A/13B PARTIAL, review 0. 13 ca/8 parent groups, 2/2 eligible confirmed, coverage 2/13; không superiority/GSDR. N4 equivalence NOT_ESTABLISHED, full baseline matrix NOT_RUN. Demo B12 cũ vẫn chạy; chưa nối B13 UI. Human review và owner protocol approval là checkpoint tiếp theo, không mở holdout/ML/N6/deploy hoặc nâng gate. Chi tiết docs/research/batch13_report.md và batch13_protocol_draft.md.
