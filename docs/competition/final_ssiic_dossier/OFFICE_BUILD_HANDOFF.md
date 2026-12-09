# Handoff dựng Word và PowerPoint

## Trạng thái

`BLOCKED` Checkpoint này không phát hành DOCX/PPTX vì chưa có quy trình dựng và visual-QA Office được chấp nhận trong môi trường hiện tại. Không tiếp tục thử toolchain không khả dụng.

## Word

1. Dùng `REPORT_FINAL_VI.md` làm nội dung chính.
2. Chèn `ABSTRACT_VI_EN.md`, `REFERENCES.md`, `DATA_CARD.md`, `MODEL_CARD.md`, `LIMITATIONS.md` và `SCIENTIFIC_CLAIM_REGISTER.md` theo phụ lục.
3. Chèn SVG trong `figures/` ở đúng mục, giữ caption và source note.
4. Kiểm tra font tiếng Việt, table wrapping, heading hierarchy, page breaks, mục lục, số hình và số bảng.
5. Xuất PDF từ chính DOCX đã QA. Không dùng PDF lịch sử thay cho bản cuối.

## PowerPoint

1. Dựng theo `PRESENTATION_FINAL.md` và `SPEAKER_NOTES.md`.
2. Giữ các biểu đồ editable nếu dựng lại từ CSV. Có thể dùng SVG nguồn nếu không cần chỉnh dữ liệu.
3. Mỗi slide phải có source note trỏ đến run artefact hoặc source ID.
4. Không dùng tiêu đề suy diễn superiority. Không gọi 192 cells là executions.
5. Kiểm tra từng slide ở kích thước trình chiếu, sau đó kiểm tra speaker notes trong file đã lưu.

## Acceptance ngoài môi trường hiện tại

- DOCX mở không repair, mục lục cập nhật được và PDF export không mất chữ.
- PPTX mở không repair, không clipping/overlap và notes tồn tại.
- Mọi số trong bảng/biểu đồ khớp CSV/JSON nguồn.
- Reviewer/custodian blockers vẫn hiển thị.
- Chủ dự án xác nhận điều lệ, tác giả, asset rights và disclosure trước submission.
