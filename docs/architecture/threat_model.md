# Threat model ban đầu

| Tài sản/biên | Rủi ro | Kiểm soát bắt buộc | Hiện trạng |
|---|---|---|---|
| Source DB | ghi/xóa ngoài ý muốn | read-only role, allowlist schema, denied-write tests | `NOT_IMPLEMENTED` |
| Metadata DB | secret/PII trong log/export | redaction, schema validation, separate credential | `NOT_IMPLEMENTED` |
| Sandbox | thoát mạng/đụng source | separate credential/network/volume, reset, timeout | `NOT_IMPLEMENTED` |
| SQL tool | multi-statement/DDL/file/FDW/dblink | trusted templates, AST checks, DB privilege; parser không đủ | `NOT_IMPLEMENTED` |
| Evaluator oracle | label/gold leak | process/path/import isolation, sanitized IDs, negative tests | `DESIGNED_NOT_IMPLEMENTED` |
| ML artifacts | poisoned/untrusted serialization/schema mismatch | native trusted format, hash/schema/version check, P0 fallback | `NOT_APPLICABLE_NO_MODEL` |

Không public deploy. External LLM không được nhận source rows; paid API/cloud cần phê duyệt riêng.
