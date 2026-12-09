# API contract design — chưa triển khai

Trạng thái `PROJECT_DESIGN`; không đánh dấu G5 PASS. Mọi response phải có `run_id`, `status`, `errors`, `provenance` và không được giả trạng thái hoàn tất.

| Method/path | Mục đích | Ràng buộc chính |
|---|---|---|
| `GET /health` | sức khỏe tiến trình | không suy ra DB/replay healthy nếu chưa probe |
| `GET /connectors/{id}/status` | trạng thái source/metadata/sandbox | redacted; không trả credential |
| `GET /contracts` / `GET /contracts/{id}` | contract/version | immutable version reference |
| `POST /contracts/{id}/validate` | validate config | schema + authorization |
| `POST /checks` / `GET /checks/{id}` | bounded rule check | idempotency key, timeout |
| `GET /incidents` / `GET /incidents/{id}` | incident thật | pagination; unknown/error explicit |
| `POST /incidents/{id}/diagnoses` | chạy candidate/evidence | public observations only; bounded budget |
| `GET /diagnoses/{id}/graph` | typed graph/impact | unresolved nodes explicit |
| `POST /diagnoses/{id}/replays` | sandbox replay | allowlisted intervention, state transition, no source route |
| `GET /replays/{id}` | kết quả replay/check | execution type phải là POSTGRESQL/SIMULATION/NOT_RUN |
| `POST /reviews` | human review submission | reviewer identity/disclosure, immutable blind packet hash |
| `GET /experiments/{run_id}` | summary thực nghiệm | chỉ đọc artifact đã xác minh |

State machine tối thiểu: `DETECTED -> CANDIDATES_READY -> EVIDENCE_PARTIAL|EVIDENCE_READY -> REPLAY_PENDING -> REPLAY_EXECUTED|REPLAY_FAILED -> VERIFIED|REJECTED|AMBIGUOUS|INSUFFICIENT_EVIDENCE`. Không cho phép `QUERY_TIMEOUT` đi thẳng tới `VERIFIED` khi query là bằng chứng bắt buộc.

