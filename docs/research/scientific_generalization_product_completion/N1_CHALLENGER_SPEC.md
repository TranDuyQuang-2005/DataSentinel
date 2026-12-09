# Đặc tả N1 challenger

`PROJECT_DESIGN` — challenger kết hợp technical score với typed roles/objects, evidence declaration, grain/cardinality mismatch, predicate mismatch và unresolved-location penalty. Chỉ dùng pre-replay public fields; không đọc expected family, mutation ID, reference identity, replay result hoặc gold label. Challenger chỉ sắp hạng, P0/broker giữ verification.
