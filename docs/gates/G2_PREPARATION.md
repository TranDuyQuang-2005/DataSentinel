# G2 preparation

Status: `READY_TO_START`, not `PASS`.

Entry evidence from G1 on 2026-12-03:

- the PostgreSQL reference query exited 0 and matched the registered M01-M05 fixture values;
- the source hash remained `0a752b6a9df199509fe7d4c0a985ed4e` across sandbox mutation;
- all 8 tested runtime write/DDL operations were denied;
- metadata and sandbox writes succeeded;
- the sandbox-to-source network probe was blocked;
- the runtime role observation was `ds_runtime|f|f|f|f|t`.

G2 may now integrate the reference pipeline against the versioned metric contract. It must preserve the Python/SQLite oracle, explicit null/missing semantics, negative fixtures, reproducible run manifests, and the three database boundaries. This document does not claim that G2 implementation or acceptance has occurred.
