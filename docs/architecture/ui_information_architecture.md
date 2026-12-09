# UI information architecture — chưa triển khai

Trạng thái `PROJECT_DESIGN`.

1. Overview: số liệu thật theo run ID; trạng thái unknown/error; không mock chart.
2. Data source & contracts: connector read-only, schema profile, metric contract version, business mapping.
3. Incident list/detail: symptom, rule, eligible scope, detection vs fault-presence distinction.
4. Investigation: typed lineage, unresolved nodes, ranked candidates, observable evidence, budget/errors.
5. Replay compare: execution type nổi bật; before/after; target và independent controls; reset/isolation proof.
6. Review: blind packet version, reviewer submission state, disagreement/adjudication; không lộ gold trước review.
7. Experiment results: task-specific metrics, denominator, failures, negative results, run/hash.

Badge bắt buộc: `SYNTHETIC`, `PUBLIC_DATA`, `SIMULATION`, `POSTGRESQL_EXECUTED`, `NOT_RUN`, `UNKNOWN`, `EXPOSED_FOR_ERROR_ANALYSIS`. UI không được gọi simulation là verified sandbox execution.

