# Traceability crosswalk

| Yêu cầu | Code | Runtime evidence | Kết luận |
|---|---|---|---|
| Authority chống giả mạo | `research/gate_authority_v1.py` | `MODEL_ACTION_AUTHORIZATION.json` | PASS |
| Frozen ranker/fallback | `research/frozen_ranker_v1.py` | `P0_P1_P2_CANONICAL_RUNTIME_EVALUATION.json` | PASS |
| Broker order/permutation | `research/independent_engine_v1/broker.py` | `LOCKED_RUNTIME_OUTPUTS.json` | PASS |
| N1/N2 | `compile_full_scope_acceptance_results.py` | prediction lock + N2 correction | PASS_WITH_CORRECTION |
| N3 | `run_n3_protected_kpi_harmful_controls.py` | harmful correction | PASS_WITH_CORRECTION |
| N4 | canonical source-run control | `N1_N6_FULL_SCOPE_ACCEPTANCE.json` | PASS_CONTROL_SCOPE |
| N6 | `run_live_n6_probe_policies.py` | live policy evaluation | DEVELOPMENT_ONLY |
| Product/browser | canonical MVP + browser script | 18/18 + screenshots | PASS |
| Crash recovery | `run_product_crash_reconciliation.py` | 10/10 | PASS_LOCAL_SCOPE |
| Human/custody | reviewer packet | no real response/custodian | BLOCKED |
