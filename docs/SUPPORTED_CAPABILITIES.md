# Supported capabilities

| Capability | Status | Boundary |
| --- | --- | --- |
| PostgreSQL source onboarding | `MEASURED` | Registered local, read-only scope |
| DuckDB source onboarding | `MEASURED` | Approved local file scope |
| Parquet source onboarding | `MEASURED` | Approved local file scope via DuckDB |
| Business metric and rule configuration | `MEASURED` | Contract fields supported by the UI |
| Manual data check | `MEASURED` | Detection; RCA only when eligible |
| Scheduled monitoring | `MEASURED` | Local worker and bounded interval |
| Incident management | `MEASURED` | Local product state |
| Evidence and notification rendering | `MEASURED` | In-app output only |
| P0/BCRV verification | `MEASURED` | Supported contract/lineage paths only |
| P1/P2 | `PROJECT_DESIGN` | Ranking-only, not verification authority |
| N4 | `PROJECT_DESIGN` | Partial research only |
| N6 | `OUT_OF_SCOPE` | Off; not implemented for this release |
| GSDR / superiority | `NOT_VERIFIED` | Not established or demonstrated |

Detection support is broader than RCA support. An `UNKNOWN`, ambiguous, missing, or unsupported result is not a pass.
