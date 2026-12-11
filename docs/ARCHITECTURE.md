# Architecture

The runnable path is intentionally local and bounded:

```mermaid
flowchart TD
  S[Authorized source registry] --> R[Rules and reference contract]
  R --> D[Detection and discrepancy record]
  D --> V[P0 / BCRV verification]
  V --> I[Incident and evidence state]
  I --> N[In-app notification]
  I --> H[Human remediation]
  H --> Q[Recheck]
  Q --> Z[Resolution or retained discrepancy]
  W[Monitoring worker] --> D
```

The product entrypoint is `scripts/datasentinel_monitor.py`. The local product and monitoring state are generated under the configured state root and are not source artifacts. PostgreSQL access is restricted to an enrolled local authority; DuckDB and Parquet access is bounded by an approved path and contract.

P0/BCRV makes verification decisions. Ranking components do not replace the verifier. External email, Teams, Slack, enterprise pilot operation, and arbitrary dynamic-reference RCA are outside the accepted scope.
