# DataSentinel — Runnable RC v2.1

DataSentinel is a local, loopback-bound candidate for monitoring data-quality contracts, investigating supported root-cause paths, and recording bounded verification evidence.

Release status: `COMPETITION_CANDIDATE_PARTIAL_SCOPE` (`PROJECT_DESIGN` / `MEASURED` claims are labelled in the accompanying documents). This repository is not a production deployment and does not establish enterprise generalisation, GSDR, or superiority.

## What is included

- Source onboarding for PostgreSQL, DuckDB, and Parquet within the registered local scope.
- Business-rule and metric configuration.
- Manual checks and scheduled monitoring with a separate worker.
- Incident, notification, evidence, recheck, and resolution views.
- Canonical P0/BCRV verification for the supported contract paths.
- Vietnamese product UI and three approved screenshots from the operational handover after local-path review.

P0/BCRV remains the verification authority. P1/P2 are ranking-only and frozen; N4 is partial research only; N6 is off; GSDR is not established.

## Screenshots

The screenshots use the actual approved operational handover assets and synthetic development data:

![RCA configuration](docs/screenshots/02_rca_configuration_1440x1000.png)
![RCA evidence](docs/screenshots/03_actual_rca_evidence_1440x1000.png)
![Final overview](docs/screenshots/04_final_overview_1440x1000.png)

## Architecture

```mermaid
flowchart LR
  A[Authorized source registry] --> B[Business rules and reference]
  B --> C[Detection]
  C --> D[Canonical P0 / BCRV]
  D --> E[Incident management]
  E --> F[Evidence report]
  E --> G[Notification center]
  G --> H[Human remediation]
  H --> I[Recheck and resolution]
  J[Monitoring scheduler and worker] --> C
```

## Quick start

Use Windows PowerShell and Python 3.10. The complete setup is in [docs/QUICKSTART.md](docs/QUICKSTART.md).

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements-final-rc-runtime.lock
.venv\Scripts\python.exe scripts\datasentinel_monitor.py setup
.venv\Scripts\python.exe scripts\datasentinel_monitor.py start
.venv\Scripts\python.exe scripts\datasentinel_monitor.py start-worker --interval 1
.venv\Scripts\python.exe scripts\datasentinel_monitor.py smoke
```

Open `http://127.0.0.1:18109`. Stop local processes with `scripts\datasentinel_monitor.py stop`. Source databases must be read-only and replay/repair must remain in a local sandbox.

## Documentation

- [Quick start](docs/QUICKSTART.md)
- [Vietnamese user guide](docs/USER_GUIDE_VI.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Supported capabilities](docs/SUPPORTED_CAPABILITIES.md)
- [Security and limitations](docs/SECURITY_AND_LIMITATIONS.md)
- [Git workflow](docs/GIT_WORKFLOW.md)
- [Rights and publication notice](RIGHTS_AND_LICENSE_NOTICE.md)
- [Contributing](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)

The original operational scripts and guides remain under [docs/operational](docs/operational/).

## Provenance and publication gate

The executable payload is derived from the accepted Runnable RC v2.1 archive. Its source commitment is recorded in `SOURCE_COMMIT.txt`; the original archive manifest is retained as `SOURCE_ARCHIVE_MANIFEST.sha256.json`, while `PUBLIC_MANIFEST.sha256.json` describes this sanitized candidate.

The candidate excludes private labels, private worlds, credentials, signing keys, raw restricted data, reviewer mappings, user exports, scientific holdout payloads, and the reviewed evaluator modules. The evaluator modules are quarantined only in local publication evidence; the two package initializers were changed to remove their import/export and the affected import/browser acceptance was rerun.

Publication status is `OWNER_PUBLICATION_APPROVED_NO_NEW_OPEN_SOURCE_LICENSE`. No new open-source license has been granted. See [RIGHTS_AND_LICENSE_NOTICE.md](RIGHTS_AND_LICENSE_NOTICE.md). This is a sanitized release candidate for inspection and evaluation, not a production deployment or an open-source release.
