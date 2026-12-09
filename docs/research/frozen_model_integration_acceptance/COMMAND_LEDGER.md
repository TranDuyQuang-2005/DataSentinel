# Command ledger — Frozen Model Integration Acceptance

All commands ran locally in `E:\DataSentinel`; no deploy or remote push occurred.

| Command | Exit | Measured result |
|---|---:|---|
| `python scripts/issue_frozen_model_action_authorization.py` | 0 | 73 strict groups; 16 features; fit false; evaluation/activation true |
| `python scripts/run_frozen_model_integration_acceptance.py` | 0 | 36 broker calls; 135 SQL |
| `python scripts/run_live_n6_probe_policies.py` | 0 | Four policies; live adaptive second step |
| `python scripts/run_n3_protected_kpi_harmful_controls.py` | 0 | 6 groups; 24 SQL; raw semantic correction retained |
| `python scripts/compile_full_scope_acceptance_results.py` | 0 | N1–N6 aggregate and N2 correction |
| `python scripts/run_frozen_integration_browser_e2e.py` | 0 | 18/18; 3 screenshots |
| `python scripts/run_product_crash_reconciliation.py` | 0 | 10/10 process replacement |
| `python scripts/build_frozen_model_acceptance_dossier.py` | 0 | Markdown/JSON/PDF sources |
| `python scripts/render_pdf_pages.py ...` | 0 | 10 rendered and visually inspected pages |
| targeted pytest | 0 | 49 passed |
| full pytest | 0 | 494 passed, 32 skipped |
