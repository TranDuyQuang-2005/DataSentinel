# Contributing

Contributions must preserve the runtime safety and research-integrity boundaries in the project instructions.

- Do not add credentials, private labels, evaluator mappings, pristine outputs, restricted data, user exports, or signing keys.
- Keep source databases read-only and use only local sandbox fixtures for replay.
- Add or update a public-safe test for behavior changes and document the exact scope.
- Do not train models, open N6, or turn development evidence into holdout or superiority claims.
- Use the branch and commit conventions in [docs/GIT_WORKFLOW.md](docs/GIT_WORKFLOW.md).
- Report failures and adverse results; do not edit results to cross a threshold.
