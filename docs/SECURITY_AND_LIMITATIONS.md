# Security and limitations

## Safety boundaries

- The application binds to loopback by default.
- Source databases must be read-only; controlled replay belongs in a local sandbox.
- Browser requests do not carry credential values.
- Generated state, credentials, signing keys, database files, and logs are excluded by `.gitignore`.
- Private labels, evaluator mappings, holdout data, raw restricted data, and user exports are not part of this candidate.

## Limitations

- This is not a production penetration test or a production deployment.
- Human usability/WCAG, independent custody, enterprise pilot operation, and independent evaluation are not established.
- Impact Analysis is not claimed for every backend or dashboard configuration.
- General hard cancellation, physical exactly-once semantics, external notifications, and arbitrary dynamic-reference RCA are not established.
- A keyword/static scan is not a complete security review. The local audit therefore retains an `UNKNOWN_REQUIRES_REVIEW` finding for runtime references to research evaluator modules.

## Claim discipline

`UNKNOWN` is not `PASS`; SQL parsing is not a complete security boundary; GSDR is `NOT_ESTABLISHED`; and no superiority or global novelty claim is made.
