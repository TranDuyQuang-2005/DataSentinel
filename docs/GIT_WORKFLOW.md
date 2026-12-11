# Git workflow

This document is a proposal for the sanitized public repository. It is not evidence that a GitHub branch, pull request, merge, or tag already exists.

## Branches

- Keep the repository's actual integration and release branch names after remote preflight. Do not rename or delete existing protected branches without authorization.
- Feature work: `feats/<kebab-case-name>` from the integration branch.
- Bug fix: `fix_bug/<kebab-case-name>` from the integration branch.
- Refactor: `refactor/<kebab-case-name>` from the integration branch.
- Hotfix: `hot_fix/<kebab-case-name>` from the release branch, followed by a reviewed merge-back.

## Commits

Use one cohesive English message with one of `[add]`, `[update]`, `[fix]`, or `[format]`. Do not create empty or placeholder commits. Stage explicit paths and review the staged diff.

## Pull requests and releases

Run public-safe tests and security/content review before pushing. Rebase only an unpublished feature branch. Use pull requests for integration and release merges; do not bypass required reviewers or checks. Create an annotated `v2.1.0-rc.1` tag only on the verified merged release commit, and only after license/publication approval.

Publication and release actions must use the existing `origin` remote, pull requests, protected-branch rules, and an annotated release tag. Never push private research history or bypass required checks.
