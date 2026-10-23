---
description: UAA v77.20.x Branch and PR Naming
alwaysApply: false
---

# Branch and PR Naming (77.20.x)

This repository is the 77.20.x line. Branches and PRs for it share a GitHub org
with other UAA version lines, so every branch and PR carries a marker that makes
the version obvious at a glance.

## Rules

1. **PR titles** must begin with the literal text `[77.20.x]` followed by a
   single space, then the title.
2. **Branch names** must end with the suffix `-77`.

## Examples

Branches:

- Good: `spring-boot-2.7.36-77`, `fix-scim-filter-npe-77`
- Bad: `spring-boot-2.7.36` (no suffix), `77-fix-scim-filter-npe` (prefix
  instead of suffix)

PR titles:

- Good: `[77.20.x] Update spring-boot to 2.7.36`
- Bad: `Update spring-boot to 2.7.36` (no prefix), `[77.20] Fix NPE` (wrong
  tag), `Fix NPE [77.20.x]` (tag not at the start)

## Applying the rules

- When creating a branch, add `-77` to the end of the topic name before pushing.
- When running `gh pr create`, pass `--title "[77.20.x] <title>"`.
- If a PR targets a different base branch, the title prefix still stays
  `[77.20.x]`; it identifies the version line, not the base.
- Branches created by automation (for example Renovate's `renovate/77.20.x-*`)
  are exempt from the `-77` suffix because their names already identify the
  line.
- If you find an existing branch or PR on this line without the marker, tell the
  user. Don't rename a branch that is already pushed or has an open PR unless
  asked, since that closes or breaks the PR.
- Don't use the `[77.20.x]` prefix or `-77` suffix for work that belongs to
  another version line.
