# GAP-008: `frontend/tsconfig.tsbuildinfo` is tracked in git

- **Status:** Open
- **Severity:** Low
- **Owner:** Dev 3
- **Found:** 2026-12-17, Sprint 1 Block A

## Context
`tsc -b` rewrites `frontend/tsconfig.tsbuildinfo` on every build. The file was committed in Sprint 0, so every build leaves a modified file in `git status`. It was deliberately left out of the Block A commit.

## Proposed fix
```bash
echo "*.tsbuildinfo" >> .gitignore
git rm --cached frontend/tsconfig.tsbuildinfo
```
This is low risk, but do it on a branch everyone rebases onto, so teammates' working copies don't conflict.

## Acceptance
`npm run build` leaves `git status` clean.
