# GAP-009: npm blocks the esbuild postinstall script

- **Status:** Open
- **Severity:** Low
- **Owner:** Dev 3
- **Found:** 2026-12-17, Sprint 1 Block A

## Context
On `npm install`, npm 12 reports that `esbuild@0.25.x` has an install script not covered by `allowScripts`. The postinstall only verifies that the platform binary, which comes from the optional `@esbuild/<platform>` package, is installed correctly. Builds and tests pass without it on Windows, and the Docker `node:22-alpine` image uses its own npm.

## Impact
None today. On a platform where the optional binary package fails to install, the missing check could show up later as a confusing Vite error.

## Proposed fix
Review the script, then approve it explicitly so it's recorded in project config:
```bash
cd frontend && npm install-scripts approve esbuild
```
Or deny it explicitly to silence the warning.

## Acceptance
`npm ci` runs without the `install-scripts` warning, and the decision is committed.
