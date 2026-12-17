# GAP-005: Colour contrast is not verified by automated accessibility tests

- **Status:** Resolved, pending code review (`frontend/e2e/sprint1.spec.ts`, Accessibility block)
- **Severity:** Medium
- **Owner:** Dev 3
- **Found:** 2026-12-17, Sprint 1 Block A
- **Blocks:** full `UI-06` acceptance ("contrast ... tested")

## Context
The component tests run axe (`vitest-axe`) in jsdom, which has no canvas or layout engine. axe's `color-contrast` rule can't compute contrast there, which is why the test output warns `HTMLCanvasElement.getContext() not implemented`. The other axe rules (labels, roles, names) do run.

## Impact
Low-contrast text in the dark slate theme (e.g. `text-slate-400` on `bg-slate-900`) could fail WCAG AA without any test noticing.

## Proposed fix
In Block C, add Playwright with `@axe-core/playwright` and scan each Sprint 1 page in a real Chromium, in both mock and live modes, with the `color-contrast` rule enabled.

## Acceptance
- A Playwright accessibility scan finds zero serious or critical violations (including contrast) on `/overview`, `/forensics`, `/findings`, `/quantum`, `/graph`, `/keys` and `/policies`.
- Results are linked from `UI-06` in the requirements tracker.

## Resolution
`frontend/e2e/sprint1.spec.ts` runs `@axe-core/playwright` with the WCAG 2.1 A/AA tags (including `color-contrast`) in real Chromium on all eight Sprint 1 pages, and fails on serious or critical violations. Locally it passed 19/19 twice, in mock mode against the production build. The first run caught two real issues, both fixed: Recharts' focusable surface inside an `aria-hidden` wrapper, and drawers not returning focus on close. Live-mode scans remain part of [GAP-012](GAP-012-live-mode-unverified.md).
