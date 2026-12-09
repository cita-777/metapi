# Architecture drift checks {#工程漂移检查}

See [AGENTS.md](https://github.com/cita-777/metapi/blob/main/AGENTS.md) for layering and dependency rules.

## What the check covers {#检查范围}

`npm run repo:drift-check` runs `scripts/dev/repo-drift-check.ts` with the same rules as CI:

- Imports from `routes/proxy` in `transformers`.
- Calls to `.text()` in `proxy-core/surfaces` that bypass `readRuntimeResponseText()`.
- Imports from `routes/proxy` in `proxy-core`.
- Direct imports between top-level admin pages.

## Tracked debt {#已知技术债}

The last two rules allow exceptions by file. Matches in listed files appear in the report as `tracked_debt`. Other matches are marked `violation` and fail the check. The scheduled **Harness Drift Report** workflow archives the results so maintainers can track cleanup.
