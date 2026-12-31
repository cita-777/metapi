# Local checks and CI {#本地检查与-ci}

## Choosing local checks {#本地怎么选}

1. At the repository root, select the Node.js version specified in `.nvmrc`. In a new worktree, run `npm run setup:worktree` first. It copies only missing files listed in `.worktreeinclude` (currently just `.env`) from the main checkout without overwriting existing configuration. When the lockfile, Node.js major version, platform, or architecture changes, it reruns `npm ci`, then checks `better-sqlite3` against an in-memory database. If the ABI does not match, it rebuilds and checks again.
2. Choose a targeted test command from the table below. Depending on the scope of the change, run `npm run typecheck:web`, `npm run typecheck:web:test`, `npm run typecheck:server`, `npm run typecheck:server:test`, or `npm run typecheck:desktop`. Describe the checks and their results in the PR. CI runs the full test suite and builds.
3. If you change shared architectural boundaries, also run `npm run repo:drift-check`. If you change the schema, use isolated test databases to run `npm run smoke:db`, `npm run test:schema:parity`, `npm run test:schema:upgrade`, and `npm run test:schema:runtime` as well. If no external test databases are configured, review the skipped checks before drawing conclusions. Skipped checks do not establish that all databases passed.

| Scenario | Command | Test selection |
| --- | --- | --- |
| Check the current branch | `npm run test:changed` | Covers changes since the commit returned by `git merge-base origin/main HEAD`, including staged changes, unstaged changes, and untracked files that are not ignored. If the base commit cannot be found, run `git fetch origin main` first. |
| You know which source files changed | `npm run test:related -- src/web/v2g/src/lib/utils.ts` | Selects tests using the Vitest dependency graph. You can pass multiple files. Changes to files such as `package.json` may cause `--changed` to run the full test suite. In that case, you can select tests by specifying individual source files. |

When you change server tests or shared fixtures, you can run `npm run typecheck:server:test` separately. It uses Vitest’s module resolution to check TypeScript tests and reads the JavaScript fixtures’ JSDoc types for mock upstream calls. It leaves `dist` untouched. The default `npm run typecheck` skips this additional check.

Vitest chooses the worker count for targeted tests by default. You can set `METAPI_TEST_WORKERS` to a positive integer. To override that setting for one run, pass `--maxWorkers` after the second `--`, as in `npm run test:changed -- -- --maxWorkers=2`.

## Before and after committing {#提交前后}

The local hook checks only new or modified changelog fragments staged for this commit. For partially staged files, it reads the Git index. After fixing a fragment, run `git add` again. CI separately checks whether the PR needs a fragment.

Run `npm run repo:drift-check` to reproduce CI’s repository boundary checks locally. It flags risky imports across layers, queries that depend on a particular database, writes missing an event time, and calls that bypass proxy response handling or accounting. Review the behavior at the reported path and line. Code review covers helper names, component choices, and how tests are written.

The [CI workflow](https://github.com/cita-777/metapi/blob/main/.github/workflows/ci.yml) defines the regular checks and the additional checks selected by path. To investigate skipped jobs or merge requirements, see [Required checks](./ci-required-gate.md).
