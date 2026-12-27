# Local checks and CI {#本地检查与-ci}

## Choosing local checks {#本地怎么选}

1. At the repository root, select the Node.js version specified in `.nvmrc`. In a new worktree, run `npm run setup:worktree` first. It copies only missing files listed in `.worktreeinclude` (currently just `.env`) from the main checkout without overwriting existing configuration. When the lockfile, Node.js major version, platform, or architecture changes, it reruns `npm ci`, then checks `better-sqlite3` against an in-memory database. If the ABI does not match, it rebuilds and checks again.
2. Choose a targeted test command from the table below, then run the type check for the part of the codebase you changed: `npm run typecheck:web`, `npm run typecheck:web:test`, `npm run typecheck:server`, or `npm run typecheck:desktop`. Record only the targeted checks and their results in the PR. CI runs the full test suite and builds.
3. If you change shared architectural boundaries, also run `npm run repo:drift-check`. If you change the schema, use isolated test databases to run `npm run smoke:db`, `npm run test:schema:parity`, `npm run test:schema:upgrade`, and `npm run test:schema:runtime` as well. If no external test databases are configured, review the skipped checks before drawing conclusions. Skipped checks do not establish that all databases passed.

| Scenario | Command | Test selection |
| --- | --- | --- |
| Check the current branch | `npm run test:changed` | Covers changes since the commit returned by `git merge-base origin/main HEAD`, including staged changes, unstaged changes, and untracked files that are not ignored. If the base commit cannot be found, run `git fetch origin main` first. |
| You know which source files changed | `npm run test:related -- src/web/v2g/src/lib/utils.ts` | Selects tests using the Vitest dependency graph. You can pass multiple files. Changes to files such as `package.json` may cause `--changed` to run the full test suite. In that case, you can select tests by specifying individual source files. |

Both setup and targeted tests check the Node.js major version first. If it does not match, follow the prompts to switch versions using `fnm use`, `nvm use`, or `fnm exec`. Vitest chooses the worker count for targeted tests by default. To change the worker count, set the `METAPI_TEST_WORKERS` environment variable to a positive integer. When passing additional arguments to Vitest, use `--` as a separator, for example `npm run test:changed -- -- --reporter=verbose` (npm consumes the first `--`).

## What CI checks {#ci-跑哪些检查}

See [ci.yml](https://github.com/cita-777/metapi/blob/main/.github/workflows/ci.yml) for the definitive configuration. PRs trigger CI. Pushes to `main` or `master` skip this workflow if all changes are confined to the documentation paths listed under `paths-ignore` in the workflow. On PRs, documentation change detection controls only the documentation build. All other standard checks still run.

| Job | When it runs and what it checks |
| --- | --- |
| `changes` | PRs only. Detects changes to `docs/**`, both README files, the contribution guide, the security policy, the code of conduct, and `docs-pages.yml`. |
| `docs-build` | Runs `npm run docs:build` only on PRs when `changes` outputs `docs=true`. |
| `test-core` | Sets `DB_PARITY_SKIP_LIVE_SCHEMA=true` and runs `npm test`. The schema jobs below handle verification against live databases. |
| `build-web` | Builds the current release series, then builds another series in the same output directory to verify that old artifacts have been removed. |
| `build-server`, `build-desktop` | Run `npm run build:server` and `npm run build:desktop`, respectively. |
| `typecheck` | `npm run typecheck` checks the web source code, web tests, server, and desktop app in sequence. |
| `repo-drift` | `npm run repo:drift-check` checks rules governing dependencies between layers, ownership of shared utilities, database dialect boundaries, proxy response handling, web controls, and styles, among others. |
| `qa-guards` | Checks authentication and authorization boundaries against `origin/main` and verifies that the Actions referenced in workflows are pinned to commit SHAs. |
| `schema-sqlite` | Verifies schema consistency and upgrades on SQLite. |
| `schema-mysql`, `schema-postgres` | Verify schema consistency, upgrades, and runtime initialization on MySQL 8.4 and PostgreSQL 16, respectively. |
| `audit` | Runs `npm audit --omit=dev --audit-level=high`. A nonzero audit exit code produces only a warning on PRs but fails the job on branch pushes. |
| `publish-docker-arch` | Branch pushes only. Builds and pushes separate amd64 and arm64 images. |
| `publish-docker` | Branch pushes only. Combines the image manifests into a multi-architecture manifest after both architectures have been published successfully. |

## How to read the drift report {#如何读漂移报告}

See [AGENTS.md](https://github.com/cita-777/metapi/blob/main/AGENTS.md) for layering rules and [repo-drift-check.ts](https://github.com/cita-777/metapi/blob/main/scripts/dev/repo-drift-check.ts) for the check implementation. Findings marked `violation` fail the standard checks. Existing issues tracked by file are marked `tracked_debt` and remain visible in the report. Use the rule, file path, and line number in the report to locate each issue.
