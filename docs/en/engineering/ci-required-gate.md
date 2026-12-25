# Aggregate CI Gate and Black-Box Proxy Tests {#ci-聚合门禁与代理黑盒测试}

`All required checks pass` (`required`) always runs after all other CI jobs finish.
The gate passes only if every result is either `success` or `skipped`. Failures, cancellations, unknown statuses, and empty input all cause the gate to fail.
This means that conditionally skipped documentation builds or image publishing jobs do not block PRs, while failures in `Repo Drift Check`, `QA Guards`, or `E2E Proxy` do.
When adding a job, also update `required.needs` in `.github/workflows/ci.yml`. `scripts/dev/harness.workflow.test.ts` checks for omissions.

## CI Routing {#ci-路由}

`changes` runs every time and filters by changed paths only for PRs. A single file can match multiple lanes, and the selected lanes are the union of all matches across files.
`server` and `web` provide scope information. Both builds always run.

| Lane | Matching paths excluding shared paths | Jobs triggered by this lane |
| --- | --- | --- |
| `server` | `src/server/**`, `src/shared/**`, `drizzle/**`, `drizzle.config.ts`, `scripts/runtime/**` | Reused by `e2e` |
| `web` | `src/web/**`, `src/shared/**`, `src/brand/**`, `scripts/brand/**`, `scripts/desktop/generate-icons.mjs`, `scripts/release/web-release.mjs`, `scripts/runtime/update-contract.mjs` | None |
| `desktop` | `src/desktop/**`, `electron-builder.yml`, `scripts/desktop/**`, `scripts/runtime/**`, `scripts/brand/**`, `build/**` | `build-desktop` |
| `db` | `drizzle/**`, `drizzle.config.ts`, `src/server/db/**`, `src/server/runtimeDatabaseBootstrap.ts`, `src/server/services/updateCenterDatabaseCompatibility.ts`, `src/server/test-fixtures/tempDir.ts`, `scripts/runtime/**` | `schema-mysql`, `schema-postgres` |
| `e2e` | All paths covered by `server` plus `test/**` | `e2e-proxy` |
| `docs` | `docs/**`, `scripts/docs/**`, `src/brand/**`, `scripts/brand/**`, `README.md`, `README_CN.md`, `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `.github/workflows/docs-pages.yml` | `docs-build` |

A match on any of the following **shared paths** triggers all six lanes: `package.json`, `package-lock.json`, `pnpm-lock.yaml`, `pnpm-workspace.yaml`, `.nvmrc`, `.env.test`, `tsconfig*` (including `tsconfig.desktop.json`), `vite.config.ts`, `vitest.config.ts`, `.github/**`, `scripts/dev/**`.

- Pushes to `main` or `master` do not trigger CI if changes are limited to `docs/**`, `README.md`, `README_CN.md`, `CONTRIBUTING.md`, `SECURITY.md`, and `CODE_OF_CONDUCT.md`. The documentation site is built separately by `docs-pages.yml` on `main` using its own path rules.
- If a push includes any changes outside the paths listed above, CI runs and treats all lanes as `true`. Manual triggers (`workflow_dispatch`) also run the full suite of checks. Only pushes publish Docker images.
- For PRs, CI uses `pull-requests: read` to retrieve the file list. The [pinned version of paths-filter](https://github.com/dorny/paths-filter/blob/ceb8a2b8f2d89434be7ff52d3de7ec3738c5cc9d/src/main.ts#L225-L244) matches both the old and new paths of renamed files. If the file count exceeds the [API limit of 3,000 files](https://docs.github.com/en/rest/pulls/pulls#list-pull-requests-files), CI skips filtering and runs all checks.
- If the filtering step does not run or an output is missing, the corresponding lane defaults to `true`. Downstream jobs skip a lane based on paths only when the corresponding output is explicitly `false`. If change detection fails, the aggregate gate fails.
- `test-core`, `typecheck`, `repo-drift`, `qa-guards`, `build-web`, `build-server`, `schema-sqlite`, and `audit` run independently of path filtering. For example, if only `src/server/db/**` changes, CI runs both external database checks and `e2e-proxy` in addition to these standard checks.

## Updating the Ruleset After Merging {#合并后切换规则集}

1. Maintainers should first confirm that the new workflow has produced `All required checks pass` in the target repository and verify the results of its dependencies.
2. In the GitHub repository, go to **Settings → Rules → Rulesets** and edit the ruleset that protects the target branch.
3. Under **Require status checks to pass**, add `All required checks pass` from GitHub Actions and remove the previously required individual checks. Save the ruleset with only the new check required. Open a new PR to verify that the requirement is in effect.

If the same ruleset also protects maintenance branches such as `release/*`, first confirm that `ci.yml` on those branches also includes the `required` job. Otherwise, PRs targeting those branches will wait indefinitely for this check. You can either create a separate ruleset for `main` or backport the gate to the maintenance branches before updating the ruleset.

## Running Locally {#本地运行}

From the repository root, use the project's specified Node version, install the dependencies, and run the following command:

```sh
npm run build:server
npm run build:web
npm run e2e:proxy
```

`home-ok` accesses the home page, so it requires the web build artifacts. The script uses a randomly assigned port on the loopback interface, a temporary SQLite database, synthetic tokens, and a mock upstream. It cleans up the processes and data directory when it finishes.
If a test case fails, the command exits with a nonzero status and still writes the report to `tmp/e2e-proxy/report.json`. Use `npm run e2e:proxy -- --report tmp/other.json` to specify a custom path.
CI retains the report as `e2e-proxy-report` for 7 days. If the build or service startup fails, the runner will not have generated a report yet. Check the job logs for details.
