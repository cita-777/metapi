# Aggregate CI Gate and Black-Box Proxy Tests {#ci-聚合门禁与代理黑盒测试}

`All required checks pass` (`required`) always runs after all other CI jobs finish.
The gate passes only if every result is either `success` or `skipped`. Failures, cancellations, unknown statuses, and empty input all cause the gate to fail.
Conditionally skipped documentation builds and image publishing jobs do not block PRs. A failure in either `QA Guards` (which includes repository boundary checks) or the black-box proxy tests blocks the PR.
When adding a job, also update `required.needs` in `.github/workflows/ci.yml`. `scripts/dev/harness.workflow.test.ts` checks for omissions.

## CI Routing {#ci-路由}

To investigate a skipped check, look at the outputs of `changes` in the [CI workflow](https://github.com/cita-777/metapi/blob/main/.github/workflows/ci.yml). It filters paths only on PRs. A file can match several lanes. CI selects the union of matches across all changed files. Shared inputs such as `package.json`, `.github/**`, and `scripts/dev/**` match all five lanes.

| Lane | Example change | Effect |
| --- | --- | --- |
| `web` | `src/web/**` | Runs `storybook` |
| `desktop` | `src/desktop/**` | Runs `build-desktop` |
| `db` | `src/server/db/**` | Runs `schema-mysql` and `schema-postgres` |
| `e2e` | `src/server/**`, `src/shared/**`, `test/**` | Runs the black-box proxy tests in `build` |
| `docs` | `docs/**`, `scripts/docs/**`, `src/brand/**` | Runs `storybook`. See below for the documentation build. |

**If you cannot find the documentation build**, check where the PR came from. For a same-repository PR that matches `web` or `docs`, `storybook` also builds the documentation and demo and uploads `static-preview`. CI skips `docs-build` in this case. Fork PRs do not upload previews. They build the documentation in `docs-build` only when they match `docs`.

- Pushes to `main` or `master` do not trigger CI if changes are limited to `docs/**`, `README.md`, `README_CN.md`, `CONTRIBUTING.md`, `SECURITY.md`, and `CODE_OF_CONDUCT.md`. The documentation site is built separately by `docs-pages.yml` on `main` using its own path rules.
- If a push includes any changes outside the paths listed above, CI runs and treats all lanes as `true`. Manual triggers (`workflow_dispatch`) also run the full suite of checks. Only pushes publish Docker images.
- For PRs, CI uses `pull-requests: read` to retrieve the file list. The [pinned version of paths-filter](https://github.com/dorny/paths-filter/blob/ceb8a2b8f2d89434be7ff52d3de7ec3738c5cc9d/src/main.ts#L225-L244) matches both the old and new paths of renamed files. If the file count exceeds the [API limit of 3,000 files](https://docs.github.com/en/rest/pulls/pulls#list-pull-requests-files), CI skips filtering and runs all checks.
- If the filtering step does not run or an output is missing, the corresponding lane defaults to `true`. Downstream jobs skip a lane based on paths only when the corresponding output is explicitly `false`. If change detection fails, the aggregate gate fails.
- After path detection succeeds, `build` always builds both the web app and the server. The black-box proxy tests reuse those artifacts. For a documentation-only change, the build succeeds and the proxy test step is skipped. The server build checks server types. The `typecheck` job checks the admin app, its tests, and the desktop app.
- `test-core`, `typecheck`, `qa-guards`, and `audit` run independently of path filtering. The `test-core` job splits Vitest into parallel shards, including checks for new SQLite databases and upgrades. A failure in any shard blocks the merge. To reproduce a single shard, use the number in the job name, for example `npm test -- --shard=1/2`.

## Merge checks {#合并检查}

`main` requires `All required checks pass` and `Changelog Fragment`. When adding or combining CI jobs, update the dependencies of the aggregate check. Other maintenance branches follow their own workflows and rulesets.

## Running Locally {#本地运行}

Use the project’s Node version and install the dependencies. Then run these commands from the repository root.

```sh
npm run build:server
npm run build:web
npm run e2e:proxy
```

`home-ok` accesses the home page, so it requires the web build artifacts. The script uses a randomly assigned port on the loopback interface, a temporary SQLite database, synthetic tokens, and a mock upstream. It cleans up the processes and data directory when it finishes.
If a test case fails, the command exits with a nonzero status and still writes the report to `tmp/e2e-proxy/report.json`. Use `npm run e2e:proxy -- --report tmp/other.json` to specify a custom path.
CI retains the report as `e2e-proxy-report` for 7 days. If the build or service startup fails, the runner will not have generated a report yet. Check the job logs for details.
