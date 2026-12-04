# Metapi Changelog {#metapi-变更日志}

> This is the continuous change log for the current project. For every subsequent new feature, bug fix, interface adjustment, or documentation change, a record must be appended to this file; you cannot only modify code without recording it.

## Recording Rules {#记录规则}

- Each record uses fields including date, change type, requirement source, Issue link, implementation scope, verification results, and deliverables.
- When there is a GitHub Issue, a complete link must be attached; when there is no Issue, mark it as “this session's requirement”; do not invent an issue number.
- After code completion, supplement the actual file paths and test results; unverified content must be explicitly marked as “unverified”.
- Maintain historical records by appending; do not overwrite completed records. If the same issue is fixed later, add a new record and link it to the original record.
- Deliverables such as PDFs, screenshots, and requirement descriptions should also be recorded, but deliverables must not be treated as the code implementation itself.

## 2026-08-03 {#_2026-08-03}

### 1. Independent Maximum Concurrency per Site {#_1-每个站点独立最大并发}

- **Type**: Feature implementation
- **Requirement source**: This session's requirement; no GitHub Issue link was provided
- **Goal**: Allow a maximum concurrency to be set independently for each site; `0` means no limit; requests from different sites must not share the same concurrency counter.
- **Implementation scope**:
  - Database `sites.max_concurrency` field, default value `0`, synchronously update the schema contract and each database startup artifact.
  - Site creation and update APIs support `maxConcurrency`, accept integers for `0-100000`, and reject out-of-range or non-integer values.
  - The site management page adds a maximum concurrency input box and table column; after saving, each site's own limit value can be seen.
  - Proxy requests control concurrency through site-level lease/queue; when the upper limit is reached, only the current site waits and other sites are not blocked.
- **Main files**:
  - `src/server/db/schema.ts`
  - `src/server/routes/api/sites.ts`
  - `src/server/services/proxyChannelCoordinator.ts`
  - `src/server/services/siteApiEndpointService.ts`
  - `src/server/proxy-core/surfaces/sharedSurface.ts`
  - `src/server/proxy-core/surfaces/geminiSurface.ts`
  - `src/web/pages/Sites.tsx`
  - `src/web/pages/helpers/sitesEditor.ts`
- **Verification**:
  - `src/server/routes/api/sites.api-endpoints.test.ts` covers creation, update, and out-of-range validation.
  - `src/server/services/proxyChannelCoordinator.test.ts` covers same-site queuing, different-site isolation, and `0` unlimited.
  - The local page actually shows the maximum concurrency of `concurrency-site` as `1`, and other sites show "Unlimited".
- **Status**: Completed and running in the current local service.

### 2. Rerank Proxy Endpoint {#_2-rerank-代理接口}

- **Type**: Feature implementation
- **Requirement source**: [GitHub Issue #591](https://github.com/cita-777/metapi/issues/591)
- **Goal**: Add `POST /v1/rerank`, reusing the existing authentication, model routing, site API address pool, retry, usage parsing, billing, and proxy log chain.
- **Implementation scope**:
  - Add a Rerank route, validate `model`, and forward the request to the selected upstream `/v1/rerank`.
  - Support the site API address pool, first-byte timeout, channel retry, and failover.
  - On the success path, parse usage and record billing; on the failure path, only record channel failure and proxy failure logs, without fabricating usage or cost.
  - The route has been registered in the proxy router.
- **Main files**:
  - `src/server/routes/proxy/rerank.ts`
  - `src/server/routes/proxy/rerank.test.ts`
  - `src/server/routes/proxy/router.ts`
- **Verification**:
  - Missing `model` returns HTTP 400.
  - Calling the actual local endpoint without downstream authentication returns HTTP 401, so the authentication boundary is effective.
  - The Rerank route unit test covers the upstream URL, request body forwarding, and success logging.
- **Status**: Completed. To obtain real ranking results, you still need to configure an upstream site and downstream API key that support Rerank locally.

### 3. Route Priority and P0/P1/P2 {#_3-路由优先级与-p0-p1-p2}

- **Type**: Bug fix
- **Requirement source**: [GitHub Issue #590](https://github.com/cita-777/metapi/issues/590)
- **Goal**: New channels enter the next priority of the current route; after dragging or batch updating, priorities remain continuous and consistent with the page display.
- **Implementation scope**:
  - When creating a channel, calculate the default value based on the current route's existing maximum priority, instead of fixing all new channels at `P0`.
  - On batch save, compress by route into continuous `P0`, `P1`, `P2`, etc. levels.
  - When returning the channel list, sort by `priority`, `id` to ensure the API and page order are consistent.
  - Preserve the save and route decision refresh behavior after priority dragging.
- **Main files**:
  - `src/server/routes/api/tokens.ts`
  - `src/web/pages/TokenRoutes.tsx`
  - `src/web/pages/token-routes/priorityRail.ts`
  - `src/web/pages/token-routes/RouteCard.tsx`
- **Verification**:
  - Frontend priority helper and drag-related tests pass.
  - The local route page actually expands `deepseek-v4-pro`, and the channel is displayed in the `P0` priority bucket.
  - The API return order uses `priority`, `id` sorting.
- **Status**: Completed and running in the current local service.

### 4. Coding Plan v3 URL Concatenation {#_4-coding-plan-v3-url-拼接}

- **Type**: Bug Fix
- **Requirement Source**: [GitHub Issue #586](https://github.com/cita-777/metapi/issues/586)
- **Goal**: When the upstream Base URL already ends with a version segment such as `/v3`, do not repeatedly concatenate the downstream request's `/v1` into the URL.
- **Implementation Scope**:
  - URL concatenation logic recognizes a trailing `/vN` version segment.
  - `.../api/coding/v3` plus `/v1/chat/completions` yields `.../api/coding/v3/chat/completions`.
  - Preserve existing `/v1`, no-version-suffix, and other platform path behavior without regressions.
- **Key Files**:
  - `src/server/proxy-core/orchestration/upstreamRequest.ts`
- **Verification**:
  - Coding Plan v3 URL concatenation unit tests cover v3, v1, no version suffix, and existing special paths.
  - The Coding Plan v3 upstream address in the Rerank test is actually concatenated as `https://ark.cn-beijing.volces.com/api/coding/v3/rerank`.
- **Status**: Completed.

### 5. Channel Failure Isolation {#_5-渠道失败隔离}

- **Type**: Bug Fix
- **Requirement Source**: [GitHub Issue #585](https://github.com/cita-777/metapi/issues/585)
- **Goal**: When one channel fails, update only the cooldown and failure status of the channel that actually failed; do not affect other channels with the same credentials, and do not mistakenly trigger a site-level runtime circuit breaker.
- **Implementation Scope**:
  - 429 usage rate limiting cools down only the channel that actually failed this time.
  - No longer spread `cooldownUntil` or failure status across the same credentials.
  - 429 no longer writes to the site-level runtime circuit breaker; other healthy channels can still participate in selection.
  - On successful recovery, only clear the failure status of the current channel itself.
- **Key Files**:
  - `src/server/services/tokenRouter.ts`
  - Related token router, proxy retry, and routing health status test files
- **Verification**:
  - Single-threaded Vitest covers rate-limit failure, ordinary failure, successful recovery, and site circuit breaker boundaries.
  - Verification conclusion: the failed channel enters cooldown, other channels with the same credentials are not affected, and 429 is not written to the site-level circuit breaker.
- **Status**: Completed.

### 6. Requirements Documentation and Demo Deliverables {#_6-需求文档和演示交付物}

- **Type**: Documentation and Deliverables
- **Requirement Source**: The four GitHub Issues provided in this session
- **Implementation Scope**:
  - Local requirements record: `docs/plans/github-issues-591-590-586-585.md` (not published with the documentation site)
  - Web demo PDF: `output/pdf/metapi-issues-demo-2026-08-03.pdf`
  - The PDF contains screenshots of the current run page, site-independent concurrency, routing P0, Rerank request examples, Coding Plan v3, and channel failure isolation explanations.
- **Verification**:
  - Frontend `http://127.0.0.1:5174/` returns HTTP 200.
  - Backend `http://127.0.0.1:4000/health` returns HTTP 200.
  - The PDF was rendered and checked, with 6 pages total; the Chinese body text and API examples are readable.
- **Status**: Completed.

### 7. Summary Verification {#_7-汇总验证}

- `npm run typecheck:server`: Passed
- `npm run typecheck:web`: Passed
- `npm run typecheck:web:test`: Passed
- `npm run test:schema:unit`: Passed
- `npm run repo:drift-check`: Passed
- Related Rerank, endpoint flow, route priority, tokenRouter, and site concurrency tests: passed using single-threaded Vitest
- Note: Parallel Vitest workers on this machine previously encountered OOM/UNKNOWN; for subsequent retests, prefer using:

```powershell
npx vitest run --pool=threads --poolOptions.threads.singleThread=true <test-file>
```

### 8. Establish a Continuous Changelog {#_8-建立持续变更日志}

- **Type**: Documentation Maintenance
- **Requirement Source**: Requirements in This Session
- **Goal**: Record features, fixes, tests, and deliverables in one place as the sole development log for subsequent changes.
- **Implementation Scope**: Add this file `docs/change-log.md`, and provide Issue links, file paths, verification results, and a template for future additions.
- **Status**: Completed; every subsequent code or documentation change is appended to this file.

## 2026-08-21 {#_2026-08-21}

### 9. Submit to a Separate Branch in the Upstream Repository {#_9-提交到上游仓库的独立分支}

- **Type**: Release Delivery
- **Requirement Source**: Requirements in This Session: [Metapi repository](https://github.com/cita-777/metapi)
- **Goal**: Submit the locally completed site-independent concurrency, Rerank, and four Issue fixes to a separate branch in the upstream repository, without directly modifying `main`.
- **Implementation Scope**: Create `codex/metapi-issues-591-590-586-585` using remote `main` as the baseline, migrating code, tests, database migration artifacts, requirements documentation, continuous log, and demo PDF.
- **Key Files**:
  - `src/server/routes/proxy/rerank.ts`
  - `src/server/services/proxyChannelCoordinator.ts`
  - `src/server/services/tokenRouter.ts`
  - `src/server/db/schema.ts`
  - `docs/change-log.md`
- **Verification**: `npm run typecheck:server`, `npm run typecheck:web`, `npm run typecheck:web:test`, `npm run test:schema:unit`, and `npm run repo:drift-check` all passed; related focused tests passed, and `tokenRouter.selection.test.ts` standalone run passed 26/26.
- **Commit**: local commit `02e2308` (`feat: add proxy fixes and per-site concurrency`).
- **Push Result**: Not pushed; GitHub returned `403 Permission to cita-777/metapi.git denied to lengxiaouser`, and the current credentials do not have write permission for that repository; the remote branch has not been created yet.
- **Status**: The code has been verified and is ready on the local branch; retry after credentials with write permission for that repository are available.

### 10. Create a Fork and Prepare a Pull Request {#_10-创建-fork-并准备-pull-request}

- **Type**: Version Delivery
- **Requirement source**: Requirements from this session
- **Goal**: Submit changes through a personal Fork to avoid writing directly to the upstream repository.
- **Scope**: Created the [lengxiaouser/metapi](https://github.com/lengxiaouser/metapi) Fork; the target branch is `codex/metapi-issues-591-590-586-585`, and the PR base is upstream `main`.
- **Verification**: The Fork's `main` was confirmed via a Git remote read, and the feature branch was pushed successfully.
- **Status**: Completed.

### 11. Create Upstream Pull Request {#_11-创建上游-pull-request}

- **Type**: Version Delivery
- **Requirement source**: Requirements from this session
- **Goal**: Request upstream review of the site concurrency control, Rerank, and four Issue fixes in this change.
- **Scope**: Created [PR #609](https://github.com/cita-777/metapi/pull/609); the source branch is `lengxiaouser:codex/metapi-issues-591-590-586-585` and the target is `cita-777:main`.
- **Verification**: The GitHub API returned PR number `609` with status `open`; the PR description already includes Issue links, verification commands, and the scope of changes.
- **Status**: Submitted, awaiting upstream review.

## 2026-08-22 {#_2026-08-22}

### 12. Fix CodeRabbit PR Review Issues {#_12-修复-coderabbit-pr-审查问题}

- **Type**: Bug fixes and architectural refactoring
- **Requirement source**: CodeRabbit's review of [PR #609](https://github.com/cita-777/metapi/pull/609); corresponding Issues: [#591](https://github.com/cita-777/metapi/issues/591), [#590](https://github.com/cita-777/metapi/issues/590), [#586](https://github.com/cita-777/metapi/issues/586), [#585](https://github.com/cita-777/metapi/issues/585)
- **Goal**: Fix issues such as site concurrency lease release, misclassification of concurrency timeouts, routing channel priority races, Rerank routing carrying too many responsibilities, and incomplete changelog fields.
- **Scope**:
  - Pause background lease renewal after the streaming response is handed off, and renew based on actual read progress; on read failure, cancel the reader first, then release the site lease.
  - Added an explicit `siteConcurrencyTimeout` marker for local site queue timeouts, classified uniformly by `sharedSurface.ts`, to avoid mistaking a genuine upstream 503 for a site queue timeout.
  - Added `routeChannelService.ts` to handle automatic channel, batch channel, single channel, and bulk priority writes uniformly with an in-process serial lock and database transactions, and to invalidate routing decision caches uniformly.
  - Added `rerankSurface.ts`, which uses `executeEndpointFlow()` to handle Rerank's site address pool, first-byte timeout, upstream requests, usage billing, logging, and failure retries; the routing file now only retains validation and delegation.
  - Corrected Rerank recording: only successful responses parse usage and bill; failures only write a failure-status log, and zero/unknown cost and usage does not mean billing occurred.
- **Main files**:
  - `src/server/services/proxyChannelCoordinator.ts`
  - `src/server/services/siteApiEndpointService.ts`
  - `src/server/proxy-core/surfaces/sharedSurface.ts`
  - `src/server/proxy-core/surfaces/chatSurface.ts`
  - `src/server/proxy-core/surfaces/openAiResponsesSurface.ts`
  - `src/server/proxy-core/surfaces/geminiSurface.ts`
  - `src/server/proxy-core/surfaces/rerankSurface.ts`
  - `src/server/routes/proxy/rerank.ts`
  - `src/server/services/routeChannelService.ts`
  - `src/server/routes/api/tokens.ts`
  - `docs/change-log.md`
- **Verification**:
  - `npm run typecheck:server`: Passed.
  - `npx vitest run --pool=threads --poolOptions.threads.singleThread=true src/server/routes/proxy/rerank.test.ts src/server/services/siteApiEndpointService.test.ts src/server/services/proxyChannelCoordinator.test.ts`: Passed, with 24 tests passing.
  - Routing priority and shared surface regression tests: Passed; `tokens.batch.test.ts` and `tokens.route-update-rebuild.test.ts` ran 21 tests in total, and `sharedSurface.test.ts` with `sharedSurface.usage-source.test.ts` ran 24 tests in total.
  - The Rerank tests actually verified that the upstream URL is `https://ark.cn-beijing.volces.com/api/coding/v3/rerank`, request body forwarding, and success logging; the test environment's best-effort quota query emitted a warning because the `accounts` table was not created, but this does not affect request results.
  - `npm run typecheck:web`: Passed.
  - `npm run typecheck:web:test`: Passed.
  - `npm run test:schema:unit`: Passed, with 15 tests passing.
  - `npm run repo:drift-check`: Passed, with 0 new violations; the 5 items in the report are existing tracked debt.
- **Deliverables**: The fixed code in the local checkout and this changelog; no new PDFs or screenshots.
- **Status**: Completed, awaiting commit and PR update.

### 13. Fix CodeRabbit Follow-up Review Issues {#_13-修复-coderabbit-follow-up-审查问题}

- **Type**: Defect fix and documentation correction
- **Requirement source**: CodeRabbit's follow-up review of [PR #609](https://github.com/cita-777/metapi/pull/609)
- **Goal**: Fix the Markdown spacing in Issue links and ensure that explicit priorities passed through the manual channel are not overwritten by the automatic assignment logic.
- **Implementation scope**:
  - Correct `[ #591]` to `[#591]` and confirm that both PR and Issue links are valid Markdown.
  - `routeChannelService` distinguishes explicit priorities from automatic candidates: when values such as `priority: 0` and `priority: 3` are passed through the manual channel, they are normalized and retained as-is; only automatic candidates are assigned the next priority.
  - When automatically filling candidates, `priority: 0` is no longer treated as an explicit priority, preventing all automatic channels from being fixed at P0.
- **Main files**:
  - `src/server/services/routeChannelService.ts`
  - `src/server/routes/api/tokens.ts`
  - `docs/change-log.md`
- **Verification**:
  - `npm run typecheck:server`: passed.
  - `npx vitest run --pool=threads --poolOptions.threads.singleThread=true --hookTimeout=30000 src/server/routes/api/tokens.batch.test.ts`: 6 tests passed.
  - `npx vitest run --pool=threads --poolOptions.threads.singleThread=true --hookTimeout=30000 src/server/routes/api/tokens.route-update-rebuild.test.ts`: 15 tests passed.
- **Deliverables**: Code and ongoing changelog; no new PDFs or screenshots.
- **Status**: Completed and pushed to the PR branch; this changelog correction is synchronized with the current documentation commit.

## 2026-11-10 {#_2026-11-10}

### 14. Merge v1.3.1 security fixes into main {#_14-v1-3-1-安全修复合回-main}

- **Type**: Defect fix (security)
- **Requirement source**: [GitHub Issue #629](https://github.com/cita-777/metapi/issues/629), [GitHub Issue #631](https://github.com/cita-777/metapi/issues/631); v1.3.1 has been released from `release/1.3.x` ([PR #634](https://github.com/cita-777/metapi/pull/634))
- **Goal**: Port the v1.3.1 security fixes and dependency upgrades to `main`, ensuring that future releases from `main` do not lose the fixes.
- **Implementation scope**:
  - Admin authentication uses normalized paths equivalent to the route; request targets that are not origin-form return 400 directly.
  - The New API shield challenge is changed to pure data parsing; `node:vm` is removed, and scripts returned by upstream are no longer executed.
  - Only requests from `TRUSTED_PROXIES` trust `X-Forwarded-For` (Fastify `trustProxy` is this list, and when empty it is `false`); the admin IP whitelist, rate limiting, and the current IP displayed on the settings page all use the trusted client IP.
  - The newly added OAuth start/rebind routes in main no longer read `X-Forwarded-Proto` / `X-Forwarded-Host` directly; they now use `request.protocol` / `request.host`, which are likewise constrained by `TRUSTED_PROXIES`.
  - Dependency upgrades: `fastify ^5.12.8`, `@fastify/static ^10.1.10`.
  - **Breaking change**: Reverse proxy deployments need to configure the proxy address in `TRUSTED_PROXIES`, and must not put the proxy address in `ADMIN_IP_ALLOWLIST` (otherwise all requests will be allowed).
- **Main files**:
  - `src/server/middleware/apiPath.ts`
  - `src/server/middleware/auth.ts`
  - `src/server/config.ts`
  - `src/server/index.ts`
  - `src/server/services/platforms/newApiShield.ts`
  - `src/server/routes/api/oauth.ts`
  - `docs/configuration.md`, `docs/deployment.md`
- **Verification**: `npm run typecheck` and `npm run build` passed; `vitest run`: 465 files and 2,697 tests passed (8 skipped).
- **Deliverables**: Code and documentation; no new PDFs or screenshots.
- **Status**: Completed, awaiting merge.

## Follow-up Record Template {#后续记录模板}

Copy the template below and append it under the corresponding date. First record the requirement source, then supplement the actual implementation and verification results:

```md
### YYYY-MM-DD - 简短标题

- **类型**：功能实现 / 缺陷修复 / 重构 / 文档
- **需求来源**：[Issue #N](https://github.com/cita-777/metapi/issues/N) 或本会话需求
- **目标**：
- **实现范围**：
- **主要文件**：
  - `path/to/file`
- **验证**：
- **交付物**：代码、文档、PDF、截图等；没有交付物时填写“无”。
- **状态**：进行中 / 已完成 / 阻塞
```
