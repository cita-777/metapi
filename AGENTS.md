# Metapi Engineering Rules

These rules apply to the whole repository unless a deeper `AGENTS.md` overrides
them. They are intentionally opinionated and mechanical so humans and agents can
make small, consistent changes without re-learning the codebase each time.

## Golden Principles

- Prefer one source of truth. If a helper, contract, or workflow already owns
  an invariant, extend it instead of creating a parallel implementation.
- Fix the family, not just the symptom. When a bug comes from a repeated
  pattern, sweep adjacent paths in the same subsystem before calling the work
  done.
- Keep changes narrow and reviewable. Land one coherent slice at a time and
  avoid bundling unrelated cleanup into the same patch.

## Server Layers

- `src/server/routes/**` are adapters, not owners. Route files may register
  Fastify endpoints, parse request context, and delegate. They must not own
  protocol conversion, retry policy, stream lifecycle, billing, or
  persistence.
- If a helper is imported by anything outside one route file, it does not
  belong under `src/server/routes/proxy/`.
- `src/server/proxy-core/**` owns proxy orchestration. Endpoint fallback should
  flow through `executeEndpointFlow()`. Reuse `sharedSurface.ts` for OAuth
  recovery, channel/session bookkeeping, billing, and proxy logging; the shared
  proxy log fields, usage resolution, and billing live in `proxyAccounting.ts`.
- `src/server/transformers/**` are protocol-pure. Do not import from
  `src/server/routes/**`, Fastify, OAuth services, token router, or runtime
  dispatch modules. If a transformer needs a shared contract, move it to a
  neutral module first. Use `transformers/canonical/` for request contracts
  and `transformers/shared/normalized.ts` for normalized responses.
- Whole-body upstream reads in proxy orchestration should use
  `readRuntimeResponseText()` instead of direct `.text()` reads.
- Generic value, number, date, async, error, and header helpers live in
  `src/server/shared/`; schema SQL helpers live in `src/server/db/schemaSql.ts`.
  `repo-drift-check` rejects local copies.
- Codex header and session handling belongs in the provider profile and shared
  header helpers. Use `codexWebsocketRuntime.ts` for Codex WebSocket transport.

## Platform And Routing Rules

- Platform behavior must be explicit. Detection, endpoint preference, discovery
  transport, and management capability should come from one declared capability
  story, not scattered `if platform === ...` branches.
- Thin adapters must stay honest. Do not let a platform look feature-complete
  through inherited defaults if the underlying upstream does not support the
  feature.
- Retry classification and routing health classification should share the same
  failure vocabulary whenever possible.

## Database Rules

- One schema change requires three synchronized outputs: update the Drizzle
  schema, update SQLite migration history, and regenerate checked-in schema
  artifacts together. Keep dialect-specific type inference in
  `src/server/db/schemaMetadata.ts`.
- Cross-dialect bootstrap and upgrade SQL must be generated from the schema
  contract. Do not hand-write new MySQL/Postgres schema patches in feature
  code.
- Legacy schema compatibility is temporary and spec-owned. Additive startup
  shims should stay narrow and trace back to a feature compatibility spec.

## Web Rules

- Pages are orchestration surfaces, not shared utility libraries. Do not import
  one top-level page from another top-level page.
- Mobile behavior should reuse existing shared primitives first:
  `ResponsiveFilterPanel`, `ResponsiveBatchActionBar`, `MobileCard`,
  `useIsMobile`, and `mobileLayout.ts`.
- When a page grows a second complex modal, drawer, or panel family, extract it
  into a domain subfolder before adding more inline state and rendering logic.
- Shared web helpers live in `valueHelpers.ts`, `numberFormat.ts`,
  `dateTime.ts`, `browser.ts`, and `components/useRowLoading.ts`;
  `repo-drift-check` rejects local copies.

## Guardrails

- 项目根目录的 `README.md` 默认使用英文，`README_CN.md` 提供中文版。
- 开发文档和维护说明默认使用简体中文；命令、路径、代码符号、配置字段和第三方名称保留规范原文。
- Run `npm run repo:drift-check` before finishing changes that touch shared
  architecture boundaries.
- If you add a new boundary-heavy module, add or extend an architecture test in
  the same area so the rule becomes executable.
- Keep local planning files under `docs/plans/`. They are intentionally ignored
  by git and should not be treated as published documentation.

## 本地检查

- 新工作树先运行 `npm run setup:worktree`。初始化和定向测试都会核对 `.nvmrc` 的 Node.js 主版本；不匹配时按提示切换后重试。
- 提交前的 hook 检查 Node.js 主版本、`repo:drift-check` 和暂存的 changelog 片段。漂移检查扫描整个工作树，未暂存的改动也会影响结果。失败时修复问题再提交，禁止使用 `--no-verify` 跳过检查。
- 默认运行 `npm run test:changed` 或 `npm run test:related -- <文件>`，再按改动范围选择 `npm run typecheck:web`、`npm run typecheck:web:test`、`npm run typecheck:server` 或 `npm run typecheck:desktop`。全量测试和构建交给 CI。
- 修改 schema 时补跑 `npm run smoke:db`、`npm run test:schema:parity`、`npm run test:schema:upgrade` 和 `npm run test:schema:runtime`，使用隔离的测试库。发版另走[发布流程](CONTRIBUTING.md#版本与发布维护)。

## 测试写法

- 协议转换、计费与用量、迁移、鉴权边界和 URL 规范化写单测。覆盖下游请求 → 路由 → 上游 → 流式响应 → 日志 → 计费的跨层行为写黑盒 E2E。
- UI 测试断言用户可见的文本、角色和可用状态，不断言 `className`、`style` 或布局。禁止新增 `react-test-renderer` 用法。
- 只用 fake timers、`vi.waitFor` 或事件等待。禁止用 `new Promise(r => setTimeout(r, n))` 固定等待，也不要靠调大超时修复不稳定测试。

## PR 与分支

- 分支按改动类型使用 `feature/`、`fix/`、`chore/` 等前缀，不使用 `codex/`、`claude/` 等工具名。
- PR 标题使用方括号前缀，如 `[fix]`、`[feature]`、`[chore]`、`[ci]`、`[docs]`、`[test]`、`[refactor]`、`[perf]`。用中文填写描述，验证部分只列定向检查，使用 squash 合并。
- 截图只用合成数据。不得在仓库、提交或 PR 中写入部署地址、令牌或真实数据。

## 规范索引

子目录有 `AGENTS.md` 时，以路径上更深一层的规则为准。

- [协议转换](src/server/transformers/AGENTS.md)：导入边界、请求与响应契约、纯函数单测。
- [代理编排](src/server/proxy-core/AGENTS.md)：端点回退、共享记账、响应读取和黑盒 E2E。
- [数据库契约与迁移](src/server/db/AGENTS.md)：迁移冻结、生成命令和隔离库检查。
- [V2g 管理端](src/web/v2g/AGENTS.md)：设计依据、组件复用和验收数据。

- [账户与路由维护](.trellis/spec/backend/account-routing-contracts.md)：账户代理、身份验证、令牌同步、路由计数与粘性绑定，以及桌面版本和 Codex 客户端身份的传递。
- [更新中心本地升级](.trellis/spec/backend/update-center-local-upgrade.md)：Docker/Compose 的 Release Bundle 校验、持久化升级事务、数据库兼容性、健康确认与回滚。
- [URL 规范化](.trellis/spec/backend/url-normalization.md)：站点与 API 地址共用的线性尾斜杠处理，以及调用方对根路径和非法 URL 的处理。
- [连接与路由筛选](.trellis/spec/frontend/account-route-controls.md)：禁用项筛选与批量选择、连接代理字段、模型用量展示和路由调用次数排序。
- [品牌与官网](.trellis/spec/frontend/brand-presentation.md)：Pi 图形与状态反馈、图标生成、官网主题和动效、双语内容与浏览器验收。
- [管理前端发行选择](.trellis/spec/frontend/release-ui-build.md)：按根包主版本选择 Web 入口，校验构建产物、发布标签和最终交付的界面。

项目工作流 skill（Codex / `.agents/skills/`）：

- [metapi-release](.agents/skills/metapi-release/SKILL.md)：执行发版预检、路径触发的安全 gate、正式版本地 Live E2E 与 `release:prepare`，打 tag 前停下确认。
- [metapi-box-e2e](.agents/skills/metapi-box-e2e/SKILL.md)：本地构建并运行代理黑盒 E2E（`e2e:proxy`）、解读报告与按需补跑协议一致性矩阵和录制回放。
- [metapi-v2g-real-data-check](.agents/skills/metapi-v2g-real-data-check/SKILL.md)：在系统临时目录使用脱敏真实数据库副本验收 V2g UI，结合 Storybook 与演示模式交叉核查并确保零泄漏。
