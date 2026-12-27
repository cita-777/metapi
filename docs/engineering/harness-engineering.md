# 本地检查与 CI

## 本地怎么选

1. 在仓库根目录按 `.nvmrc` 选择 Node.js。新工作树先运行 `npm run setup:worktree`。它只从主检出补齐 `.worktreeinclude` 列出的缺失文件（目前只有 `.env`），不会覆盖已有配置。锁文件、Node.js 主版本、平台或架构变化时重新执行 `npm ci`，随后用内存数据库检查 `better-sqlite3`，ABI 不匹配时重建并复检。
2. 按下表选一个定向测试命令，再运行改动所在一侧的类型检查：`npm run typecheck:web`、`npm run typecheck:web:test`、`npm run typecheck:server` 或 `npm run typecheck:desktop`。PR 只记录定向检查和结果，全量测试和构建由 CI 执行。
3. 改动共享架构边界时加跑 `npm run repo:drift-check`。修改 schema 时，使用隔离的测试库补跑 `npm run smoke:db`、`npm run test:schema:parity`、`npm run test:schema:upgrade` 和 `npm run test:schema:runtime`。未配置外部测试库时，核对跳过项，不能据此认定所有数据库均通过。

| 场景 | 命令 | 选测范围 |
| --- | --- | --- |
| 检查当前分支 | `npm run test:changed` | 从 `git merge-base origin/main HEAD` 得到的提交开始，包含已暂存、未暂存及未被忽略的未跟踪文件。找不到基点时先运行 `git fetch origin main`。 |
| 已知改动源文件 | `npm run test:related -- src/web/v2g/src/lib/utils.ts` | 由 Vitest 依赖图选测，可传多个文件。改动 `package.json` 等文件可能让 `--changed` 触发全量测试，此时可按具体源文件选测。 |

初始化和定向测试都会先核对 Node.js 主版本。不匹配时按提示用 `fnm use`、`nvm use` 或 `fnm exec` 切换。定向测试默认由 Vitest 决定并行度，可用正整数环境变量 `METAPI_TEST_WORKERS` 调整。给 Vitest 追加参数时，先用 `--` 分隔，例如 `npm run test:changed -- -- --reporter=verbose`（第一个 `--` 由 npm 消费）。

## CI 跑哪些检查

以 [ci.yml](https://github.com/cita-777/metapi/blob/main/.github/workflows/ci.yml) 为准。PR 触发 CI；推送到 `main` 或 `master` 时，如果只涉及工作流中 `paths-ignore` 列出的文档路径，则跳过本工作流。PR 的文档检测只控制文档构建，不过滤其他常规检查。

| Job | 触发条件和检查内容 |
| --- | --- |
| `changes` | 仅 PR。检测 `docs/**`、两份 README、贡献指南、安全策略、行为准则和 `docs-pages.yml` 的改动。 |
| `docs-build` | 仅 PR 且 `changes` 输出 `docs=true` 时运行 `npm run docs:build`。 |
| `test-core` | 设置 `DB_PARITY_SKIP_LIVE_SCHEMA=true` 后运行 `npm test`；实库验证拆到以下 schema 任务。 |
| `build-web` | 先构建当前发行系列，再在相同输出目录构建另一个系列，检查旧产物已清理。 |
| `build-server`、`build-desktop` | 分别运行 `npm run build:server`、`npm run build:desktop`。 |
| `typecheck` | `npm run typecheck` 依次检查 Web 源码、Web 测试、服务端和桌面端。 |
| `repo-drift` | `npm run repo:drift-check` 检查分层依赖、共享工具归属、数据库方言边界、代理响应读取、Web 控件和样式等约束。 |
| `qa-guards` | 对比 `origin/main` 检查鉴权边界，并检查工作流中引用的 Action 是否固定到提交 SHA。 |
| `schema-sqlite` | 在 SQLite 上验证 schema 一致性和升级。 |
| `schema-mysql`、`schema-postgres` | 在 MySQL 8.4、PostgreSQL 16 上分别验证一致性、升级和运行时初始化。 |
| `audit` | 运行 `npm audit --omit=dev --audit-level=high`。审计非零退出在 PR 上只报告警告，分支推送时保留失败状态。 |
| `publish-docker-arch` | 仅分支推送。分别构建并推送 amd64 和 arm64 镜像。 |
| `publish-docker` | 仅分支推送。两个架构发布成功后合并多架构镜像清单。 |

## 如何读漂移报告

分层规则见 [AGENTS.md](https://github.com/cita-777/metapi/blob/main/AGENTS.md)，检测实现见 [repo-drift-check.ts](https://github.com/cita-777/metapi/blob/main/scripts/dev/repo-drift-check.ts)。`violation` 会使常规检查失败，按文件登记的既有问题标为 `tracked_debt`，仍显示在报告里。排查时按报告中的规则、路径和行号定位。
