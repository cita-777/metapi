# 本地检查与 CI

## 本地怎么选

1. 在仓库根目录按 `.nvmrc` 选择 Node.js。新工作树先运行 `npm run setup:worktree`。它只从主检出补齐 `.worktreeinclude` 列出的缺失文件（目前只有 `.env`），不会覆盖已有配置。锁文件、Node.js 主版本、平台或架构变化时重新执行 `npm ci`，随后用内存数据库检查 `better-sqlite3`，ABI 不匹配时重建并复检。
2. 按下表选一个定向测试命令，再按改动范围运行 `npm run typecheck:web`、`npm run typecheck:web:test`、`npm run typecheck:server`、`npm run typecheck:server:test` 或 `npm run typecheck:desktop`。在 PR 里写明验证范围和结果，全量测试和构建由 CI 执行。
3. 改动共享架构边界时加跑 `npm run repo:drift-check`。修改 schema 时，使用隔离的测试库补跑 `npm run smoke:db`、`npm run test:schema:parity`、`npm run test:schema:upgrade` 和 `npm run test:schema:runtime`。未配置外部测试库时，核对跳过项，不能据此认定所有数据库均通过。

| 场景 | 命令 | 选测范围 |
| --- | --- | --- |
| 检查当前分支 | `npm run test:changed` | 从 `git merge-base origin/main HEAD` 得到的提交开始，包含已暂存、未暂存及未被忽略的未跟踪文件。找不到基点时先运行 `git fetch origin main`。 |
| 已知改动源文件 | `npm run test:related -- src/web/v2g/src/lib/utils.ts` | 由 Vitest 依赖图选测，可传多个文件。改动 `package.json` 等文件可能让 `--changed` 触发全量测试，此时可按具体源文件选测。 |

改动服务端测试或共用夹具时，可单独运行 `npm run typecheck:server:test`。它用 Vitest 的模块解析方式检查 TypeScript 测试，调用模拟上游时会读取 JavaScript 夹具的 JSDoc 类型。它不写入 `dist`，默认的 `npm run typecheck` 也不会额外运行它。

定向测试默认由 Vitest 决定并行度。可将环境变量 `METAPI_TEST_WORKERS` 设为正整数。只想调整本次运行时，在第二个 `--` 后指定 `--maxWorkers`，例如 `npm run test:changed -- -- --maxWorkers=2`。本次指定的值优先。

## 提交前后

本地 hook 只校验本次提交中新增或修改的发布说明片段。部分暂存时以 Git 索引为准，修正内容后需要重新 `git add`。CI 另行检查 PR 是否需要片段。

`npm run repo:drift-check` 可以在本地复现 CI 的仓库边界检查。它会指出有风险的跨层导入、不可跨库的查询、缺少事件时间的写入，以及绕开代理响应处理或记账的调用。按报错的路径和行号核对行为。工具函数命名、组件选择和测试写法由代码评审判断。

[CI 工作流](https://github.com/cita-777/metapi/blob/main/.github/workflows/ci.yml) 定义常规检查和按路径追加的检查。排查跳过的任务或合并条件时，参见[必需检查](./ci-required-gate.md)。
