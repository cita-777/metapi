# 后端测试与质量门

按变化选择能观察到结果的最小测试，再运行仓库检查。新增功能补测试，行为改变同步调整断言；新增重要模块边界时补架构测试（`CONTRIBUTING.md:133`、`AGENTS.md:84`）。

| 改动 | 优先验证 |
| --- | --- |
| 协议字段 | 直接构造输入，核对默认值和往返转换，见 `src/server/transformers/canonical/envelope.test.ts:33`、`src/server/transformers/shared/normalized.test.ts:9`。 |
| 代理调度 | 注入调度函数，分别断言端点顺序与尝试回调；新增转发路径还要检查生命周期覆盖。见 `src/server/proxy-core/orchestration/endpointFlow.test.ts:56`、`src/server/proxy-core/orchestration/endpointFlow.test.ts:203`、`src/server/proxy-core/logicalRequestLifecycle.architecture.test.ts:10`。 |
| 数据库 | SQLite 冒烟用 `npm run smoke:db`。在隔离测试库上分别执行 `test:schema:parity`、`test:schema:upgrade`、`test:schema:runtime` 对应的 npm 脚本，检查方言一致性、升级和运行时初始化（`CONTRIBUTING.md:104`、`package.json:61`）。 |

局部类型检查用 `typecheck:server`，完整检查用 `npm run typecheck` 和 `npm test`。涉及共享边界时执行 `npm run repo:drift-check`。数据库访问尤其注意 `server-drizzle-returning` 与 `sqlite-insert-id-ownership`，避免把方言细节带出数据库层（`package.json:41`、`package.json:43`、`package.json:68`、`AGENTS.md:82`、`scripts/dev/repo-drift-check.ts:241`、`scripts/dev/repo-drift-check.ts:248`）。
