# 后端测试与质量门

按变化选择能观察到结果的最小测试，再运行仓库检查。新增功能补测试，行为改变同步调整断言；新增重要模块边界时补架构测试（`CONTRIBUTING.md:133`、`AGENTS.md:84`）。

| 改动 | 优先验证 |
| --- | --- |
| 协议字段 | 直接构造输入，核对默认值和往返转换，见 `src/server/transformers/canonical/envelope.test.ts:33`、`src/server/transformers/shared/normalized.test.ts:9`。 |
| 代理调度 | 注入调度函数，分别断言端点顺序与尝试回调；新增转发路径还要检查生命周期覆盖。见 `src/server/proxy-core/orchestration/endpointFlow.test.ts:56`、`src/server/proxy-core/orchestration/endpointFlow.test.ts:203`、`src/server/proxy-core/logicalRequestLifecycle.architecture.test.ts:10`。 |
| 数据库 | SQLite 冒烟用 `npm run smoke:db:sqlite -- --db-url :memory:`，不读取现有数据库。结构一致性、升级和运行时初始化分别用 `npm run test:schema:parity`、`npm run test:schema:upgrade`、`npm run test:schema:runtime`（`package.json:61`、`package.json:65`）。 |

MySQL 和 Postgres 用例分别需要 `DB_PARITY_MYSQL_URL` 和 `DB_PARITY_POSTGRES_URL`，只指向可重建的隔离测试库。未设置对应 URL 时，该方言用例会跳过；两者都未设置时，`test:schema:runtime` 可在未运行任何用例的情况下成功退出。验收以目标方言用例实际通过为准（`src/server/db/schemaParity.live.test.ts:19`、`src/server/db/schemaUpgrade.live.test.ts:9`、`src/server/db/runtimeSchemaBootstrap.live.test.ts:12`）。

局部类型检查用 `typecheck:server`，完整检查用 `npm run typecheck`、`npm test` 和 `npm run build`。注意：若环境中设置了 `DB_PARITY_MYSQL_URL` 或 `DB_PARITY_POSTGRES_URL`，直接运行 `npm test` 会并发执行多个真实数据库测试文件并互相干扰；运行完整 `npm test` 前请先取消这两个环境变量，或改用 `npm test -- --no-file-parallelism`，真实数据库验证仍按上表单独执行目标方言命令。涉及共享边界时执行 `npm run repo:drift-check`。数据库访问尤其注意 `server-drizzle-returning` 与 `sqlite-insert-id-ownership`，避免把方言细节带出数据库层（`package.json:41`、`package.json:43`、`package.json:68`、`AGENTS.md:82`、`scripts/dev/repo-drift-check.ts:241`、`scripts/dev/repo-drift-check.ts:248`）。
