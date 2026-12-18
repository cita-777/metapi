# 数据库契约与迁移

- [已发布的迁移](../../../CONTRIBUTING.md#版本与发布维护)已记录 SQL 哈希，禁止改写。后续变化追加迁移。
- 按[数据库规则](../../../AGENTS.md#database-rules)同步提交三类文件。修改 [schema.ts](schema.ts) 后，在仓库根目录执行 [`npm run schema:generate`](../../../package.json)，依次运行：
  1. `npm run db:generate` 按 [drizzle.config.ts](../../../drizzle.config.ts) 在 [drizzle/](../../../drizzle/) 生成 SQLite 迁移。
  2. `npm run schema:contract` [重新生成](../../../scripts/dev/generate-schema-contract.ts) [generated/](generated/) 下的契约和 MySQL、Postgres 初始化与升级 SQL。
- 方言相关的列类型推断和默认值规范化集中在 [schemaMetadata.ts](schemaMetadata.ts)。
- 修改 schema 后按[本地检查](../../../AGENTS.md#本地检查)使用隔离测试库，补跑 `npm run smoke:db`、`npm run test:schema:parity`、`npm run test:schema:upgrade` 和 `npm run test:schema:runtime`。
