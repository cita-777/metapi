# 数据库契约与迁移

结构在 [schema.ts](schema.ts) 定义。SQLite 迁移由它生成，MySQL 和 PostgreSQL 的 SQL 再由回放这些迁移得到的契约生成，不在业务代码里手写方言补丁。

1. 修改 `schema.ts` 后运行 `npm run schema:generate`，把 SQLite 迁移、[generated/](generated/) 下的契约和两种方言的 SQL 一起提交。
2. 已发布的迁移有 SQL 哈希，只能追加新迁移。
3. 用临时库运行 `npm run smoke:db`、`npm run test:schema:parity`、`npm run test:schema:upgrade` 和 `npm run test:schema:runtime`。

`DB_PARITY_MYSQL_URL` 和 `DB_PARITY_POSTGRES_URL` 没有设置时，对应方言的用例会跳过，命令仍然成功退出。要确认某种方言，看它的用例是否真的执行了。设置了这两个变量后不要直接跑完整的 `npm test`，多个实库测试会互相干扰。

列类型推断和默认值规范化在 [schemaMetadata.ts](schemaMetadata.ts)。历史清理、统计投影和身份归属的约束见[数据库规范](../../../.trellis/spec/backend/database-guidelines.md)。
