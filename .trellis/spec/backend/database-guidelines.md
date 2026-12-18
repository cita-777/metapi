# 数据库变更的三个同步产物

一次结构变更在同一提交中核对以下三项（`AGENTS.md:55`）。根脚本 `npm run schema:generate` 先运行 `db:generate`，再运行 `schema:contract`（`package.json:55`、`package.json:58`）。

1. **Drizzle 定义**。修改 `src/server/db/schema.ts:4` 所在的表定义文件。生成器的输入和 SQLite 方言见 `drizzle.config.ts:4`。
2. **SQLite 迁移历史**。检查 `drizzle/` 下新增的迁移和元数据。已发布的 SQL 有哈希记录，后续变更追加迁移，禁止改写历史（`drizzle.config.ts:5`、`CONTRIBUTING.md:209`）。
3. **生成契约与 SQL**。`writeSchemaContractFile` 从 SQLite 迁移构建契约，`writeDialectArtifactFiles` 生成 MySQL 和 Postgres 初始化、升级脚本。核对 `src/server/db/generated/` 下的契约和四份 SQL，业务层不手写方言补丁（`src/server/db/schemaContract.ts:268`、`scripts/dev/generate-schema-contract.ts:19`、`src/server/db/schemaArtifactGenerator.ts:451`、`AGENTS.md:59`）。

默认值和列类型在 `src/server/db/schemaMetadata.ts:57` 和 `src/server/db/schemaMetadata.ts:62` 归一化。SQL 拆分复用 `splitMigrationStatements` 或 `splitSqlStatements`（`src/server/db/schemaSql.ts:17`、`src/server/db/schemaSql.ts:24`）。启动兼容逻辑只做必要的增量补齐，须关联具体功能的兼容规范（`AGENTS.md:62`）。

验证迁移重建的结构、增量升级和不兼容变化的拒绝路径，见 `src/server/db/schemaContract.test.ts:9`、`src/server/db/schemaArtifactGenerator.test.ts:70` 和 `src/server/db/schemaArtifactGenerator.test.ts:200`。实库验证入口见 [质量门](quality-guidelines.md)。
