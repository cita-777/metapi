# 数据库变更的三个同步产物

一次结构变更在同一提交中核对以下三项（`AGENTS.md:55`）。根脚本 `npm run schema:generate` 先运行 `db:generate`，再运行 `schema:contract`（`package.json:55`、`package.json:58`）。

1. **Drizzle 定义**。修改 `src/server/db/schema.ts:4` 所在的表定义文件。生成器的输入和 SQLite 方言见 `drizzle.config.ts:4`。
2. **SQLite 迁移历史**。检查 `drizzle/` 下新增的迁移和元数据。已发布的 SQL 有哈希记录，后续变更追加迁移，禁止改写历史（`drizzle.config.ts:5`、`CONTRIBUTING.md:209`）。
3. **生成契约与 SQL**。`writeSchemaContractFile` 从 SQLite 迁移构建契约，`writeDialectArtifactFiles` 生成 MySQL 和 Postgres 初始化、升级脚本。核对 `src/server/db/generated/` 下的契约和四份 SQL，业务层不手写方言补丁（`src/server/db/schemaContract.ts:268`、`scripts/dev/generate-schema-contract.ts:19`、`src/server/db/schemaArtifactGenerator.ts:451`、`AGENTS.md:59`）。

默认值和列类型在 `src/server/db/schemaMetadata.ts:57` 和 `src/server/db/schemaMetadata.ts:62` 归一化。SQL 拆分复用 `splitMigrationStatements` 或 `splitSqlStatements`（`src/server/db/schemaSql.ts:17`、`src/server/db/schemaSql.ts:24`）。启动兼容逻辑只做必要的增量补齐，须关联具体功能的兼容规范（`AGENTS.md:62`）。

验证迁移重建的结构、增量升级和不兼容变化的拒绝路径，见 `src/server/db/schemaContract.test.ts:9`、`src/server/db/schemaArtifactGenerator.test.ts:70` 和 `src/server/db/schemaArtifactGenerator.test.ts:200`。实库验证入口见 [质量门](quality-guidelines.md)。

## 用量整数和投影进度

- `0037_usage_counter_range` 仅登记契约变化。SQLite 的 `INTEGER` 原本就能表示 64 位整数，迁移不重建表。回放旧迁移时，`schemaMetadata.ts` 按实际执行过的迁移区分旧契约和新契约。MySQL 和 PostgreSQL 按真实列类型判定，禁止把旧的 `INT` 按列名直接认作 `BIGINT`。
- 只有 `isUsageCounter()` 中的非主键列可从 `integer` 扩到 `bigint`，可空性与默认值必须一致。运行时把已有用量列交给生成器校验，不能通过忽略重复加列错误跳过扩容。每表合并一次变更，大表升级可能持锁或重写，升级前备份并预留维护时间。
- 驱动连接、Drizzle 和跨库迁移只接受 JS 安全整数范围内的用量。整数求和可能返回 `NUMERIC` 或 `DECIMAL`，读回后须能直接相加。用量冲突更新在 SQL 内检查非负增量的上界，越界触发非空约束，使整批汇总与检查点一起回滚。洞察有独立检查点，重试不重复累计已提交的用量。
- 定时投影和管理快照预热在调度入口捕获失败，按任务限频记录错误类型或数据库代码。手动等待投影仍收到原始异常。测试见 `usageAggregationService.lease.test.ts` 和 `runtimeSchemaBootstrap.live.test.ts`。
- 旧版 PostgreSQL 连接会把扩容列返回为字符串，洞察和通道耗时在 JS 中相加会发生拼接。更新中心沿用[数据库高水位规则](update-center-local-upgrade.md)，尝试新契约后不得直接切回旧契约，所有方言都须恢复匹配的数据库、data 和 runtime 备份才能降级。

## 上游移除和跨站签到

- 结构迁移 `0036_detached_checkin_owner` 只允许 `checkin_logs.account_id` 从非空改为可空，现有外键和普通删除的级联行为不变。SQLite 发布使用 Drizzle 的表重建迁移，MySQL 和 PostgreSQL 的升级由同一契约生成。生成器和运行时共用 `allowsDetachedCheckinOwner()`，其他不兼容列变化继续拒绝。
- 运行库升级由 `removeRetiredUpstreams()` 持有统计维护租约并在事务内执行。清理专属账号、令牌、授权池、通道、规则与历史，保留混合路由的其他成员。不以全部清空再重算取代定向删除。只剩退出通道的白名单不能变为无限制。完成标记 `retired_upstream_cleanup_v1` 不随设置备份导入或导出，回退后若重新出现已移除站点仍需清理。
- 代理和签到日志以记录时的身份快照为准。若当前账号将被删除而签到属于保留站点，先解除外键，保留原始快照。查询返回 `accountId: null`、`canRetry: false`，不得参与重试和当前连接统计。保留站点发生重绑时，应清理旧代次的退出平台凭据。
- 视频任务缺少平台快照。用创建时间、账号身份变更和凭据代次判断创建时的站点，并核对主地址或备用端点。单凭现账号、通道或域名不能删除。确认属于保留站点的任务即使重绑后解除关联，也保留原地址和凭据。站点改址不影响这一规则，除非旧地址指向其他已退出的站点。来源不明或证据冲突（包括退出来源与地址不符）时，保留所有者、模型和快照，解除账号与通道关联，清空 `tokenValue`。此时对 `/v1/videos/:id` 的 GET 和 DELETE 请求，所有者收到 410，其他人收到 404。代理不访问上游或修改记录。凭据比较在数据库内使用 `exactTextMatch()`，MySQL 两列按字节比较。
- 签到、代理日志、调试记录与关联事件没有平台或站点快照时，先核对身份记录的前后代次和创建时间。重绑同秒、代次断档、账号与通道指向不一致时，无法确认归属的历史保留并解除失效关联。已确认原站点的无快照日志可只保存 `{ version: 1, kind: 'site', siteId, platform }`，供尚未处理该条明细的投影读取。不能补造凭据或身份代次。
- 旧投影可能横跨重绑时点。汇总足以覆盖现账号分配，不能证明所有明细都在重绑后计入。核对原站和现站汇总与可用明细总量，把无明细余量视作受保护的历史。两个退出请求只有一个误记到保留站点、保留站点另有两条明细过期和一条明细仍在时，应留三次用量。
- 日、小时与模型日统计的总次数必须等于成功与失败次数之和。无明细历史的费用、用量和延迟随对应请求整体保留。洞察检查点只记录创建时区，清理时按请求 UTC 时间和实际存在的日期分组核对。每轮对同一日期的变更只通知一次，后续批次消除歧义后要重新核对先前的待定项。多个日期仍无法区分时保留相应余量。回归覆盖 UTC 与 Asia/Taipei 之间的跨日切换，以及同批交错和跨页的日期变更。
- 用量批次、重算、洞察检查点创建和洞察批次写入共用 `runUnderProjectionLease()`。退出上游、恢复出厂、清空用量和保留期清理通过 `runWithUsageAggregationMaintenance(async (tx) => …)` 使用同一事务入口。事务先按 `USAGE_PROJECTOR_KEY` 和原 `leaseToken` 续期并持锁到提交，再处理明细、汇总和检查点。过期但未被接管可继续。MySQL 同值更新返回零行时，用 `FOR UPDATE` 复核令牌。更新进度不能回写读取时的租约字段。
- 失去租约时回滚本次事务，保留新持有者的租约和 `lastError`。投影返回已提交的进度，维护操作报 409 并提示重试。日志保留期删除与 `insight_raw_retained_from` 更新同事务提交。`usageAggregationService.lease.test.ts` 在读完后换持有者并执行清理，核对两份检查点和所有汇总均不再变化。外部隔离库用第二个连接验证行锁。
- 使用量与洞察分别读取各自的投影检查点。只修正已投影的明细，保留游标和已过原始日志保留期的汇总。核对重绑前后两侧的站点日、小时和模型日汇总。明细完整时按来源重新分配，明细缺失时只替换可核对的差额。无来源快照的已投影洞察使用原分组与计量方法扣回退出平台的贡献。投影新日志优先按来源快照匹配现存站点，避免套用重绑之后的账号归属。
- 删除路由授权时，在事务内按下游密钥 ID 的顺序锁定策略行。用同一版模型和路由授权决定是否停用。不得改写请求计数或密钥值。
- 验证 `retiredUpstreamCleanup.test.ts` 的回滚、重启、混合站点、跨页扫描、异站签到、双向重绑、同一时间分批投影和无明细汇总。配合 `schemaArtifactGenerator.test.ts`、三方言契约校验和 `CheckinPage.test.tsx`。升级前说明删除不可逆，应用降级不会恢复已提交的记录。
