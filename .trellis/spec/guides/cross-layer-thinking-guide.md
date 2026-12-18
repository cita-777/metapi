# 跨层改动示例：站点列表字段

两个管理端可以在同一服务上读写站点，却请求不同视图。修改列表字段时，先查消费方，再沿请求确认返回结构（`AGENTS.md:11`）。

1. **核对调用方**。原版站点页调用 `getSites`，V2g 的 `useSites` 调用 `getManagementSites` 并传递取消信号。后者显式选择管理视图（`src/web/pages/Sites.tsx:459`、`src/web/v2g/src/pages/management/resourceQueries.ts:11`、`src/web/api.ts:763`、`src/web/api.ts:765`）。
2. **核对响应形状**。站点路由按视图分支，管理列表经 `projectManagementSite` 逐项选取字段。检查缺失值的处理，例如排序缺省为零、全局权重缺省为一（`src/server/routes/api/sites.ts:130`、`src/server/routes/api/sites.ts:138`、`src/server/services/managementResourceProjection.ts:14`、`src/server/services/managementResourceProjection.ts:22`）。
3. **同步类型**。`ManagementSite` 在 `src/server/shared/managementResources.ts:3` 定义，经 `src/shared/managementResources.ts:1` 导出，由 `src/web/api.ts:10` 引用。沿这条路径扩展契约，避免在页面复制字段定义（`AGENTS.md:9`）。
4. **验证双向可见性**。先由原版写入、管理视图读取，再反向核对。管理响应只返回允许展示的字段，测试见 `src/server/routes/api/managementResources.test.ts:72` 和 `src/server/routes/api/managementResources.test.ts:92`。若增加持久化列，同时执行 [数据库变更](../backend/database-guidelines.md) 的三项同步检查（`AGENTS.md:55`）。
