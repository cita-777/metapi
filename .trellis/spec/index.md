# Metapi 工程规范

通用规范按基线 `5ea2f9d5` 的代码编写。文中的文件行号相对仓库根目录，指向该版本。若子目录有更具体的 `AGENTS.md`，在其范围内优先遵循（`AGENTS.md:3`）。

| 入口 | 什么时候读 |
| --- | --- |
| [后端](backend/index.md) | 修改路由、代理调度、协议转换、平台、日志、错误处理或数据库时。含账户与路由、更新中心、URL 规范化契约。 |
| [前端](frontend/index.md) | 修改原版或 V2g 的页面、组件、请求、状态或打包时。含连接筛选、品牌与发行选择契约。 |
| [开发指南](guides/index.md) | 编写文档、抽取共享逻辑或联动修改服务端和管理端时。 |

跨端字段改动可从 [站点列表示例](guides/cross-layer-thinking-guide.md) 开始。涉及共享架构边界时，核对 [后端质量门](backend/quality-guidelines.md) 和 [前端质量门](frontend/quality-guidelines.md) 中适用的检查，并执行 `npm run repo:drift-check`（`AGENTS.md:82`）。
