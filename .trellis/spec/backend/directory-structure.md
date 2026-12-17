# 从请求定位服务端改动

以聊天请求为例，先确定需要改变的是哪个环节。

| 变化 | 落点与依据 |
| --- | --- |
| 增加路径别名 | 在 `src/server/routes/proxy/chat.ts:8` 的 Fastify 适配层复用同一个处理函数。路由只注册、解析上下文和委派，协议转换、重试、流生命周期、计费和持久化由下层负责（`AGENTS.md:19`）。 |
| 增加转发入口 | 在 `src/server/routes/proxy/router.ts:16` 核对生命周期注册、认证钩子和路由注册。区分转发 HTTP、本地资源和连接升级，补齐 `src/server/proxy-core/logicalRequestLifecycle.architecture.test.ts:10` 的覆盖。 |
| 改变重试或结算时机 | 先读 [代理编排](proxy-runtime.md) 和 [失败分类](error-handling.md)。例如 `src/server/routes/proxy/completions.ts:154` 会调用重试策略，策略定义仍在 `src/server/services/proxyRetryPolicy.ts:89`。 |
| 改变消息字段映射 | 从 [协议转换](transformers.md) 的请求或响应契约入手。转换函数不能依赖 HTTP 路由（`AGENTS.md:29`）。 |
| 改变站点配置写入 | 交给站点配置服务，检查 `site-configuration-service`（`scripts/dev/repo-drift-check.ts:290`）。涉及表结构时另走 [数据库变更](database-guidelines.md)。 |

第二个文件需要使用路由中的辅助函数时，按职责移到编排层或 [共享工具](../guides/code-reuse-thinking-guide.md)。禁止从编排层反向导入代理路由，见 `AGENTS.md:23` 和 `proxy-core-routes-proxy-import`（`scripts/dev/repo-drift-check.ts:371`）。
