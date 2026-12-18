# 协议转换

- 按[服务端分层](../../../AGENTS.md#server-layers)保持协议纯度。[漂移检查](../../../scripts/dev/repo-drift-check.ts)的 `transformers-route-blind` 和 `transformers-runtime-import` 对非测试源码禁止以下导入：
  - 路由层 `routes/**`、`fastify` 及其子路径。
  - `services/oauth` 及其子路径、`services/tokenRouter`、`executors/runtimeExecutor`。其他 OAuth 服务和运行时分发也遵守根规则。
- 请求契约放在 [canonical/](canonical/)，归一化响应契约放在 [shared/normalized.ts](shared/normalized.ts)。需要共享的类型先移到中立模块。
- 按[测试写法](../../../AGENTS.md#测试写法)为转换函数写纯函数单测。直接传入协议数据，断言转换结果或往返转换保留的字段，参见 [envelope.test.ts](canonical/envelope.test.ts) 和 [normalized.test.ts](shared/normalized.test.ts)。
