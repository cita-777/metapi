# 代理编排

按[服务端分层](../../../AGENTS.md#server-layers)选择改动入口：

- 端点回退走 [executeEndpointFlow()](orchestration/endpointFlow.ts)。
- 各协议入口通过 [sharedSurface.ts](surfaces/sharedSurface.ts) 复用 OAuth 刷新恢复、通道选择、会话绑定以及成功和失败时的记账与日志流程。
- 公共日志字段、用量解析和单次尝试的计费逻辑集中在 [proxyAccounting.ts](proxyAccounting.ts)。
- 整体读取上游响应正文时调用 [readRuntimeResponseText()](executors/types.ts)，避免直接调用 `.text()`。

按[测试写法](../../../AGENTS.md#测试写法)用黑盒 E2E 验证跨层行为。先执行 `npm run build:server` 和 `npm run build:web`，再执行 [`npm run e2e:proxy`](../../../test/scripts/e2e/run-proxy-e2e.mjs)。如已有对应的协议一致性矩阵，按矩阵核对受影响的场景。
