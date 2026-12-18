# 代理编排与端点回退

## 一次请求中的多次尝试

1. 通过共享入口选择通道，再处理会话绑定和通道租约。对应 `selectSurfaceChannelForAttempt`、`bindSurfaceStickyChannel` 和 `acquireSurfaceChannelLease`（`src/server/proxy-core/surfaces/sharedSurface.ts:113`、`src/server/proxy-core/surfaces/sharedSurface.ts:144`、`src/server/proxy-core/surfaces/sharedSurface.ts:169`）。
2. 将候选端点交给 `executeEndpointFlow`。普通失败经过恢复和失败回调后，若已到最后一个端点、禁用跨协议回退、策略要求中止或未允许降级，就返回失败（`src/server/proxy-core/orchestration/endpointFlow.ts:103`、`src/server/proxy-core/orchestration/endpointFlow.ts:174`、`src/server/proxy-core/orchestration/endpointFlow.ts:221`）。
3. OAuth 刷新恢复复用 `trySurfaceOauthRefreshRecovery`。恢复成功后，成功回调应收到恢复后的请求元数据；回调本身失败不改变路由结果（`src/server/proxy-core/surfaces/sharedSurface.ts:274`、`src/server/proxy-core/orchestration/endpointFlow.test.ts:298`、`src/server/proxy-core/orchestration/endpointFlow.test.ts:329`）。
4. 通过 `recordProxyAttemptSuccess` 或 `recordProxyAttemptFailure` 记录尝试，公共字段与用量交给 [日志和计费](logging-guidelines.md)（`src/server/proxy-core/surfaces/sharedSurface.ts:402`、`src/server/proxy-core/surfaces/sharedSurface.ts:429`）。

## 读取响应

- 整体读取上游正文用 `readRuntimeResponseText`，包括失败正文。流式读取可用 `getRuntimeResponseReader`。见 `src/server/proxy-core/executors/types.ts:166`、`src/server/proxy-core/executors/types.ts:265` 和 `proxy-surface-body-read`（`scripts/dev/repo-drift-check.ts:363`）。
- 本地观察到首字节超时且仍有候选时，单独处理回退开关。不要把上游 HTTP 408 当作本地计时器触发。见 `src/server/proxy-core/orchestration/endpointFlow.ts:161`、`src/server/proxy-core/orchestration/endpointFlow.first-byte-timeout.test.ts:87` 和 `src/server/proxy-core/orchestration/endpointFlow.first-byte-timeout.test.ts:124`。
- Codex 请求头和会话处理沿用提供方配置与共享请求头工具。WebSocket 传输集中在 `src/server/proxy-core/runtime/codexWebsocketRuntime.ts:7`，职责见 `AGENTS.md:39`。
