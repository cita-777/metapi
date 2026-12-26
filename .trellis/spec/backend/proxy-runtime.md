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

## 客户端标识与用量

- 在选择透传字段、推导 OAuth 客户端标识和会话之前，使用 `shared/headers.ts` 的 `withoutConnectionHeaders` 移除下游 `Connection` 及其声明的逐跳字段。空值也移除该头。按逗号拆分所有值，忽略大小写和两侧空白。WebSocket 直连和回退到 HTTP 共享过滤结果。代理随后生成的鉴权、版本、内容类型和连接头不受下游声明影响。回归见 `shared/headers.test.ts`、`services/upstreamRequestBuilder.test.ts` 和 `responses.codex-oauth.test.ts`。
- Responses WebSocket 每轮复验握手密钥。回退到 HTTP 时丢弃原来的 `Authorization`、`x-api-key` 和 `x-goog-api-key`，固定使用不带查询参数的 `/v1/responses`。只注入本轮 `currentAuth.token`，使 HTTP 中间件继承当前策略和计费身份。注入的凭据不能进入调试记录或发往上游。见 `responsesWebsocketSurface.test.ts` 和 `proxy-core/conformance/protocol.integration.test.ts` 的双密钥测试。
- `buildUpstreamEndpointRequest` 和 `buildClaudeCountTokensUpstreamRequest` 只在下游 `User-Agent` 以 `claude-cli/` 开头时采用该值和非空的 `x-app`。未提供应用名时保留 `cli`，其他客户端沿用默认标识。Claude OAuth 和 API Key 分别使用账户生成的 `Authorization` 和 `x-api-key`。协议前缀不能放行凭据、Cookie 或网络来源。
- `extractCodexResponsesIdentity` 只为 Responses 选取线程、请求、窗口、父线程及子任务标识。不能放行整个 `x-codex-*`。客户端显式提供 `session-id` 时，Codex 运行时同时保留该拼写和已有的 `Session_id`，仍按原会话优先级取值。用 `services/upstreamRequestBuilder.test.ts` 验证普通 Responses 和 Codex 两条路径。
- 站点请求头在 `withSiteRecordProxyRequestInit` 或 `withSiteProxyRequestInit` 合并。默认请求值优先，仅 `customHeadersOverrideRequestHeaders` 开启时站点值优先。见 `services/siteProxy.test.ts`。
- `chatSurface` 以 `hasProxyUsagePayload` 确认上游报告过用量，`getStreamUsage()` 返回同一次尝试经 `mergeProxyUsage` 聚合的计数。不要从下游 SSE 反推计费，也不要把初始零值当作上游报告。输出顺序见[协议转换](transformers.md#chat-响应和流式用量)。
