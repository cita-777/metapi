# 代理编排与端点回退

## 一次请求中的多次尝试

1. 通过共享入口选择通道，再处理会话绑定和通道租约。对应 `selectSurfaceChannelForAttempt`、`bindSurfaceStickyChannel` 和 `acquireSurfaceChannelLease`（`src/server/proxy-core/surfaces/sharedSurface.ts:113`、`src/server/proxy-core/surfaces/sharedSurface.ts:144`、`src/server/proxy-core/surfaces/sharedSurface.ts:169`）。
2. 将候选端点交给 `executeEndpointFlow`。普通失败经过恢复和失败回调后，若已到最后一个端点、禁用跨协议回退、策略要求中止或未允许降级，就返回失败（`src/server/proxy-core/orchestration/endpointFlow.ts:103`、`src/server/proxy-core/orchestration/endpointFlow.ts:174`、`src/server/proxy-core/orchestration/endpointFlow.ts:221`）。
3. OAuth 刷新恢复复用 `trySurfaceOauthRefreshRecovery`。恢复成功后，成功回调应收到恢复后的请求元数据；回调本身失败不改变路由结果（`src/server/proxy-core/surfaces/sharedSurface.ts:274`、`src/server/proxy-core/orchestration/endpointFlow.test.ts:298`、`src/server/proxy-core/orchestration/endpointFlow.test.ts:329`）。
4. 通过 `recordProxyAttemptSuccess` 或 `recordProxyAttemptFailure` 记录尝试，公共字段与用量交给 [日志和计费](logging-guidelines.md)（`src/server/proxy-core/surfaces/sharedSurface.ts:402`、`src/server/proxy-core/surfaces/sharedSurface.ts:429`）。

## 对话协议与模型列表

`readProtocolRoutingMode()` 是策略的唯一读取入口，当前固定返回 `default`。`withConversationProtocol` 只为 Chat、Messages、Responses 和 Gemini 注入请求上下文。Messages 和 Gemini 的计数动作、Responses compact 沿用所属协议。WebSocket 每轮重新取策略，预览、上轮通道复用和内部 HTTP 转发复用当轮上下文。旧 Completions、向量、图像、搜索、视频等入口不读取此策略。

端点先满足文件、前文和工具配对限制，再应用运行时顺序。优先模式将可用的同协议端点移到首位，严格模式只保留同协议端点。OAuth 刷新在原端点重建请求。`disableCrossProtocolFallback` 限制跨端点回退，不能决定首个端点。严格模式无候选时返回含协议名称的 503，按无通道规则记零次派发。回归见 `proxy-core/conformance/protocolRouting.integration.test.ts`。

Gemini 列表从可见路由、密钥允许的模型、已发现模型和启用通道上显式填写的 `sourceModel` 收集候选。只保留具体模型名，排除通配模式、正则和搜索伪模型。来源名须作为下游请求重新匹配路由且有可用通道，才能用于选择来源和生成本地列表。精确路由为派发回填的名称不作为额外候选。逐个核对密钥权限，同批模型复用授权路由的对外名称，翻页和刷新后重新核对。

首次自动选择时，`TokenRouter.getAvailableModels` 与 `TokenRouter.selectModelListSource` 复用批量加载的路由和通道快照，按 `supportsPublicGeminiModelList` 区分平台。优先在全部候选路由中选择可用的原生列表通道，再考虑兼容站点和使用内部发现接口的账户通道。查找来源不得提前消耗其他通道的轮询或加权选择。指定通道和已有游标直接校验原通道，不参与平台优先排序。

仅自动选择来源的首页请求，在首次选不到来源或本地列表为空时调用一次 `routeRefreshWorkflow.refreshModelsAndRebuildRoutes()`，然后重新计算候选并选择来源。仍无可用模型时返回 503。指定通道、翻页、原生列表成功返回和上游失败后的换通道均不触发刷新。上游失败沿用原尝试上限。回归见 `proxy-core/conformance/geminiModelList.integration.test.ts`。

每个进程最多保留 1024 个随机游标，10 分钟到期。游标绑定密钥、API 版本、模型、通道、账号身份和凭据摘要，原生请求还固定 API 地址。翻页通过 `TokenRouter.selectPreferredChannel` 复核原账号。OAuth 路由单元只允许首页选中的成员，成功和拒绝均不推进通道或成员的轮询。无效游标返回 400。来源不可用、原成员停用或冷却、身份或凭据变化时返回 503，不换来源。

兼容站点与账户通道的本地列表在首页确定可见名称的顺序。同一次分页的游标共享这一份名称数组，后续页按原位置划定范围，只复核本页名称的目录来源、当前权限和可用性。通配路由仍能匹配某个名称时，也要确认密钥、路由、通道或发现记录仍列出该名称。已不可见的名称跳过，不从下一页补位，新增名称等下次读取首页再展示。只要后面还有名称，即使本页为空也返回后续游标。

原生列表只转发 `pageSize` 和本地游标对应的上游 `pageToken`，保留通过过滤的模型条目的全部字段，空页保留上游给出的后续游标。带有分页参数时，按 `proxyRetryPolicy.isProxyRequestParameterError` 识别上游的 400、422 参数错误（含上游游标失效），原样返回状态码和错误正文，不记通道失败、不触发冷却或换通道。

上游返回 400 且 `error.status` 为 `FAILED_PRECONDITION` 时，地区或计费等前置条件错误计入通道失败。首页按原重试策略换通道，翻页保留来源并返回上游错误。`INVALID_ARGUMENT` 中明确的 `API_KEY_INVALID` 仍按鉴权失败处理。其他鉴权失败、限流、5xx、网络错误和未带分页参数的请求沿用原失败处理。

## 读取响应

- 整体读取上游正文用 `readRuntimeResponseText`，包括失败正文。流式读取可用 `getRuntimeResponseReader`。见 `src/server/proxy-core/executors/types.ts:138`、`src/server/proxy-core/executors/types.ts:237` 和 `proxy-surface-body-read`（`scripts/dev/repo-drift-check.ts:363`）。
- 本地观察到首字节超时且仍有候选时，单独处理回退开关。不要把上游 HTTP 408 当作本地计时器触发。见 `src/server/proxy-core/orchestration/endpointFlow.ts:161`、`src/server/proxy-core/orchestration/endpointFlow.first-byte-timeout.test.ts:87` 和 `src/server/proxy-core/orchestration/endpointFlow.first-byte-timeout.test.ts:124`。
- Codex 请求头和会话处理沿用提供方配置与共享请求头工具。WebSocket 传输集中在 `src/server/proxy-core/runtime/codexWebsocketRuntime.ts:7`，职责见 `AGENTS.md:39`。

## 下游 JSON 请求解压

### 范围

仅在 `proxyRoutes` 的转发类 POST 路由接入，复用 `isManagedProxySurface`。管理端、文件、图像变体、multipart 和 WebSocket 升级沿用原路径。

### 入口

`proxyAuthMiddleware` 在 `onRequest` 鉴权。带编码的 JSON 请求在 `preParsing` 处理，沿用 Fastify 的 JSON 解析器和原型键策略。`preValidation` 处理头部后，`consumeDeferredProxyRequest` 用首次通过的令牌重新鉴权，再比对来源和密钥 ID。两者都一致时采用最新策略，托管密钥才计一次。

若上传期间令牌改绑，先检查新密钥。停用、过期或额度耗尽时返回对应鉴权错误（如 403）。新密钥通过鉴权后，若身份与首次鉴权不同则返回 401。两种情况均不计次、不转发。

配置了 `proxyGlobalConcurrencyLimit` 或 `proxyRequestTimeoutSec` 时，`beginEncodedRequest` 在创建解码器之前申请逻辑请求名额并开始计时。处理器复用该请求及其截止时间，接收复查后的鉴权上下文。两项均关闭或没有编码头时，仍从处理器开始管理生命周期。WebSocket 转 HTTP 的内部请求复用外层生命周期和鉴权结果。

### 字节与头部

`Content-Type: application/json` 有编码时，复用 `shared/contentEncoding.ts` 的解析与解码器选择。`Content-Encoding: identity` 不创建解码器，只删除 `Content-Encoding`，保留原有的 `Transfer-Encoding` 和 `Content-Length`。

实际解码时按逆序流式处理，原始输入和每层输出各自受 `request.routeOptions.bodyLimit` 限制。返回流的 `receivedEncodedLength` 用于核对上传长度。仅在实际解码成功后清除 `Content-Encoding` 和 `Transfer-Encoding`，按解码后的字节数更新 `Content-Length`。

调试会话和每次上游尝试共用 `serializeTraceRequestHeaders`，在截断和写库前过滤 `X-Metapi-*` 及凭据类请求头。与协议头透传共用 `shared/headers.ts` 的 `isCredentialHeader`，忽略大小写，覆盖 `Authorization`、`Cookie` 及带协议前缀的密钥和令牌。调试地址和路径中的 `key` 查询值清空，保留其余参数。只处理写入副本，转发内容不变，历史记录沿用过期清理。

### 校验与错误

| 条件 | 结果 |
| --- | --- |
| 未通过鉴权 | 保留鉴权错误，不创建解码器 |
| 全局并发名额已满 | 创建解码器前返回 429 |
| 上传或解压达到总截止时间 | 返回 504，停止解码，关闭未收完正文的连接 |
| 密钥已停用、过期或额度耗尽 | 403，不转发、不计次 |
| 复查鉴权通过，但令牌来源或密钥 ID 变化 | 401，不转发、不计次 |
| 编码未知 | 415 |
| 超过 4 层或任一层超出字节限制 | 413，停止全部解码流 |
| 压缩数据损坏、截断、尾部杂数据或 JSON 无效 | 400 |
| 客户端中途断开 | 销毁解码流，释放缓冲区 |

鉴权错误沿用鉴权中间件格式。正文、并发和超时错误调用 `proxyErrorPayload` 按路由返回 OpenAI、Messages 或 Gemini 格式。解析失败不扣次数、不进入选路和计费。

### 示例

`Content-Encoding: gzip, zstd` 先解 zstd 再解 gzip。省略编码沿用原始流。`identity` 不创建解码器。缺少 gzip 尾部校验的请求即使已产出完整 JSON 也必须拒绝。

### 回归

用 `proxy-core/requestDecompression.integration.test.ts` 在并发上限为 1 时核对名额释放、截止时间、密钥归属与策略更新。用 `proxy-core/conformance/requestDecompression.integration.test.ts` 对比四协议的模拟上游正文、调试头和结算结果。用 `services/proxyDebugTraceStore.test.ts` 核对调试记录和截断预览。

### 流生命周期

不要把原始 HTTP 请求直接放入 `pipeline`，否则出错时可能在返回协议错误前关闭连接。用 `payload.pipe(input)` 连接独立的限长流，在管道结束时解绑，客户端断开或超时时主动销毁管道。未进入处理器时，在响应完成或连接关闭后释放名额。已进入处理器时，等处理器和响应都结束后释放一次。

## 客户端标识与用量

- 在选择透传字段、推导 OAuth 客户端标识和会话之前，使用 `shared/headers.ts` 的 `withoutConnectionHeaders` 移除下游 `Connection` 及其声明的逐跳字段。空值也移除该头。按逗号拆分所有值，忽略大小写和两侧空白。WebSocket 直连和回退到 HTTP 共享过滤结果。代理随后生成的鉴权、版本、内容类型和连接头不受下游声明影响。回归见 `shared/headers.test.ts`、`services/upstreamRequestBuilder.test.ts` 和 `responses.codex-oauth.test.ts`。
- Responses WebSocket 每轮复验握手密钥。回退到 HTTP 时丢弃原来的 `Authorization`、`x-api-key`、`x-goog-api-key` 和握手中的正文编码、长度、类型及传输编码头，固定使用不带查询参数的 `/v1/responses`。只注入本轮 `currentAuth.token`，使 HTTP 中间件继承当前策略和计费身份。注入的凭据和内部传输标记不能进入调试记录或发往上游。见 `responsesWebsocketSurface.test.ts` 和 `proxy-core/conformance/protocol.integration.test.ts` 的双密钥测试。
- `buildUpstreamEndpointRequest` 和 `buildClaudeCountTokensUpstreamRequest` 只在下游 `User-Agent` 以 `claude-cli/` 开头时采用该值和非空的 `x-app`。未提供应用名时保留 `cli`，其他客户端沿用默认标识。Claude OAuth 和 API Key 分别使用账户生成的 `Authorization` 和 `x-api-key`。协议前缀不能放行凭据、Cookie 或网络来源。
- `extractCodexResponsesIdentity` 只为 Responses 选取线程、请求、窗口、父线程及子任务标识。不能放行整个 `x-codex-*`。客户端显式提供 `session-id` 时，Codex 运行时同时保留该拼写和已有的 `Session_id`，仍按原会话优先级取值。用 `services/upstreamRequestBuilder.test.ts` 验证普通 Responses 和 Codex 两条路径。
- 站点请求头在 `withSiteRecordProxyRequestInit` 或 `withSiteProxyRequestInit` 合并。默认请求值优先，仅 `customHeadersOverrideRequestHeaders` 开启时站点值优先。见 `services/siteProxy.test.ts`。
- `chatSurface` 以 `hasProxyUsagePayload` 确认上游报告过用量，`getStreamUsage()` 返回同一次尝试经 `mergeProxyUsage` 聚合的计数。不要从下游 SSE 反推计费，也不要把初始零值当作上游报告。输出顺序见[协议转换](transformers.md#chat-响应和流式用量)。
