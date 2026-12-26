# 代理编排与端点回退

## 一次请求中的多次尝试

1. 通过共享入口选择通道，再处理会话绑定和通道租约。对应 `selectSurfaceChannelForAttempt`、`bindSurfaceStickyChannel` 和 `acquireSurfaceChannelLease`（`src/server/proxy-core/surfaces/sharedSurface.ts:113`、`src/server/proxy-core/surfaces/sharedSurface.ts:144`、`src/server/proxy-core/surfaces/sharedSurface.ts:169`）。
2. 将候选端点交给 `executeEndpointFlow`。普通失败经过恢复和失败回调后，若已到最后一个端点、禁用跨协议回退、策略要求中止或未允许降级，就返回失败（`src/server/proxy-core/orchestration/endpointFlow.ts:103`、`src/server/proxy-core/orchestration/endpointFlow.ts:174`、`src/server/proxy-core/orchestration/endpointFlow.ts:221`）。
3. OAuth 刷新恢复复用 `trySurfaceOauthRefreshRecovery`。恢复成功后，成功回调应收到恢复后的请求元数据；回调本身失败不改变路由结果（`src/server/proxy-core/surfaces/sharedSurface.ts:274`、`src/server/proxy-core/orchestration/endpointFlow.test.ts:298`、`src/server/proxy-core/orchestration/endpointFlow.test.ts:329`）。
4. 通过 `recordProxyAttemptSuccess` 或 `recordProxyAttemptFailure` 记录尝试，公共字段与用量交给 [日志和计费](logging-guidelines.md)（`src/server/proxy-core/surfaces/sharedSurface.ts:402`、`src/server/proxy-core/surfaces/sharedSurface.ts:429`）。

## 读取响应

- 整体读取上游正文用 `readRuntimeResponseText`，包括失败正文。流式读取可用 `getRuntimeResponseReader`。见 `src/server/proxy-core/executors/types.ts:138`、`src/server/proxy-core/executors/types.ts:237` 和 `proxy-surface-body-read`（`scripts/dev/repo-drift-check.ts:363`）。
- 本地观察到首字节超时且仍有候选时，单独处理回退开关。不要把上游 HTTP 408 当作本地计时器触发。见 `src/server/proxy-core/orchestration/endpointFlow.ts:161`、`src/server/proxy-core/orchestration/endpointFlow.first-byte-timeout.test.ts:87` 和 `src/server/proxy-core/orchestration/endpointFlow.first-byte-timeout.test.ts:124`。
- Codex 请求头和会话处理沿用提供方配置与共享请求头工具。WebSocket 传输集中在 `src/server/proxy-core/runtime/codexWebsocketRuntime.ts:7`，职责见 `AGENTS.md:39`。

## 下游 JSON 请求解压

### 范围

仅在 `proxyRoutes` 的转发类 POST 路由接入，复用 `isManagedProxySurface`。管理端、文件、图像变体、multipart 和 WebSocket 升级沿用原路径。

### 入口

`proxyAuthMiddleware` 在 `onRequest` 鉴权。`registerProxyRequestDecompression(app, consumeDeferredProxyRequest)` 在 `preParsing` 解码，保留 Fastify 的 JSON 解析器和原型键策略，在 `preValidation` 更新长度，复核托管密钥当前额度后再计数。内部转发沿用既有鉴权上下文。

### 字节与头部

`Content-Type: application/json` 有编码时，复用 `shared/contentEncoding.ts` 的解析与解码器选择。按逆序流式处理，原始输入和每层输出各自受 `request.routeOptions.bodyLimit` 限制。返回流的 `receivedEncodedLength` 用于核对上传长度。成功后清除旧编码与分块传输头，按解码字节更新 `content-length`。调试采集只保留有效长度，排除下游凭据、Cookie 和内部头。

### 校验与错误

| 条件 | 结果 |
| --- | --- |
| 未通过鉴权 | 保留鉴权错误，不创建解码器 |
| 编码未知 | 415 |
| 超过 4 层或任一层超出字节限制 | 413，停止全部解码流 |
| 压缩数据损坏、截断、尾部杂数据或 JSON 无效 | 400 |
| 客户端中途断开 | 销毁解码流，释放缓冲区 |

入口错误调用 `proxyErrorPayload` 按路由返回 OpenAI、Messages 或 Gemini 格式。解析失败不扣次数、不进入选路和计费。

### 示例

`Content-Encoding: gzip, zstd` 先解 zstd 再解 gzip。省略编码沿用原始流。`identity` 不创建解码器。缺少 gzip 尾部校验的请求即使已产出完整 JSON 也必须拒绝。

### 回归

运行 `proxy-core/requestDecompression.integration.test.ts` 核对入口、限额、断开和错误格式。运行 `proxy-core/conformance/requestDecompression.integration.test.ts` 对比四协议的模拟上游正文，核对调试头、用量、费用及失败零计数。

### 流生命周期

不要把原始 HTTP 请求直接放入 `pipeline`，否则出错时可能在返回协议错误前关闭连接。用 `payload.pipe(input)` 连接独立的限长流，在管道结束时解绑，客户端断开时主动销毁管道。
