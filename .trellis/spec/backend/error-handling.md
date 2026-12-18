# 错误处理与失败分类

## 先判断哪一级还能继续

| 决策 | 依据 |
| --- | --- |
| 请求是否允许再试 | `shouldRetryProxyRequest` 先检查 `requestCanRetry`，再按状态码与错误文本判断。模型不支持和通道兼容问题可能换通道解决，明显的请求结构问题应停止。见 `src/server/services/proxyRetryPolicy.ts:89`、`src/server/services/proxyRetryPolicy.test.ts:23` 和 `src/server/services/proxyRetryPolicy.test.ts:35`。 |
| 同站还有没有必要换端点 | `shouldAbortSameSiteEndpointFallback` 在请求不能重试时直接中止。否则仅对 408、429 和 500 以上（含 500）的状态检查中止模式。例如 429 可允许重试，同时限流文案可让同站回退停止（`src/server/services/proxyRetryPolicy.ts:92`、`src/server/services/proxyRetryPolicy.ts:101`、`src/server/services/proxyRetryPolicy.test.ts:56`）。 |
| 还有没有通道重试次数 | 用 `canRetryProxyChannel` 同时检查请求状态和已用次数（`src/server/services/proxyChannelRetry.ts:13`）。 |
| 流读取失败能否交回重试 | `handleSurfaceStreamReadError` 仅在尚未发送响应头且请求仍可重试时重新抛出，其他情况返回失败结果（`src/server/proxy-core/surfaces/sharedSurface.ts:332`）。 |

改超时匹配时同步核对路由健康与站点端点分类。两处都展开 `RETRYABLE_TIMEOUT_PATTERNS`（`src/server/services/proxyRetryPolicy.ts:20`、`src/server/services/tokenRouter.ts:182`、`src/server/services/siteApiEndpointService.ts:22`）。

## 保留错误语义

通用异常取消息用 `errorMessage`，传入兜底文案时支持带消息属性的对象。任务摘要用 `summarizeTaskError`，对象无法序列化时仍能返回兜底字符串（`src/server/shared/errors.ts:1`、`src/server/shared/errors.ts:12`）。涉及端点异常时先看 `getSurfaceRequestFailure` 对异常类型的识别，避免提前压成字符串（`src/server/proxy-core/surfaces/sharedSurface.ts:218`）。
