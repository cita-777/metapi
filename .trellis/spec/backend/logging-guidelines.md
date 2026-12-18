# 代理日志与计费

从一次尝试的结果生成日志，避免在路由中再次计算用量或拼接通用字段。入口是 `writeSurfaceProxyLog`，守卫是 `proxy-route-accounting`（`src/server/proxy-core/proxyAccounting.ts:41`、`scripts/dev/repo-drift-check.ts:325`）。

| 场景 | 记录语义 | 依据 |
| --- | --- | --- |
| 上游返回成功，但逻辑请求已取消或超时 | 优先保留请求终止原因，将本次成功状态修正为失败。单次尝试超时另有标记。 | `src/server/proxy-core/proxyAccounting.ts:46`、`src/server/proxy-core/proxyAccounting.ts:63`、`src/server/proxy-core/proxyAccounting.ts:70` |
| 用量来源未知 | 通过 `resolveSurfaceUsage` 解析用量，`resolveAttemptBilling` 处理本次计费。来源为 `unknown` 时估算成本写空值，避免显示为零成本。 | `src/server/proxy-core/proxyAccounting.ts:123`、`src/server/proxy-core/proxyAccounting.ts:150`、`src/server/proxy-core/proxyAccounting.ts:78` |
| 日志写入异常 | 在写入边界捕获并按 `warningScope` 告警，避免附带操作改变请求结果。 | `src/server/proxy-core/proxyAccounting.ts:88` |

回归时同时断言客户端收到的响应和记账结果。例如 Completions 流中断时保留已发送的响应，只结算已观察到的用量。图片与视频的估价异常分别按对应策略断言（`src/server/routes/proxy/proxyAccounting.test.ts:235`、`src/server/routes/proxy/proxyAccounting.test.ts:263`）。
