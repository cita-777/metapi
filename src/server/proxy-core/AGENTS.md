# 代理编排

Chat、Messages 和 Responses 的 HTTP 入口共用同一套尝试流程，差异留在各自的 surface 里。Gemini 直连和 Responses WebSocket 各有自己的恢复逻辑，改公共流程时要单独核对它们。

- 端点回退走 [executeEndpointFlow()](orchestration/endpointFlow.ts)。
- [conversationRouting.ts](surfaces/conversationRouting.ts) 把对话选路交给 [channelSelection.ts](channelSelection.ts)，由后者查询会话绑定并选通道。直连、Gemini 和 rerank 也调用同一个选择器。Responses WebSocket 的选路要单独核对。
- [sharedSurface.ts](surfaces/sharedSurface.ts) 负责 OAuth 刷新恢复和记录成败。
- 用量解析、计费和日志字段走 [proxyAccounting.ts](proxyAccounting.ts)。
- 整体读取上游正文用 [readRuntimeResponseText()](executors/types.ts)，它带有解压和中断处理。
- Codex 的请求头和会话放在 provider profile，WebSocket 传输放在 [codexWebsocketRuntime.ts](runtime/codexWebsocketRuntime.ts)。

跨层行为用黑盒 E2E 验证，它需要先有构建产物：

```bash
npm run build:server && npm run build:web && npm run e2e:proxy
```

设计约束见[代理编排](../../../.trellis/spec/backend/proxy-runtime.md)和[日志与计费](../../../.trellis/spec/backend/logging-guidelines.md)。
