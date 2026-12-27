# 协议转换

这里只做协议之间的转换，核心转换是纯函数。需要的上下文由调用方传入，兼容策略要再次请求时用调用方注入的回调，不导入路由、Fastify、OAuth、选路和运行时分发，这样同一套转换才能给 HTTP、WebSocket 和测试复用。`repo:drift-check` 会检查导入方向。

- 跨协议的请求字段放在 [canonical/](canonical/)，归一化响应放在 [shared/normalized.ts](shared/normalized.ts)。
- 转换函数写纯函数单测：直接传入协议数据，断言输出或往返后保留的字段。
- 流式结束判定、工具调用顺序和 Gemini 的特殊处理见[协议转换规范](../../../.trellis/spec/backend/transformers.md)。
