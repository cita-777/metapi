# 协议转换边界

| 输入或输出 | 如何扩展 | 回归样例 |
| --- | --- | --- |
| 请求 | 在 `createCanonicalRequestEnvelope` 的通用请求结构中处理跨协议字段，保留生成请求的默认值（`src/server/transformers/canonical/envelope.ts:32`）。 | 检查计数请求不夹带提供方专属字段，并覆盖缺省集合（`src/server/transformers/canonical/envelope.test.ts:6`、`src/server/transformers/canonical/envelope.test.ts:33`）。 |
| 响应 | 归一化用量复用 `createEmptyNormalizedUsage` 和 `mergeNormalizedUsage`（`src/server/transformers/shared/normalized.ts:57`、`src/server/transformers/shared/normalized.ts:73`）。 | 若变更共享元数据，用 `toTransformerMetadataRecord` 和 `fromTransformerMetadataRecord` 做往返断言（`src/server/transformers/shared/normalized.test.ts:9`）。 |

需要请求上下文时，由调用方提供转换所需的数据。跨层类型先移到中立模块，转换器不导入路由、Fastify、OAuth 服务、通道路由器或运行时分发模块（`AGENTS.md:29`）。

流式工具调用由各下游在接受增量时用 `accumulateToolCallDelta` 累计一次，归一化时不再累计。Responses 工具事件中的显式 `delta` 逐片追加，即使相邻片段相同也保留。兼容上游的 `*.delta` 事件仅携带累计的 `arguments` 或 `input` 时，和完成快照一样优先按文本前缀补齐后缀。文本匹配失败时，`function_call` 不重复输出语义相等的完整 JSON 对象，`custom_tool_call` 仍按原文处理。

Messages 每次只打开一个内容块，每个调用只开始和结束一次。交错调用按首次出现顺序等待，切换前增量扫描参数，在顶层对象闭合后解析确认。工具增量与思考同帧时，思考前只续写已打开的调用。正文前按顺序输出参数已完整的排队调用，遇到未完成的调用就保留它和后续调用，正常结束时排空队列。原生 Anthropic 事件保留显式索引。回归测试见 `src/server/transformers/anthropic/messages/toolArguments.test.ts` 和 `src/server/proxy-core/conformance/protocol.integration.test.ts`。

对非测试源码，检查 `transformers-route-blind` 和 `transformers-runtime-import`（`scripts/dev/repo-drift-check.ts:227`、`scripts/dev/repo-drift-check.ts:234`）。新增转换用例直接传入协议数据；端点是否重试由 [编排层](proxy-runtime.md) 的测试验证。

## Responses 多轮工具调用

| 转换方向与入口 | 历史条目的处理 | 回归检查 |
| --- | --- | --- |
| Responses 直传，`normalizeResponsesMessageItem(item)` | 各角色的空字符串或纯空白优先回退到非空 `text`，否则保留原值。保留 `[]`，缺省时不补值。 | `normalization.test.ts` 检查序列化后的 `content: ""`。写入 `undefined` 会丢失必填字段，导致上游返回 400。 |
| Responses 转 Chat 或 Messages，`convertResponsesBodyToOpenAiBody` | 跳过无内容的消息，占位消息对象不能充当内容块。推理文本只取 `summary` 或 `content`。 | `conversion.test.ts` 检查工具调用和结果仍按 `call_id` 配对。 |
| 从 Chat 历史生成 Responses，`convertOpenAiBodyToResponsesBody` | 仅有推理签名时生成 `summary: []`，有摘要时生成 `summary_text`。原生 `reasoning` 无需补 `content`。 | `conversion.test.ts` 检查生成的摘要，`proxy-core/conformance/protocol.integration.test.ts` 用两轮 HTTP 请求验证原生历史顺序和字段。 |
