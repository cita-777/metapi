# 协议转换边界

| 输入或输出 | 如何扩展 | 回归样例 |
| --- | --- | --- |
| 请求 | 在 `createCanonicalRequestEnvelope` 的通用请求结构中处理跨协议字段，保留生成请求的默认值（`src/server/transformers/canonical/envelope.ts:32`）。 | 检查计数请求不夹带提供方专属字段，并覆盖缺省集合（`src/server/transformers/canonical/envelope.test.ts:6`、`src/server/transformers/canonical/envelope.test.ts:33`）。 |
| 响应 | 归一化用量复用 `createEmptyNormalizedUsage` 和 `mergeNormalizedUsage`（`src/server/transformers/shared/normalized.ts:57`、`src/server/transformers/shared/normalized.ts:73`）。 | 若变更共享元数据，用 `toTransformerMetadataRecord` 和 `fromTransformerMetadataRecord` 做往返断言（`src/server/transformers/shared/normalized.test.ts:9`）。 |

需要请求上下文时，由调用方提供转换所需的数据。跨层类型先移到中立模块，转换器不导入路由、Fastify、OAuth 服务、通道路由器或运行时分发模块（`AGENTS.md:29`）。

流式工具调用由各下游在接受增量时用 `accumulateToolCallDelta` 累计一次，归一化时不再累计。Responses 工具事件中的显式 `delta` 逐片追加，即使相邻片段相同也保留。兼容上游的 `*.delta` 事件仅携带累计的 `arguments` 或 `input` 时，和完成快照一样优先按文本前缀补齐后缀。文本匹配失败时，`function_call` 不重复输出语义相等的完整 JSON 对象，`custom_tool_call` 仍按原文处理。

Messages 同时最多打开一个内容块，每个工具只开一次。按首次出现的顺序登记调用槽位，后续分片只续写所属调用。已打开的函数实时输出参数，在有其他输出等待或流结束时增量检查 JSON 是否闭合。切换调用或处理中断时，顶层对象闭合后再解析一次。工具收全前，思考、签名、脱敏思考和正文与后续调用一起按到达顺序排队。收全后立即交付等待的内容。思考优先于尚未打开的工具，原生和转换正文都让排在前面且已收全的连续调用先行。

纯原生 Messages 流沿用直通路径，保留原始事件和上游索引。转换 Chat 或 Responses 后出现的原生内容块按源索引关联，每个块在队列中只占一个位置。开始、增量和停止事件只重排下游索引，保留块类型、初始内容、引用及扩展字段。原生块的 `input_json_delta` 只属于该块，不写入 `stream.toolCalls`。

Responses 的 `custom_tool_call` 输入是自由文本，JSON 对象之后仍可有后缀。按归一化后的调用槽位记录类型和完成状态，即使完成帧没有新增参数也要生效。收到 `response.custom_tool_call_input.done`、`response.output_item.done` 或正常结束后，Messages 一次性输出对象。流式与非流式都保留对象输入，其他输入用 `{ "value": "原文" }` 包装，保留引号和空白。Chat 仍按原文发送分片。

混合流也按 SSE 事件名识别结束帧，保留 `stop_reason`。正常结束时为缺少停止帧的原生块补齐 `content_block_stop`，排空队列后只发一次 `message_delta` 和 `message_stop`。已打开的工具参数残缺时不补停止帧，不交付后续内容，也不宣告消息完成。

上游报错、读取异常或缺少结束帧时，不补消息结束帧或原生块停止帧。已打开的转换工具收全后先关闭，再交付排队的非工具内容和思考签名。未打开的完整调用直接跳过。遇到已打开或未打开的残缺调用，都不再交付后续内容。

回归测试见 `anthropic/messages/toolArguments.test.ts`、`openai/chat/proxyStream.test.ts` 和 `src/server/proxy-core/conformance/protocol.integration.test.ts`。

对非测试源码，检查 `transformers-route-blind` 和 `transformers-runtime-import`（`scripts/dev/repo-drift-check.ts:227`、`scripts/dev/repo-drift-check.ts:234`）。新增转换用例直接传入协议数据；端点是否重试由 [编排层](proxy-runtime.md) 的测试验证。

## Responses 多轮工具调用

| 转换方向与入口 | 历史条目的处理 | 回归检查 |
| --- | --- | --- |
| Responses 直传，`normalizeResponsesMessageItem(item)` | 各角色的空字符串或纯空白优先回退到非空 `text`，否则保留原值。保留 `[]`，缺省时不补值。 | `normalization.test.ts` 检查序列化后的 `content: ""`。写入 `undefined` 会丢失必填字段，导致上游返回 400。 |
| Responses 转 Chat 或 Messages，`convertResponsesBodyToOpenAiBody` | 跳过无内容的消息，占位消息对象不能充当内容块。推理文本只取 `summary` 或 `content`。 | `conversion.test.ts` 检查工具调用和结果仍按 `call_id` 配对。 |
| 从 Chat 历史生成 Responses，`convertOpenAiBodyToResponsesBody` | 仅有推理签名时生成 `summary: []`，有摘要时生成 `summary_text`。原生 `reasoning` 无需补 `content`。 | `conversion.test.ts` 检查生成的摘要，`proxy-core/conformance/protocol.integration.test.ts` 用两轮 HTTP 请求验证原生历史顺序和字段。 |
