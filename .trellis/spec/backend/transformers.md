# 协议转换边界

| 输入或输出 | 如何扩展 | 回归样例 |
| --- | --- | --- |
| 请求 | 在 `createCanonicalRequestEnvelope` 的通用请求结构中处理跨协议字段，保留生成请求的默认值（`src/server/transformers/canonical/envelope.ts:32`）。 | 检查计数请求不夹带提供方专属字段，并覆盖缺省集合（`src/server/transformers/canonical/envelope.test.ts:6`、`src/server/transformers/canonical/envelope.test.ts:33`）。 |
| 响应 | 归一化用量复用 `createEmptyNormalizedUsage` 和 `mergeNormalizedUsage`（`src/server/transformers/shared/normalized.ts:57`、`src/server/transformers/shared/normalized.ts:73`）。 | 若变更共享元数据，用 `toTransformerMetadataRecord` 和 `fromTransformerMetadataRecord` 做往返断言（`src/server/transformers/shared/normalized.test.ts:9`）。 |

需要请求上下文时，由调用方提供转换所需的数据。跨层类型先移到中立模块，转换器不导入路由、Fastify、OAuth 服务、通道路由器或运行时分发模块（`AGENTS.md:29`）。

对非测试源码，检查 `transformers-route-blind` 和 `transformers-runtime-import`（`scripts/dev/repo-drift-check.ts:227`、`scripts/dev/repo-drift-check.ts:234`）。新增转换用例直接传入协议数据；端点是否重试由 [编排层](proxy-runtime.md) 的测试验证。

## Responses 多轮工具调用

| 转换方向与入口 | 历史条目的处理 | 回归检查 |
| --- | --- | --- |
| Responses 直传，`normalizeResponsesMessageItem(item)` | 各角色的空字符串或纯空白优先回退到非空 `text`，否则保留原值。保留 `[]`，缺省时不补值。 | `normalization.test.ts` 检查序列化后的 `content: ""`。写入 `undefined` 会丢失必填字段，导致上游返回 400。 |
| Responses 转 Chat 或 Messages，`convertResponsesBodyToOpenAiBody` | 跳过无内容的消息，占位消息对象不能充当内容块。推理文本只取 `summary` 或 `content`。 | `conversion.test.ts` 检查工具调用和结果仍按 `call_id` 配对。 |
| 从 Chat 历史生成 Responses，`convertOpenAiBodyToResponsesBody` | 仅有推理签名时生成 `summary: []`，有摘要时生成 `summary_text`。原生 `reasoning` 无需补 `content`。 | `conversion.test.ts` 检查生成的摘要，`proxy-core/conformance/protocol.integration.test.ts` 用两轮 HTTP 请求验证原生历史顺序和字段。 |

## Chat 响应和流式用量

`openAiChatStream.normalizeEvent(payload, context, modelName, nativeChat)` 和 `normalizeOpenAiChatFinalToNormalized` 在 Chat 同协议转换时保留当前块的 `chatPayload` 和每个 choice 的 `source`。序列化时按 choice 关联原字段，再写入归一化结果。不要在最后展开原始 delta，否则可能把已拆分的 `<think>` 内容写回正文。推理文本只输出一次 `reasoning_content`。

| 输入 | 客户端输出与判断 | 回归检查 |
| --- | --- | --- |
| 原生 Chat 的普通块、结束块或 `{"choices":[],"usage":{"total_tokens":9}}` | 保留用量位置和扩展，区分缺省和显式 `null`。流式请求收到整包 JSON 时，扩展随正文发送，用量只随结束块发送。`choiceEvents: []` 不创建第 0 个 choice，不覆盖已有结束原因。 | `openai/chat/streamBridge.test.ts`、`responseBridge.test.ts` 核对乱序 choice、对数概率、工具调用和用量明细。 |
| Chat 推理分段、跨块标签 | 每个 choice 使用独立的标签解析状态和 `openai-chat` 内容分类。`getChatMessageContent` 只取正文来源，独立的推理字段不进入标签解析器。跨协议事件保留原来的 `mixed` 分类。 | `openai/chat/streamBridge.test.ts` 同时检查主次 choice、跨块标签和其他协议的分类。 |
| 工具项缺少、重复或乱序使用 `index` | 在过滤时为每个保留项记录自己的 `source`，用 `mergeOpenAiToolCall` 合并该项及其函数扩展。不能按过滤后的位置或工具下标回查原数组。 | `openai/chat/streamBridge.test.ts`、`responseBridge.test.ts` 覆盖首项无效、后续下标缺省或重复的情况。 |
| `content: null`，只有拒答或音频 | `hasChatRefusalOrAudio` 在整包、流式聚合和代理失败判断中共用。非空白的 `refusal`、`audio.data` 或 `audio.transcript` 均算输出，单独的音频标识和用量不算。 | `openai/chat/proxyStream.test.ts`、`services/proxyFailureJudge.test.ts` 覆盖有效输出与空值。 |
| 转换其他协议到 Chat，客户端请求 `stream_options.include_usage` | 只在成功结束时读取 `getStreamUsage()`，有上游计数才在结束块和唯一的 `[DONE]` 之间发一个空 choices 用量块。未请求或上游未报告时省略。 | `proxy-core/conformance/protocol.integration.test.ts` 对比响应、代理日志、计费明细和下游累计。 |
| 只有用量或元数据、缺失结束块、错误事件 | 附加字段不触发首个有效输出。开启空响应失败时仍能返回 HTTP 错误。正常流仅为未结束的下标补发结束原因，失败流不补成功结束块。 | `openai/chat/proxyStream.test.ts` 检查写入顺序、空响应和失败状态。 |
