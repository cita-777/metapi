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

混合流也按 SSE 事件名识别结束帧，保留 `stop_reason`。正常结束时只为完整的原生块补齐 `content_block_stop`，排空队列后只发一次 `message_delta` 和 `message_stop`。原生工具收到显式停止帧、参数分片构成完整对象或开始帧自带非空对象时才算完整。开始帧的 `input: {}` 只是占位，显式停止的无参工具和分片传入的 `{}` 均有效。工具残缺时不补停止帧，不交付排队的后续内容，也不宣告消息完成。

上游报错、读取异常或缺少结束帧时，不补消息结束帧或原生块停止帧。已打开的转换工具收全后先关闭，再交付排队的非工具内容和思考签名。未打开的完整调用直接跳过。遇到已打开或未打开的残缺调用，都不再交付后续内容。

回归测试见 `anthropic/messages/toolArguments.test.ts`、`openai/chat/proxyStream.test.ts` 和 `src/server/proxy-core/conformance/protocol.integration.test.ts`。

对非测试源码，检查 `transformers-route-blind` 和 `transformers-runtime-import`（`scripts/dev/repo-drift-check.ts:227`、`scripts/dev/repo-drift-check.ts:234`）。新增转换用例直接传入协议数据；端点是否重试由 [编排层](proxy-runtime.md) 的测试验证。

## Messages 流式输出与结束判定

`toolArguments.test.ts` 中「后到的完整工具不能越过等待首个调用的正文」的输入输出顺序如下。表中省略固定的消息字段。

| Chat 输入帧 | Messages 按发送顺序输出 |
| --- | --- |
| `call_a` 的首片 `{"a":` | `message_start`，打开工具块 0，发送 `input_json_delta` 首片 |
| 正文 `before`，下一帧为 `call_b` 的完整参数 `{"b":2}` | 两帧依次排队，没有新输出 |
| `call_a` 的尾片 `1}` | 发送尾片并停止块 0，打开正文块 1，发送 `before` |
| `finish_reason: tool_calls` | 关闭正文，打开工具块 2，发送 `call_b` 的参数并停止该块，最后发送 `message_delta`（`tool_use`）和 `message_stop` |

下表适用于 `/v1/messages` 收到上游 SSE 的情形。整包 JSON 回退沿用原有转换。Chat 聚合按工具序号存储，最终按数值升序输出，跳过未出现的序号。

| 上游信号 | 结果与下游行为 |
| --- | --- |
| Messages 的 `message_stop` | 正常完成。`message_delta.stop_reason` 单独出现不能完成消息。 |
| Chat 返回已识别的非错误 `finish_reason`，不要求后续 `[DONE]` | 立即发送消息结束帧。若结束帧没有用量，另读紧随的用量帧用于结算。 |
| Chat 只有 `[DONE]` | 兼容为正常结束，沿用只收尾完整工具的行为，不合成 `message_delta` 或 `message_stop`。 |
| Responses 的 `response.completed` | 状态为 `completed` 或缺省时正常完成。明确未完成的状态、`response.incomplete` 和 `response.failed` 均记失败。 |
| 上游报错、读失败、无结束标记就关闭，或结束时工具输入残缺 | `failed / upstream_error`，不补成功结束帧。单独的 `[DONE]` 不能替代 Messages 或 Responses 的结束帧。 |
| 客户端取消、首字节超时或总时限到期 | 分别记录 `client_abort` 或 `timeout`。取消和总时限不扣通道健康分。首字节超时沿用尝试失败和重试规则。 |

流失败时清除本次尝试的粘性绑定，已发出内容后不再重放或切换通道，已收到的用量只结算一次。日志的 `terminationReason` 和协议明细的 `streamEndReason` 必须一致。

Chat 尾部用量通常紧邻结束帧，允许最多 250 毫秒接收下一次网络传输，遇到用量、`[DONE]`、关闭或错误就停止。此时下游已结束，后到的用量无法回写 `message_delta.usage`，等待期间的异常不改变成功结果。HTTP 回归见 `proxy-core/conformance/messagesTermination.integration.test.ts`。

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
| 原生 Chat 的普通块、结束块或 `{"choices":[],"usage":{"total_tokens":9}}` | 每块先调用一次 `updateChatStreamIdentity` 更新共享的 `id`、`model`、`created`，空 choices 也生效。空白标识和无效时间戳不覆盖已有值。`choiceEvents: []` 不创建第 0 个 choice，不覆盖结束原因。保留用量位置和扩展，区分缺省和显式 `null`。流式请求收到整包 JSON 时，扩展随正文发送，用量只随结束块发送。 | `openai/chat/streamBridge.test.ts`、`responseBridge.test.ts` 核对空首块、乱序 choice、对数概率、工具调用和用量明细。 |
| Chat 推理分段、跨块标签 | 每个 choice 的正文只经过自己的流式标签解析器一次。独立推理字段不进入解析器，跨协议事件保留 `mixed` 分类。收到结束原因或在 EOF、`[DONE]` 补发结束块时，`flushFinishingChoices` 按当前模式将暂存字符计入聚合，并在该 choice 结束前交付一次。 | `openai/chat/streamBridge.test.ts`、`proxyStream.test.ts` 核对交错结束、未闭合标签、空响应判断与聚合结果。`protocol.integration.test.ts` 对比调试记录和客户端正文。 |
| 工具项缺少、重复或乱序使用 `index` | 在过滤时为每个保留项记录自己的 `source`，用 `mergeOpenAiToolCall` 合并该项及其函数扩展。消息的 `role` 和 `tool_calls` 只采用归一化结果。工具列表为 `null`、空数组或没有有效项时省略。旧版 `function_call` 作为独立字段保留。 | `openai/chat/streamBridge.test.ts`、`responseBridge.test.ts` 覆盖全部无效、首项无效、后续下标缺省或重复的情况。 |
| `content: null`，只有拒答或音频 | `hasChatRefusalOrAudio` 在整包、流式聚合和代理失败判断中共用。非空白的 `refusal`、`audio.data` 或 `audio.transcript` 均算输出，单独的音频标识和用量不算。 | `openai/chat/proxyStream.test.ts`、`services/proxyFailureJudge.test.ts` 覆盖有效输出与空值。 |
| 转换其他协议到 Chat，客户端请求 `stream_options.include_usage` | `hasUpstreamCompletion` 确认上游完成后才读取 `getStreamUsage()`。有上游计数才在结束块和唯一的 `[DONE]` 之间发一个空 choices 用量块。单独的 EOF、`[DONE]`、错误和读取异常均不触发补发。未完成的结果仍按已收到的用量结算。 | `openai/chat/proxyStream.test.ts` 核对完成条件。`proxy-core/conformance/protocol.integration.test.ts` 对比响应、代理日志、计费明细和下游累计。 |
| 只有用量或元数据、缺失结束块、错误事件 | 附加字段不触发首个有效输出。开启空响应失败时仍能返回 HTTP 错误。正常流仅为未结束的下标补发结束原因，失败流不补成功结束块。 | `openai/chat/proxyStream.test.ts` 检查写入顺序、空响应和失败状态。 |

补发用量时，Responses 整包读取对象或其 `response` 中的 `status`，仅 `completed` 表示完成。缺少状态时，只有明确的 `response.completed` 事件能补足状态，显式的未完成状态优先。Messages 流以 `message_stop` 为准，整包检查 `stop_reason`。Gemini 检查 `finishReason`，适配为 Chat 后检查 `finish_reason`。序列化补出的 `stop` 不能作为完成依据。

## Gemini 原生生成与计数

公开和内部入口共用 `transformers/gemini/generate-content/`。路由解析模型和选择通道后，转换器接收实际模型与两端封装信息。新增请求字段须核对 [GenerateContent 请求和 Tool 定义](https://aistudio.google.com/api-reference/generate-content/generate-content)，在 `inbound.ts` 维护名单，生成配置和工具的元数据提取共用该名单。

按 [ProtoJSON 的字段命名规则](https://protobuf.dev/programming-guides/json/#field-names)从小驼峰名单推导下划线写法。原生转发保留输入写法，兼容转换和请求元数据按小驼峰读取。同一层两种写法并存时取小驼峰的完整值，显式的 `false`、`0` 和 `null` 也优先。只在协议定义的层级处理别名，禁止递归改写 schema、`args` 和 `response`。

名单外的顶层字段继续过滤。工具对象或生成配置未命中原有字段时，原生转发保留整个对象，扩充名单不能丢掉原有扩展。命中原有字段时只取已知字段。元数据始终只提取已知字段。

`antigravityExecutor.ts` 对公开入口、内部封装和跨协议转换发来的生成请求统一适配，两种字段写法遵循同一规则。只在函数声明层将 `parametersJsonSchema` 改为 `parameters`，并移除请求的 `safetySettings`。模型名含 `claude` 时保留输出上限，将 `toolConfig.functionCallingConfig` 设为 `{ mode: 'VALIDATED' }`。写入的字段跟随外层工具配置的写法，缺少外层时使用小驼峰。其他模型移除 `generationConfig.maxOutputTokens`。普通 API Key 上游和 `countTokens` 均不做这些适配。`geminiEnvelope` 标识由原生入口读取和拆装账户响应。回归见 `inbound.test.ts` 和 `proxy-core/conformance/gemini.integration.test.ts`。

| 入口和输入 | 处理约定 | 验证与边界 |
| --- | --- | --- |
| `normalizeRequest(body, modelName, target)` | 原生目标保留显式 `thinkingLevel` 和 `thinkingBudget`。跨协议按现有等级映射处理，动态预算 `-1` 视作未指定。 | `MINIMAL` 在原生请求保持原值，转兼容请求时映射为 `low`。只有明确的零预算表示关闭。 |
| `normalizeCountTokensRequest(body, actualModel, internalUpstream)` | 直接 `contents` 保持结构。按 [countTokens 定义](https://aistudio.google.com/api-reference/tokens/count-tokens)，有 `generateContentRequest` 时忽略外层 `contents`，公开上游保留该层，账户上游展开到 `request`。 | 按路径或内部外层 `model` 鉴权和选路。只有内层模型的内部请求返回 400。嵌套模型冲突时覆盖为映射结果，例如 `models/alias` 改为 `models/actual`，不改变已有授权范围。 |
| `serializeUpstreamJsonPayload` 与 `consumeUpstreamSseBuffer` | 完整 JSON 保留对象和数组，只按需拆装 `response`。从各帧 `usageMetadata` 更新计费统计，计数结果的 `totalTokens` 不计入生成用量。 | 只有 `promptFeedback` 时原样返回。重建为 `candidates: [{ finishReason: "STOP" }]` 会误报成功生成。 |
| `resolveUpstreamBody` 与 `readUpstreamSse` | 账户强制请求流并合成 JSON 时按候选索引拼接。只合并相邻且除 `text` 外属性相同的文本。有效用量不被后续空值或负数覆盖。 | 文本、签名工具调用、文本保持三段。整包 JSON 对象保留原有候选和缺省字段。账户实际返回 SSE 或 JSON 数组时先验证流是否结束。 |

### 工具调用历史

兼容转换在 `compatibility.ts` 中按整段请求分配工具调用 ID。按 [Gemini 的函数调用与结果定义](https://aistudio.google.com/api-reference/generate-content#Resource:Content)，先预留客户端给出的调用和结果 ID。显式结果按 ID 关联，缺少 ID 的结果按函数名和出现顺序匹配此前尚未配对的调用。自动编号在同一段历史中唯一且可重复生成。孤立结果保留显式 ID 或函数名，缺名或冲突时使用未占用的 `tool_N`。先发送同条消息中的全部结果，再按顺序发送其余图文。

Chat 和规范请求转回 Gemini 时，`requestBridge.ts` 共用已输出调用的 ID 到函数名映射，在调用和结果中保留配对 ID。Gemini 原生直通不补 ID。回归见 `compatibility.test.ts`、`inbound.test.ts`、`requestBridge.test.ts` 和两轮 HTTP 用例。

### 强制流式回复的候选详情

按 [Gemini 的候选与解码位置定义](https://aistudio.google.com/api-reference/generate-content#Resource:Candidate)，每个候选分别按帧追加 `logprobsResult.chosenCandidates` 和 `topCandidates`，保留内容相同的不同位置。候选的 `avgLogprobs` 和全部 token 的 `logProbabilitySum` 取上游最近报告的有效数值，不跨帧相加或推算。候选和 `promptFeedback` 各自按类别保留最新一条完整的 `safetyRatings` 记录。引用和来源元数据仍沿用原有合并规则。

纯函数回归见 `index.test.ts`、`streamBridge.test.ts` 和 `aggregator-outbound-usage.test.ts`。HTTP 回归见 `src/server/proxy-core/conformance/gemini.integration.test.ts`，核对上游路径、请求正文、回复、日志用量和下游密钥扣费次数。

### Gemini 生成流的结束判定

`streamBridge.ts` 对公开入口、版本别名和内部入口共用 `createStreamState` 与 `getStreamFailure`。按上游封装读取内层对象。同封装 SSE 保留原始分隔符，只在两端封装不同时拆装 `response`。原生转发只保存候选结束标记和用量。强制聚合才累积正文。

| 上游或请求事件 | 下游处理 | 尝试日志及通道健康 |
| --- | --- | --- |
| 每个出现过的候选都给出非空 `finishReason`，随后正常 EOF | 保留所有事件，包括结束原因后到达的用量、注释和心跳 | `success / completed`，记通道成功 |
| 从未出现候选，且 `promptFeedback` 有非空 `blockReason`、`blockReasonMessage` 或明确的 `safetyRatings[].blocked: true` | 保留反馈，不补候选 | `success / completed`，记通道成功 |
| 上游流内错误 | 仅转发一次上游错误。强制聚合返回 502 | `failed / upstream_error`，记 502 和通道失败 |
| 正常 EOF，缺少某个候选的结束原因，或没有候选和有效反馈 | 已写出则保留内容并正常关闭，未写出或强制聚合则返回 502 | `failed / upstream_error`，记 502、缺少 `finishReason` 和通道失败 |
| 传输读取异常 | 首段前由 `handleSurfaceStreamReadError` 交回现有通道重试流程。首段后中断下游传输，禁止补写事件或拼接重试正文 | `failed / upstream_error`，记 502 和通道失败 |
| 客户端先取消，或逻辑请求先超时 | 取消上游读取。超时在发送前返回 504，发送后中断传输 | 分别记 `failed / client_abort`（499）和 `failed / timeout`（504），不计通道成败 |
| 单次尝试首字节超时 | 沿用首字节超时的通道重试规则 | `failed / timeout`（408），通常按上游尝试失败处理。Antigravity 已收到成功响应头后的聚合超时不扣通道健康分 |

聚合和结束判定共用 `indexedGeminiCandidates`。每帧先预留显式 `index`，缺少下标的候选按本帧数组位置归属。位置已被占用时取最小的未用下标。因此每帧只有一个无下标候选时都续写第 0 项，同帧的多个无下标候选分别聚合、分别等待结束。原生直通不向上游事件补写下标。

只要结束原因是非空字符串就接受，包括 `MAX_TOKENS`、`SAFETY` 和未知新值。出现候选后，提示反馈不能替代其结束原因。单独的 `usageMetadata`、注释、心跳、半截 JSON 或原生流里的 `[DONE]` 都不能证明完成。按 UTF-8 增量解码，兼容 CRLF、多行 `data` 和末帧无空行。兼容 Chat 的单个 choice 沿用 `[DONE]` 结束约定，多个 choice 逐个检查。Messages 以 `message_stop` 为准。

每次尝试用 `recordMeteredSurfaceOutcome` 结算一次。失败、取消和超时也保留本次收到的有效用量，缺少用量的失败不计费。代理主动断开下游前先固定终止原因，连接关闭回调不能覆盖先发生的结果。当前 Gemini 客户端识别不提供会话 ID，不生成粘性绑定。协议日志沿用 `streamEndReason`，只有实际使用流式传输时才填写。

非流式 Chat、Messages 和 Responses 请求经 Antigravity 聚合时，执行器逐帧记录 SSE 上游用量。收到成功响应头后，SSE 或整包读取中断时即使尚未收到用量也带上 `aggregateFailure`，但客户端取消或逻辑请求总超时时，`throwIfRequestTerminated` 会直接抛出终止原因，不附带该元数据。Antigravity 使用固定的上游地址，此类失败不轮换站点 API 地址，也不记录地址失败或冷却。`handleUpstreamFailure` 在换通道前按每次实际发送的已报告用量结算一次，未报告用量时不计费。聚合不完整时客户端只收到通用 502，正文不含部分回答、内部路径或计费字段。首字节超时先中止请求，最多等 25 毫秒接收聚合器返回的用量。即使此时收到完整尾帧，仍按超时记录并返回原有 408。普通 HTTP 错误不从错误正文提取用量。

非流式生成收到非法 JSON 时返回通用 502。整包合法 JSON 没有候选和阻止反馈时原样交付，沿用 `proxyEmptyContentFailEnabled` 和输出用量判断日志成败。计数请求不参与生成结束判定。真实 HTTP 回归见 `proxy-core/conformance/geminiTermination.integration.test.ts`。
