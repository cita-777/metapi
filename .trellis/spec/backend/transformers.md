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

## Gemini 原生生成与计数

公开和内部入口共用 `transformers/gemini/generate-content/`。路由解析模型和选择通道后，转换器接收实际模型与两端封装信息。新增请求字段须核对 [GenerateContent 请求和 Tool 定义](https://aistudio.google.com/api-reference/generate-content/generate-content)，在 `inbound.ts` 维护名单，生成配置和工具的元数据提取共用该名单。

| 入口和输入 | 处理约定 | 验证与边界 |
| --- | --- | --- |
| `normalizeRequest(body, modelName, target)` | 原生目标保留显式 `thinkingLevel` 和 `thinkingBudget`。跨协议按现有等级映射处理，动态预算 `-1` 视作未指定。 | `MINIMAL` 在原生请求保持原值，转兼容请求时映射为 `low`。只有明确的零预算表示关闭。 |
| `normalizeCountTokensRequest(body, actualModel, internalUpstream)` | 直接 `contents` 保持结构。按 [countTokens 定义](https://aistudio.google.com/api-reference/tokens/count-tokens)，有 `generateContentRequest` 时忽略外层 `contents`，公开上游保留该层，账户上游展开到 `request`。 | 按路径或内部外层 `model` 鉴权和选路。只有内层模型的内部请求返回 400。嵌套模型冲突时覆盖为映射结果，例如 `models/alias` 改为 `models/actual`，不改变已有授权范围。 |
| `serializeUpstreamJsonPayload` 与 `consumeUpstreamSseBuffer` | 完整 JSON 保留对象和数组，只按需拆装 `response`。从各帧 `usageMetadata` 更新计费统计，计数结果的 `totalTokens` 不计入生成用量。 | 只有 `promptFeedback` 时原样返回。重建为 `candidates: [{ finishReason: "STOP" }]` 会误报成功生成。 |
| `materializeInternalStream(raw, contentType, envelope?)` | 强制流式转单个 JSON 时按候选索引拼接。只合并相邻且除 `text` 外属性相同的文本。有效用量不被后续空值覆盖。 | 文本、签名工具调用、文本保持三段。单个候选缺少 `finishReason` 时保持缺省。收到整段 JSON 时，Gemini 原生入口传入 `gemini-cli` 后自行拆装 `response`，Chat、Responses 和 Messages 直接读取内层候选。 |

纯函数回归见 `index.test.ts`、`streamBridge.test.ts` 和 `aggregator-outbound-usage.test.ts`。HTTP 回归见 `src/server/proxy-core/conformance/gemini.integration.test.ts`，核对上游路径、请求正文、回复、日志用量和下游密钥扣费次数。
