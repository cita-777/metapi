# 代理编排与端点回退

## 一次请求中的多次尝试

1. 通过共享入口选择通道，再处理会话绑定和通道租约。对应 `selectSurfaceChannelForAttempt`、`bindSurfaceStickyChannel` 和 `acquireSurfaceChannelLease`（`src/server/proxy-core/surfaces/sharedSurface.ts:113`、`src/server/proxy-core/surfaces/sharedSurface.ts:144`、`src/server/proxy-core/surfaces/sharedSurface.ts:169`）。
2. 将候选端点交给 `executeEndpointFlow`。普通失败经过恢复和失败回调后，若已到最后一个端点、禁用跨协议回退、策略要求中止或未允许降级，就返回失败（`src/server/proxy-core/orchestration/endpointFlow.ts:103`、`src/server/proxy-core/orchestration/endpointFlow.ts:174`、`src/server/proxy-core/orchestration/endpointFlow.ts:221`）。
3. OAuth 刷新恢复复用 `trySurfaceOauthRefreshRecovery`。恢复成功后，成功回调应收到恢复后的请求元数据；回调本身失败不改变路由结果（`src/server/proxy-core/surfaces/sharedSurface.ts:274`、`src/server/proxy-core/orchestration/endpointFlow.test.ts:298`、`src/server/proxy-core/orchestration/endpointFlow.test.ts:329`）。
4. 通过 `recordProxyAttemptSuccess` 或 `recordProxyAttemptFailure` 记录尝试，公共字段与用量交给 [日志和计费](logging-guidelines.md)（`src/server/proxy-core/surfaces/sharedSurface.ts:402`、`src/server/proxy-core/surfaces/sharedSurface.ts:429`）。

## 对话协议与模型列表

`readProtocolRoutingMode()` 是选路策略的唯一读取入口。运行时注册表通过 `GET /api/settings/runtime` 与 `PUT /api/settings/runtime` 读写 `protocolRoutingMode`，取值为 `default`、`prefer`、`strict`。环境变量 `PROTOCOL_ROUTING_MODE` 去除首尾空白、转小写后提供初值，缺失或无法识别时取 `default`。启动时以数据库的 `protocol_routing_mode` 为准。保存沿用注册表校验、审计和即时应用流程，备份导入沿用相同枚举校验。非法值返回 400，缺少此项的旧备份保留当前模式。保存模式不能连带修改 `disableCrossProtocolFallback`。回归见 `config.test.ts` 和 `operationsRuntime.integration.test.ts`。

`withConversationProtocol` 只为 Chat、Messages、Responses 和 Gemini 注入请求上下文。Messages 和 Gemini 的计数动作、Responses compact 沿用所属协议。每个请求开始时取一次策略，后续换通道和端点重试共用，保存后新请求立即生效。WebSocket 每轮重新取策略，预览、上轮通道复用和内部 HTTP 转发复用当轮上下文。旧 Completions、向量、图像、搜索、视频等入口不读取此策略。

模型测试指定通道后，三种模式都只使用该通道，WebSocket 预热、直连与转 HTTP 也遵守这一限制。优先模式允许指定需要协议转换的可用通道，普通粘性选路仍按整条路由分档。选不中指定通道时返回含通道编号的 503，不切换通道或改动粘性绑定。严格模式还要求确认支持请求协议，错误提示同时写明协议名称。

端点先满足文件、前文和工具配对限制，再应用运行时顺序。优先模式将可用的同协议端点移到首位，严格模式只保留同协议端点。OAuth 刷新在原端点重建请求。`disableCrossProtocolFallback` 限制跨端点回退，不能决定首个端点。严格模式无候选时返回含协议名称的 503，按无通道规则记零次派发。回归见 `proxy-core/conformance/protocolRouting.integration.test.ts`。

Gemini 列表从可见路由、密钥允许的模型、已发现模型和启用通道上显式填写的 `sourceModel` 收集候选。只保留具体模型名，排除通配模式、正则和搜索伪模型。来源名须作为下游请求重新匹配路由且有可用通道，才能用于选择来源和生成本地列表。精确路由为派发回填的名称不作为额外候选。逐个核对密钥权限，同批模型复用授权路由的对外名称，翻页和刷新后重新核对。

首次自动选择时，`TokenRouter.getAvailableModels` 与 `TokenRouter.selectModelListSource` 复用批量加载的路由和通道快照，按 `supportsPublicGeminiModelList` 区分平台。优先在全部候选路由中选择可用的原生列表通道，再考虑兼容站点和使用内部发现接口的账户通道。查找来源不得提前消耗其他通道的轮询或加权选择。指定通道和已有游标直接校验原通道，不参与平台优先排序。

仅自动选择来源的首页请求，在首次选不到来源或本地列表为空时调用一次 `routeRefreshWorkflow.refreshModelsAndRebuildRoutes()`，然后重新计算候选并选择来源。仍无可用模型时返回 503。指定通道、翻页、原生列表成功返回和上游失败后的换通道均不触发刷新。上游失败沿用原尝试上限。回归见 `proxy-core/conformance/geminiModelList.integration.test.ts`。

每个进程最多保留 1024 个随机游标，10 分钟到期。游标绑定密钥、API 版本、模型、通道、账号身份和凭据摘要，原生请求还固定 API 地址。翻页通过 `TokenRouter.selectPreferredChannel` 先限定原通道和首页选中的成员，再复核资格与协议。优先模式下其他成员的协议档次更高也不影响翻页。成功和拒绝均不推进通道或成员的轮询。无效游标返回 400。来源不可用、原成员停用或冷却、身份或凭据变化、严格模式下原成员未确认支持 Gemini 时返回 503，不换来源。

兼容站点与账户通道的本地列表在首页确定可见名称的顺序。同一次分页的游标共享这一份名称数组，后续页按原位置划定范围，只复核本页名称的目录来源、当前权限和可用性。通配路由仍能匹配某个名称时，也要确认密钥、路由、通道或发现记录仍列出该名称。已不可见的名称跳过，不从下一页补位，新增名称等下次读取首页再展示。只要后面还有名称，即使本页为空也返回后续游标。

原生列表只转发 `pageSize` 和本地游标对应的上游 `pageToken`，保留通过过滤的模型条目的全部字段，空页保留上游给出的后续游标。带有分页参数时，按 `proxyRetryPolicy.isProxyRequestParameterError` 识别上游的 400、422 参数错误（含上游游标失效），原样返回状态码和错误正文，不记通道失败、不触发冷却或换通道。

上游返回 400 且 `error.status` 为 `FAILED_PRECONDITION` 时，地区或计费等前置条件错误计入通道失败。首页按原重试策略换通道，翻页保留来源并返回上游错误。`INVALID_ARGUMENT` 中明确的 `API_KEY_INVALID` 仍按鉴权失败处理。其他鉴权失败、限流、5xx、网络错误和未带分页参数的请求沿用原失败处理。

## 读取响应

- 整体读取上游正文用 `readRuntimeResponseText`，包括失败正文。流式读取可用 `getRuntimeResponseReader`。见 `src/server/proxy-core/executors/types.ts:138`、`src/server/proxy-core/executors/types.ts:237` 和 `proxy-surface-body-read`（`scripts/dev/repo-drift-check.ts:363`）。
- 本地观察到首字节超时且仍有候选时，单独处理回退开关。不要把上游 HTTP 408 当作本地计时器触发。见 `src/server/proxy-core/orchestration/endpointFlow.ts:161`、`src/server/proxy-core/orchestration/endpointFlow.first-byte-timeout.test.ts:87` 和 `src/server/proxy-core/orchestration/endpointFlow.first-byte-timeout.test.ts:124`。
- Codex 请求头和会话处理沿用提供方配置与共享请求头工具。WebSocket 传输集中在 `src/server/proxy-core/runtime/codexWebsocketRuntime.ts:7`，职责见 `AGENTS.md:39`。

## 下游 JSON 请求解压

### 范围

仅在 `proxyRoutes` 的转发类 POST 路由接入，复用 `isManagedProxySurface`。管理端、文件、图像变体、multipart 和 WebSocket 升级沿用原路径。

### 入口

`proxyAuthMiddleware` 在 `onRequest` 鉴权。带编码的 JSON 请求在 `preParsing` 处理，沿用 Fastify 的 JSON 解析器和原型键策略。`preValidation` 处理头部后，`consumeDeferredProxyRequest` 用首次通过的令牌重新鉴权，再比对来源和密钥 ID。两者都一致时采用最新策略，托管密钥才计一次。

若上传期间令牌改绑，先检查新密钥。停用、过期或额度耗尽时返回对应鉴权错误（如 403）。新密钥通过鉴权后，若身份与首次鉴权不同则返回 401。两种情况均不计次、不转发。

配置了 `proxyGlobalConcurrencyLimit` 或 `proxyRequestTimeoutSec` 时，`beginEncodedRequest` 在创建解码器之前申请逻辑请求名额并开始计时。处理器复用该请求及其截止时间，接收复查后的鉴权上下文。两项均关闭或没有编码头时，仍从处理器开始管理生命周期。WebSocket 转 HTTP 的内部请求复用外层生命周期和鉴权结果。

### 字节与头部

`Content-Type: application/json` 有编码时，复用 `shared/contentEncoding.ts` 的解析与解码器选择。`Content-Encoding: identity` 不创建解码器，只删除 `Content-Encoding`，保留原有的 `Transfer-Encoding` 和 `Content-Length`。

实际解码时按逆序流式处理，原始输入和每层输出各自受 `request.routeOptions.bodyLimit` 限制。返回流的 `receivedEncodedLength` 用于核对上传长度。仅在实际解码成功后清除 `Content-Encoding` 和 `Transfer-Encoding`，按解码后的字节数更新 `Content-Length`。

调试会话和每次上游尝试共用 `serializeTraceHeaders`，在截断和写库前过滤请求与响应中的 `X-Metapi-*`、凭据（含 `Set-Cookie`）和逐跳头。与协议头透传共用 `shared/headers.ts` 的 `isCredentialHeader`，忽略大小写，覆盖 `Authorization`、`Cookie` 及带协议前缀的密钥和令牌。调试地址和路径中的 `key` 查询值清空，保留其余参数。只处理写入副本，转发内容不变，历史记录沿用过期清理。

### 校验与错误

| 条件 | 结果 |
| --- | --- |
| 未通过鉴权 | 保留鉴权错误，不创建解码器 |
| 全局并发名额已满 | 创建解码器前返回 429 |
| 上传或解压达到总截止时间 | 返回 504，停止解码，关闭未收完正文的连接 |
| 密钥已停用、过期或额度耗尽 | 403，不转发、不计次 |
| 复查鉴权通过，但令牌来源或密钥 ID 变化 | 401，不转发、不计次 |
| 编码未知 | 415 |
| 超过 4 层或任一层超出字节限制 | 413，停止全部解码流 |
| 压缩数据损坏、截断、尾部杂数据或 JSON 无效 | 400 |
| 客户端中途断开 | 销毁解码流，释放缓冲区 |

鉴权错误沿用鉴权中间件格式。正文、并发和超时错误调用 `proxyErrorPayload` 按路由返回 OpenAI、Messages 或 Gemini 格式。解析失败不扣次数、不进入选路和计费。

### 示例

`Content-Encoding: gzip, zstd` 先解 zstd 再解 gzip。省略编码沿用原始流。`identity` 不创建解码器。缺少 gzip 尾部校验的请求即使已产出完整 JSON 也必须拒绝。

### 回归

用 `proxy-core/requestDecompression.integration.test.ts` 在并发上限为 1 时核对名额释放、截止时间、密钥归属与策略更新。用 `proxy-core/conformance/requestDecompression.integration.test.ts` 对比四协议的模拟上游正文、调试头和结算结果。用 `services/proxyDebugTraceStore.test.ts` 核对调试记录和截断预览。

### 流生命周期

不要把原始 HTTP 请求直接放入 `pipeline`，否则出错时可能在返回协议错误前关闭连接。用 `payload.pipe(input)` 连接独立的限长流，在管道结束时解绑，客户端断开或超时时主动销毁管道。未进入处理器时，在响应完成或连接关闭后释放名额。已进入处理器时，等处理器和响应都结束后释放一次。

## 同协议保留原始请求

### 范围与入口

站点的 [`preserveOriginalContent`](../frontend/requests-and-state.md#站点原始内容开关) 默认关闭。只覆盖普通 API Key 的 Chat、Responses（含 compact）、Messages（含 count_tokens）与公开 Gemini（含 countTokens）。不调整候选顺序。响应按[独立条件](#同协议保留原始响应)判断。

`registerOriginalRequestCapture(conversations)` 只挂到这四组路由。继续走鉴权、限额、解压、Fastify 默认 JSON 解析器、协议校验、选路和策略。先构造正常请求，再由 `prepareOriginalRequest(normal, context)` 调用纯函数 `decideOriginalRequest(input)`。输入包括本轮真实路径、凭据类型、策略与会话要求、流式形态、文件变化、原始文本和解析对象。结果是 `original`、`model` 及对应的文本和对象，或不保留的原因。

### 正文处理与回退

| 环节 | 分类 | 行为 |
| --- | --- | --- |
| 字段规则 default、defaultRaw、override、overrideRaw、filter，Responses 服务等级规则 | 用户策略 | 匹配就用正常请求，即使新旧值相同。禁止的服务等级仍返回 400 |
| 联网搜索模拟、文件上传引用与内联文件解析 | 业务处理 | 搜索模拟沿用既有分支。文件解析有改动时发解析结果，解析失败仍返回原错误 |
| 实际端点转换、登录或 OAuth、内部 Gemini、WebSocket、会话续接、强制流式 | 必需的协议或会话处理 | 使用正常请求。按本次动作区别生成、计数、压缩上下文与流式生成 |
| 根据上游能力删改参数，规范化推理配置、工具、图片、空白和未知字段 | 兼容性清洗 | 保留客户端输入。包括 Messages 思考展示、签名、缓存控制及 beta，Responses 的 include、store、工具与缓存键，Gemini 的 generationConfig 和思考配置。当前没有独立的模型推理强度后缀改写 |
| 补充会话或提示缓存键 | 兼容性补充 | 不额外补键。必须为续接推导 previous_response_id 时按会话处理 |
| Chat 流式用量参数 | 计量 | 保留显式 stream_options，不补 include_usage。上游未报告且无法补查时，日志记 unknown，用量和费用为空 |
| 模型映射 | 局部替换 | 仅改顶层 model 值。公开 Gemini 只改路径，计数请求若提供 generateContentRequest.model 则同步该值 |
| 上游拒绝后的字段、头或凭据兼容重发 | 恢复 | 现有恢复策略决定是否重发，从正常版本构造。新通道、地址和端点单独判定 |

### 字节、生命周期与发出前校验

只为候选路由接收解压后的缓冲区。解析前解码为文本，UTF-8 有效且缓存中至少一个站点开启时，按请求在 WeakMap 中保留该字符串。未选路前无法确定站点，混用开关的实例也会保留可能走到开启站点的请求。响应完成或上传中断时删除，发送候选只消费一次。正文为 n 字节时，解析阶段有临时缓冲区，保留文本、映射产生的新文本及发送核验的短期解析对象各为 O(n)。大图片请求和并发会放大峰值。

`patchOriginalModel` 按 JSON 结构跳过字符串与子树，解码键名，单独编码替换值。重复目标键、非法 UTF-8、位置不明或原文不可用时走正常路径。JSON 无效仍由原解析器拒绝。禁止全局替换模型名，也不能把正文字符串作为可随对象展开复制的属性。通过 `serializeProxyRequest(attempt)` 发送，校验对象身份、重试标记、路径、头和正文深层值。修改或复制后只序列化当前对象。

### 请求头与查询

`buildOriginalRequestHeaders` 先用 `withoutConnectionHeaders` 排除连接指名字段，再按实际协议复用常规流程的提取函数。只采纳客户端显式传入的标识，不复制提供方补出的默认身份。四种协议都接受 `User-Agent`、`Accept`、`Accept-Language`。

| 原样请求 | 通用头之外的客户端字段 |
| --- | --- |
| Chat | 沿用常规 Chat 的 `extractSafePassthroughHeaders`，包括 `conversation-id`、`conversation_id`、`session-id`、`session_id`、`openai-beta`、`originator`、`x-codex-beta-features`、`x-codex-turn-metadata` 和 `x-codex-turn-state`。不扩展到组织、项目或整个 SDK 前缀 |
| Responses 与 compact | 在 Chat 范围上复用 `extractResponsesPassthroughHeaders` 的 `openai-*`（含组织与项目）、`x-openai-*`、`chatgpt-*` 和 `x-stainless-*`。复用 `extractCodexResponsesIdentity` 和 `extractCodexPassthroughHeaders` 保留线程、请求、窗口、父线程、子任务、版本、计时与两个 exclude 字段 |
| Messages 与 count_tokens | `extractClaudePassthroughHeaders` 提取 `anthropic-*`、`x-claude-*`、`x-stainless-*` 和显式 `x-app`。原样模式不合并默认 beta，不导入 OpenAI 或 Codex 会话字段 |
| 公开 Gemini 与 countTokens | 仅补充客户端提供的 `x-goog-api-client`。不能把客户端计费项目 `x-goog-user-project` 交给站点凭据使用 |

协议前缀须经 `isPrivateProtocolHeader` 排除凭据和来源地址。去掉下游鉴权、Cookie、内部头及逐跳头，用上游凭据重建 Bearer、x-api-key 或 Gemini key。默认 JSON 内容类型，Messages 缺少版本时用 `2023-06-01`。保留 Messages 的布尔 beta 及公开 Gemini 的 alt、fields、prettyPrint、$.xgafv。站点自定义头保持原优先级，长度、编码和连接由实际发送层生成。

用 `conformance/originalRequest.integration.test.ts` 对四个主入口和三个附属动作各发送一对开关对照请求，核对真实上游收到的同协议标识及值，检查其他协议字段、计费项目和私有字段未透传。用 `services/upstreamRequestBuilder.test.ts` 检查无标识和混合大小写的 Connection 指名字段。

### 示例与回归

普通 API Key 直连同协议可保留首尾空白。默认关闭时使用既有序列化。首发 400 且允许恢复时，第二次不可沿用原文字节。用 `originalRequest.test.ts` 覆盖判定、扫描、凭据变化、深层变更和释放。用 `conformance/originalRequest.integration.test.ts` 核对真实 HTTP 两轮对话、四协议开关对照、gzip、zstd、并发、换通道、兼容重发、缺失用量、头和日志。以模拟上游收到的解压正文 SHA-256 为准。

## 同协议保留原始响应

### 条件与入口

`decideOriginalResponse` 按最终成功派发的实际路径判定。与请求共用 `matchingConversationEndpoint`、`usesPlainApiKey`，不依赖请求正文处理方式。站点开启、普通 API Key、非 WebSocket、上下游协议与动作相同、2xx 且形态一致才返回 `original`。其他结果为 `disabled`、`credentials`、`session`、`protocol`、`status` 或 `shape`。同一请求内的先前通道、兼容重发、模型映射、字段改写和文件解析不决定最终响应。

| 现有环节 | 原样模式的处理 |
| --- | --- |
| 联网搜索模拟、WebSocket 事件序列、账户适配、内部 Gemini 封装、权限过滤的模型列表 | 属于业务和会话功能，沿用常规处理 |
| 跨协议、生成与计数互换、compact 回退到普通 Responses、整包与流式互转 | 需要转换，沿用常规处理。Chat、Messages、Responses 的流要求 `text/event-stream`，整包要求 JSON。公开 Gemini 的 `streamGenerateContent` 带 `alt=sse` 要求 SSE，其他情况要求 JSON 数组。遇到整包对象回到原有 JSON 路径 |
| 工具名与参数修补、思考内容和签名归一、引用或扩展字段整理、模型名回写、补默认字段 | 只为输出归一化，跳过。客户端看到上游模型名。签名按原文交给客户端，不另外缓存正文 |
| 补结束事件、改写流内错误、整理 SSE 注释与空行、注入心跳 | 不做。现有 HTTP 入口没有周期性心跳。已提交后连错误事件也不追加，以免破坏帧边界或伪造结尾 |
| 最终 HTTP 错误、2xx 错误正文、关键词及空内容检查 | 提交前沿用错误与重试路径。Chat 空内容策略可在提交前拒绝。已发出正文后只能记录失败，不能重放 |
| 用量、费用、结束与中断、工具输入完整性、首字节时间、通道健康、粘性绑定和 Responses 会话 ID | 只观察。复用协议解析、`sharedSurface` 和 `proxyAccounting` 的结算与日志，不从重建的下游事件统计 |

### 成功头部

只取成功尝试，先按 `Connection` 移除指名字段。已由 metapi 设置的头优先，未列出的上游头一律不透出。

| 范围 | 字段 | 用途 |
| --- | --- | --- |
| 全部 | `content-type`、`x-request-id` | 保留实体格式和请求关联标识 |
| Chat、Responses 及 compact | `openai-processing-ms`、`x-ratelimit-remaining-requests`、`x-ratelimit-remaining-tokens` | 服务处理时间，请求和令牌余量 |
| Messages 及 count_tokens | `request-id`、`anthropic-ratelimit-requests-remaining`、`anthropic-ratelimit-tokens-remaining`、`anthropic-ratelimit-input-tokens-remaining`、`anthropic-ratelimit-output-tokens-remaining` | 原生请求标识，请求、令牌及输入输出余量 |
| 公开 Gemini 及 countTokens | 仅通用项 | 不扩展到项目和计费标识 |
| 所有协议排除 | `Set-Cookie`、凭据、逐跳头、连接指名字段、`Server`、`Via`、CDN、CORS、`Content-Encoding`、`Content-Length` | 不带出会话、上游网络信息或失效的编码与长度。发送层按实际正文生成传输头 |

### 读取、边界与结算

- 整包使用 `readRuntimeResponseText` 的 `preserveUtf8` 选项，沿用既有解压和平台整包读取限制。严格解码，BOM 仅在解析副本移除。错误或非法 JSON 不按原样成功返回。发送时编码原文，保留重复键、大整数、数字写法、转义和空白。整包的字节、文本、解析对象和重新编码的临时缓冲区各为 O(n)。
- 流由 `forwardOriginalStream` 单次调用 `getRuntimeResponseReader` 获取解码字节。每块先观察再写，`write` 返回 false 则必须等待 `drain`。沿用首字节与逻辑请求截止时间、取消信号及租约释放路径。提交前的读取异常允许按既有规则切换通道，已经报告的用量仍记在原尝试。写出后收到正常 EOF 直接结束，读取中断或总超时则关闭连接。
- 提交前最多暂存 256 KiB，满后按顺序写出并释放前缀。单个 SSE 事件（含分隔符）或 Gemini JSON 数组元素另限 32 MiB，用于容纳工具回显和内嵌图片。缓冲区按需倍增，跨块只扫描新字节，完整后解码，EOF 处理末帧。超限仅丢弃本帧的观察副本，继续识别空行或顶层数组分隔符，下一帧照常计量。所有字节仍受写入背压控制。
- Messages 只在缺少 `content_block_stop` 时需要用完整 JSON 对象验证工具参数。未关闭的工具共用 32 MiB 的 `partial_json` 内容额度，按 UTF-8 字节计，关闭后立即释放。超额只放弃该工具的内容校验，仍可由显式关闭事件确认。未关闭工具和 Gemini 候选各最多跟踪 1024 个索引。上述额度限制内容长度。还需计入缓冲区扩容余量、当前网络块、解码字符串、单帧解析对象和传输队列。观察器不保存整条流。
- Chat 观察带用量的块，Messages 合并开始和增量用量，Responses 从响应事件读取用量并更新已有会话。Gemini 复用 `getStreamFailure`，收到 `finishReason` 后仍继续读取后续用量。确认正常结束后再遇客户端断开、上游重置或截止时间，仍按成功结算和绑定，取消信号照常停止读取和释放租约。
- 明确的上游错误、未跳帧时缺少必要的结束标记和结束前中断仍记失败。若仅因跳帧或本地观察异常无法确认结束，且成功 HTTP 响应正常到达 EOF，日志记 `success`，`terminationReason` 和协议结束原因留空，查询显示未知。注明观察原因，不更改粘性绑定或通道健康度。仅结算已有或按原规则补查到的用量。无法取得时写入 `[usage:unknown]` 和“用量未知”，用量与费用留空。
- `[wire:1]` 与跨库查询仍使用旧格式。开启站点开关时，调试尝试的 `memoryWriteJson.responseBodyMode` 标出判定结果。原样流只保存用量或错误摘要，整包不克隆上游响应，最终调试正文按原截断规则保存。禁止用 `tee()`、`clone()` 或常驻完整事件列表做旁路观察。

### 回归

`originalResponse.test.ts` 验证判定、逐字节解析、上限及异常隔离。`conformance/originalResponse.integration.test.ts` 对比四协议解压正文 SHA-256 与关闭开关的基准快照，覆盖计数、compact、换通道、兼容重发、形态变化、背压、取消、超时、失败和结算。`logicalRequestLifecycle.architecture.test.ts` 约束共用读取与写入边界。

## 客户端标识与用量

- 在选择透传字段、推导 OAuth 客户端标识和会话之前，使用 `shared/headers.ts` 的 `withoutConnectionHeaders` 移除下游 `Connection` 及其声明的逐跳字段。空值也移除该头。按逗号拆分所有值，忽略大小写和两侧空白。WebSocket 直连和回退到 HTTP 共享过滤结果。代理随后生成的鉴权、版本、内容类型和连接头不受下游声明影响。回归见 `shared/headers.test.ts`、`services/upstreamRequestBuilder.test.ts` 和 `responses.codex-oauth.test.ts`。
- Responses WebSocket 每轮复验握手密钥。回退到 HTTP 时丢弃原来的 `Authorization`、`x-api-key`、`x-goog-api-key` 和握手中的正文编码、长度、类型及传输编码头，固定使用不带查询参数的 `/v1/responses`。只注入本轮 `currentAuth.token`，使 HTTP 中间件继承当前策略和计费身份。注入的凭据和内部传输标记不能进入调试记录或发往上游。见 `responsesWebsocketSurface.test.ts` 和 `proxy-core/conformance/protocol.integration.test.ts` 的双密钥测试。
- `buildUpstreamEndpointRequest` 和 `buildClaudeCountTokensUpstreamRequest` 只在下游 `User-Agent` 以 `claude-cli/` 开头时采用该值和非空的 `x-app`。未提供应用名时保留 `cli`，其他客户端沿用默认标识。Claude OAuth 和 API Key 分别使用账户生成的 `Authorization` 和 `x-api-key`。协议前缀不能放行凭据、Cookie 或网络来源。
- `extractCodexResponsesIdentity` 只为 Responses 选取线程、请求、窗口、父线程及子任务标识。不能放行整个 `x-codex-*`。客户端显式提供 `session-id` 时，Codex 运行时同时保留该拼写和已有的 `Session_id`，仍按原会话优先级取值。用 `services/upstreamRequestBuilder.test.ts` 验证普通 Responses 和 Codex 两条路径。
- 站点请求头在 `withSiteRecordProxyRequestInit` 或 `withSiteProxyRequestInit` 合并。默认请求值优先，仅 `customHeadersOverrideRequestHeaders` 开启时站点值优先。见 `services/siteProxy.test.ts`。
- `chatSurface` 以 `hasProxyUsagePayload` 确认上游报告过用量，`getStreamUsage()` 返回同一次尝试经 `mergeProxyUsage` 聚合的计数。不要从下游 SSE 反推计费，也不要把初始零值当作上游报告。输出顺序见[协议转换](transformers.md#chat-响应和流式用量)。
