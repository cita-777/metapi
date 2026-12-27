# 代理日志与计费

从一次尝试的结果生成日志，避免在路由中再次计算用量或拼接通用字段。入口是 `writeSurfaceProxyLog`，守卫是 `proxy-route-accounting`（`src/server/proxy-core/proxyAccounting.ts:41`、`scripts/dev/repo-drift-check.ts:325`）。

| 场景 | 记录语义 | 依据 |
| --- | --- | --- |
| 上游返回成功，但逻辑请求已取消或超时 | 优先保留请求终止原因，将本次成功状态修正为失败。单次尝试超时另有标记。 | `src/server/proxy-core/proxyAccounting.ts:46`、`src/server/proxy-core/proxyAccounting.ts:63`、`src/server/proxy-core/proxyAccounting.ts:70` |
| 用量来源未知 | 通过 `resolveSurfaceUsage` 解析用量，`resolveAttemptBilling` 处理本次计费。来源为 `unknown` 时估算成本写空值，避免显示为零成本。 | `src/server/proxy-core/proxyAccounting.ts:123`、`src/server/proxy-core/proxyAccounting.ts:150`、`src/server/proxy-core/proxyAccounting.ts:78` |
| 日志写入异常 | 在写入边界捕获并按 `warningScope` 告警，避免附带操作改变请求结果。 | `src/server/proxy-core/proxyAccounting.ts:88` |

回归时同时断言客户端收到的响应和记账结果。例如 Completions 流中断时保留已发送的响应，只结算已观察到的用量。图片与视频的估价异常分别按对应策略断言（`src/server/routes/proxy/proxyAccounting.test.ts:235`、`src/server/routes/proxy/proxyAccounting.test.ts:263`）。

## 自助日志回填

`resolveSurfaceUsage` 把本次尝试的起止时间、上游用量、缓存口径和可用的响应标识传给 `resolveProxyUsageWithSelfLogFallback`。凡是经过该入口记账的成功或失败请求，都要传入解析后的用量、`upstreamUsagePresent` 和上游响应头。没有 HTTP 响应时显式传 `null`。

用量是否存在由 `hasProxyUsagePayload` 判断。即使各项均为零，只要上游明确报告过用量，仍按有用量匹配。流式请求任一帧报告过用量，后续缺项或流中断都要保留这一事实。

New API 系只在响应缺少用量时查 `/api/log/self`，保留原来的耗时筛选和额度换算。Sub2API 有用量时也查 `/api/v1/usage`，用同一条记录的扣费和缓存明细结算。

| Sub2API 条件 | 处理 |
| --- | --- |
| 有响应标识和对应的 `client:` 记录 | 用响应头 `X-Client-Request-ID` 与 `request_id` 关联。仍校验模型、时间窗口、可比的令牌和用量。完整令牌值优先于名称。 |
| 有上游用量 | 输出必须相等。输入已含缓存时比较 `input_tokens + cache_read_tokens + cache_creation_tokens`，未含时比较 `input_tokens`。保留响应的输入口径。耗时差不能否决一致的用量。 |
| 缓存字段 | 读、写分别核对。显式零值必须相等，缺项不参与比较。合并流帧时保留此前已上报的分项，不能把用于计费的补零当成上游报告的零。 |
| 无上游用量 | 要求令牌或请求标识能确认归属，创建时间靠近请求结束。上游耗时可以短于本地用时，缺失或明显超过本地用时则放弃回填。 |
| 多条记录仍可匹配 | 只有费用、用量和计费明细等价时才可互换。进程内按面板和记录标识限时去重，不能依赖返回顺序。冲突时保留本地结果。 |
| 凭据返回空列表 | 继续尝试其余去重后的凭据，直到获得首个非空列表或预算耗尽。首个空列表后的查询共用短时限。 |
| 尚无匹配或缺少实际费用 | 仅在下游流已经结束时限时补查一轮。优先使用拿到非空列表的凭据，也可重查曾返回空列表的凭据。整轮只等待一次，所有查询共用总预算。首次命中、非流请求和仍需发送错误响应的流式请求均不补查。 |
| 同一笔费用延迟补齐 | 只替换同一记录缺少费用的旧版本，其他候选仍参与消歧。只有采用实际费用或用账单补回缺失用量时才占用记录，检查和占用之间不能异步等待。 |

`actual_cost` 为零时按免费结算，字段缺失时保留估价，不能拿倍率前的 `total_cost` 当扣费。用 `rate_multiplier` 记录分组倍率，不再对实际扣费乘一次倍率。日志、计费明细总额、下游密钥和渠道成本共用同一个结算值。回填只影响当前尝试。

有输入用量时，`input_cost` 为零表示输入免费，缺失才用默认输入价。输出与缓存按各自的费用和用量换算单价，输入免费时须使用非零基准计算这些分项的倍率。

回归用 `proxyUsageFallbackService.sub2api.test.ts` 核对候选归属、分项价格与补查预算，用 `sub2apiBilling.integration.test.ts` 核对响应标识、流结束时机、日志明细、渠道累计和路由实测均价。

## 协议与实际发送次数

- 每次派发的 `端点,传输方式,重试原因` 后可选第 4 项 `requestBody`。站点关闭时省略。例子 `[wire:1|messages|http||/v1/messages,http,,original|/v1/messages,http,body,retry]` 记录首发原样、第二次按兼容规则重发。仅改模型记 `model`，其余使用固定处理原因，禁止写入参数值。两代详情共用 `protocolFacts`，历史记录缺项时不显示正文处理信息。更新枚举时同步验证跨库搜索、详情和旧前缀。

- 日志仍按原有尝试边界写入。协议观测使用 `errorMessage` 中版本化的 `[wire:…]` 元信息，跨端解析由 `src/shared/proxyLogMeta.js` 负责。两代日志接口通过 `projectProxyLogMessage` 将协议数据单独返回，保留原消息格式。没有元信息的历史记录不推算协议、转换或次数。已有尝试但没有发出模型请求时为 0 次，上游字段为空。
- 为兼容跨库恢复，所有数据库都按 MySQL `TEXT` 的 65,535 字节上限检查含协议前缀的完整 UTF-8 消息。超限时只省略协议前缀，不截断原有消息。原消息本身超限时沿用数据库原有行为。
- `composeProxyLogMessage` 只用 `parseProxyLogFields` 提取客户端、会话、路径和用量来源等旧标签。原始报错即使以合法的 `[wire:1|…]` 开头也要保留。只有读取已存储的日志时才由 `parseProxyLogMetadata` 解析最前面一段有效协议记录。展示与三种数据库搜索共用 `proxyProtocolPrefix`，列表、汇总与 CSV 共用 `buildInsightLogFilter`，在分页前过滤。备份仍保留存储原文。
- `ProxyDispatchTrace` 在模型 HTTP 请求与 WebSocket 请求帧发送时记录固定类别。禁止写入目标 URL、查询参数、动态模型路径、头值和正文。模型发现、定价、用量查询、刷新凭据和握手均不计数。刷新后的模型重发记 `oauth_refresh`，正文处理方式缺失时沿用上次发送的方式。传输方式变化与协议转换分别记录。
- Codex WebSocket 已发送请求帧、尚未输出就回退到 HTTP 时，仅在通道和实际账户都相同时合并发送次数。如果改用其他通道或账户，或没有可用通道，先前的 WebSocket 发送不会单独写日志，也不计入 HTTP 日志。因此按日志累计的发送次数可能少算。重试原因由触发本次重发的分支决定。
- `protocol.dispatches` 按实际发送顺序保留端点、传输方式和重试原因。面向客户端的上游摘要取最后一次发送。若一个日志包含多个端点，按端点分组即可核对每个端点的次数。流结束原因复用日志的终止判定。观测不能改变 `retryCount`、选路、计费、健康或用量累计。
- `TokenRouter.countModelProtocolChannels` 批量匹配启用路由，复用实际模型映射、通道资格和下游策略。每个 OAuth 池只算一条通道。能力判断只读当前账户的有效端点记忆、明确的接口声明和提供方约束。排序偏好与错误中的建议不能证明支持。统计不触发上游请求。
- 展示证据按站点、账户、派发时的 `identityRevision`、实际模型和实际端点隔离，跨客户端协议复用。成功结果保留 24 小时，明确不兼容的结果保留 6 小时，最多保留最近写入的 512 项。选路偏好仍按客户端协议与请求能力分区，Responses 回退到其他端点成功只更新展示证据。

### 客户端传输与端点证据

`writeSurfaceProxyLog` 默认记录 HTTP。Chat、Messages、Responses 和 Completions 通过 `sharedSurface` 核对是否已发出 SSE 响应头。保留请求标志 `isStream`，直接按它推断传输方式会把无通道的 JSON 错误误记为 SSE。WebSocket 生命周期仍覆盖内部 HTTP 请求的传输方式，Gemini 显式传入实际返回的封装。所有入口都按最终的下游传输方式判断是否记录流结束原因。HTTP 错误保留请求的 `terminationReason`，包括首字节超时的 `timeout`。

| 场景 | 记录结果 |
| --- | --- |
| 请求流式输出，但没有可用通道，或开始输出前返回 JSON 错误 | `downstreamTransport=http`，`streamEndReason=null`。即使上游已经返回 SSE 也保留这两项 |
| 已发出 SSE 响应头 | `downstreamTransport=sse`，正常结束记 `completed`，中途失败保留实际终止原因 |
| 成功聚合上游 SSE 后返回 JSON | 上游为 SSE，客户端为 HTTP，保留上游流的 `completed` |
| 工具参数错误、模型不存在、内容类型不符、原因不明的 404 或 415 | 保留原有证据，没有证据时仍为未知 |
| 明确拒绝当前端点、要求改用其他端点、明确的路径 404、405 或 501 | 当前端点记为不支持。推荐的其他端点仍需独立证据 |

`recordUpstreamEndpointFailure` 分开判断展示证据和选路屏蔽，不能把 `shouldBlockEndpointByError` 的结果直接写成不支持。

端点推导、协议筛选和通道统计都通过 `getCachedModelEndpointTypes` 读取与当前账户 `identityRevision` 相同且未满 10 分钟的声明。缺少代次或代次不同视为没有声明。默认模式的端点推导沿用原有价格目录查询，查询结束后按当前身份读取声明。优先模式只读缓存，严格模式仅保留已确认的同协议端点。价格和路由参考价仍按站点和账户缓存，旧请求晚到时，即使价格结果为空或缺少目标模型，也不能遮蔽新身份的声明。模型名仅大小写不同时，端点推导沿用目录排序后忽略大小写的首项，协议筛选和通道统计优先精确匹配。

回归用 `protocol.integration.test.ts` 对照客户端响应与落库日志，用 `stats.marketplace.test.ts` 核对协议通道数，用 `modelPricingService.test.ts` 让两代目录逆序返回。用 `routingInsightsService.test.ts` 和 `schemaParity.live.test.ts` 在隔离的 SQLite、MySQL、PostgreSQL 验证搜索能匹配原始报错中的协议文本。
