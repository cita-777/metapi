# 上游识别、接入与移除

## 1. 适用范围

新增或移除上游、变更管理凭据、站点授权归属、令牌列表或模型发现行为时核对本规范。入口为 `src/server/services/platforms/index.ts`、`src/shared/platformIdentity.js` 与 `src/server/services/oauth/providers.ts`。别名、预设、下游协议都不单独计入平台数量。

## 2. 接口

- `getAdapter(platform)` 对标识归一化后查找适配器。探测先匹配 URL，再按标题优先级及各适配器的探测结果选择。有效标题优先于远端端口推断，New API 标题不能覆盖派生平台的实际探测结果。明确的退出平台不继续套用 New API 通用特征。不确定时交给明确的站点选择。
- `GET /api/sites?view=management` 和单站详情通过 `projectManagementSite()` 公开 `connectionModes`、`oauthProvider` 和 `oauthAccountCount`。普通连接方式通过 `src/shared/siteConnectionModes.js` 计算，空数组代表不接受普通凭据。授权匹配共用 `matchesOauthProviderSite()`。
- `collectKeyPages()` 负责数字分页和完整性校验，`collectModelPages()` 负责模型游标。各适配器解析本平台响应，路由只使用领域结果。
- 适配器通过验证选项或 `getApiTokens` 的可选第四个参数调用 `onApiTokens(tokens, canConfirmAbsence)`。完整性信息只供换绑核对，不写入验证结果、接口响应或日志。
- `removeRetiredUpstreams()` 在选定运行库并完成结构升级后执行，早于配置加载、默认站点、授权宿主、路由重建和调度。失败时停止本次启动。详见 [数据库升级](database-guidelines.md#上游移除和跨站签到)。

## 3. 契约

- 普通平台共 12 项，面板为 `new-api`、`sub2api`。可登记授权的提供方为 Codex、Claude、Antigravity。密码登录和原生签到能力、签到预设是独立的能力。New API 识别密码关闭、加密或二次确认，提示使用站点个人访问令牌。额度换算优先使用有效的 `quota_per_unit`，缺省为 500000，已换算的旧奖励不再除一次。
- 分清授权账号身份与宿主。Claude 宿主可同时有 API Key 和订阅。创建订阅由服务端按提供方归属，切换身份要核对账号代次与目标站点，旧参数不得把普通连接直接变为订阅。V2g 规则见 [连接与路由筛选](../frontend/account-route-controls.md#v2g-站点与连接)。
- `GET /api/oauth/connections` 的 `status` 表示综合健康，`accountStatus` 和 `site.status` 分别表示账号和站点开关。`PUT /api/sites/:id?view=management&scope=oauth` 仅接受 `{"status":"active"}`，在事务中按 `findOauthProviderForSite()` 复核平台与地址，恢复站点不改变账号状态。重复恢复不重复记事件。普通站点管理不使用此操作。
- New API 的 `/api/status` 读取按站点复用并发请求和成功结果。失败、内容无效或显式额度单位无效时，下一次查询立即重试。旧请求返回较迟时不得驱逐新结果。已识别的旧站未声明单位时沿用默认换算。
- 仅当已得到上游删除确认，或单次响应覆盖整份清单且确定目标不存在时，删除当前身份的本地 Key。换绑和删除共用适配器的缺失判断。打码条目、无效条目和多次偏移分页未命中都不能作为缺失证据，即使总数不变也一样。命中目标仍按其编号提交删除。优先选可用且完整的 Key，全部停用时返回空。同步保留本地停用状态，对明确过期、额度耗尽的凭据不再作为默认项。
- New API 打码 Key 优先用 `POST /api/token/batch/keys`。仅在 404、405 或明确的 Invalid URL 回执时，依次试单条 `POST /api/token/{id}/key`、同路径 GET。本次同步跨页复用已选方式，逐条串行读取，沿用原凭据、截止时间和取消信号。批量缺项不得转单条。鉴权失败、需要二次验证、限流、超时或服务异常后停止补全，保留未读取的打码值，禁止记录完整 Key。任一项未读全时 `canConfirmAbsence` 为假。
- New API 系模型、定价和用量读取根据实际响应识别已知防护页，正常 JSON 不多发请求，普通 HTML 不触发验证页重试。无法处理的验证页只给固定提示，不回显正文、不据此标记凭据过期。沿用各自的代理、取消信号和日志分页参数。
- 模型、定价和用量共用 `prefersNewApiSessionCookie`。裸会话优先用 Cookie，长度不超过 64 且不含等号的旧系统令牌先用 Bearer。JWT、API Key 和显式 Cookie 保留原处理，站点级访问令牌只作 Bearer。New API 仅在缺少用量时回查，同时传 `page_size` 和 `size`。
- `anyrouter` 是 `new-api` 的别名。启动在路由重建前调用 `migrateSitePlatformAliases()`，备份按原平台分配 ID 后共用事务转换。同址冲突保留原行和绑定，提示不含站点信息。读取、公告筛选和统计按归一化平台，全局搜索同时匹配原标识和展示标识，历史快照不改写。端点按 New API 的模型声明和运行时记忆选择。
- 恢复运行记录时，当前库与备份按规范化的完整基础地址共同判断同址冲突。保留部署路径，忽略尾斜杠。导入 ALL-API-Hub 时保留面板的版本部署路径，直连 API 的版本后缀按主站点规范处理。任一侧同址并存时，两侧按原平台和站点来源区分。站点或连接无法唯一对应时不关联历史记录。
- 旧 Payload 协议仅匹配当前平台为 New API 的原站点 ID，转发和探测都须传入 `siteId`。归属保存在 `settings.legacy_payload_sites`，随站点的 `legacyPayloadProtocol` 导出，切换平台或重启不移除登记。删除站点时同一事务清理登记，删除和导入提交后更新内存。偏好备份不得覆盖站点归属。两代编辑器仅在编辑旧规则时提供原选项。
- 共享定价目录通过 `runOutsideLogicalRequest` 脱离下游取消和请求时限，保留账号代理及取价自身的超时。请求断开后的结算仍等待目录，不能因此让同一连接或模型 Key 进入失败冷却。
- 定价读取用 `normalizeCommonPricingPayload` 判断响应是否包含可用价格表。Cookie 返回的 JSON 无可用模型时，直接用同一凭据尝试 Bearer。价格表有效时不再请求。每份凭据的 Cookie 候选和验证页重试共用 8 秒，切换 Bearer 时另计 8 秒。Cookie 超时或网络失败时不再尝试同一凭据的 Bearer。自助日志各阶段仍共用调用方的时限和取消信号。
- 模型列表读取 OpenAI 的 `after`、Claude 的 `after_id`、Gemini 的 `pageToken`。只向原端点传递游标，全部成功再发布上下文缓存。云端发现与普通 Key 发现都要核对。
- Gemini CLI 客户端的下游生成、流式和计数仍可走保留通道。旧 OAuth 导入中的 gemini 和普通站点的 gemini 含义不同。不得按域名、模型名、客户端名判断待删除上游。

### DeepSeek 与 Kimi 官方余额

- `resolveApiKeyBalanceSource(adapter, baseUrl)` 返回 `platform`、`official` 或 `null`。兼容平台 `openai` 和 `claude` 按 `src/shared/officialBalance.js` 的 HTTPS 来源声明匹配，与预设共用。仅普通 API Key 使用此能力，连接初始化、手动和定时刷新、列表和操作按钮遵循同一规则。不要把通用适配器标为整个平台可查。
- `POST /api/accounts/:id/balance` 使用主站点记录选择代理，账号代理优先。余额请求以 `apiToken` 发起，固定向登记的官方地址 GET，超时 10 秒，禁止重定向。端点池、站点自定义请求头、推理地址中的路径均不参与余额请求。健康检查不使用余额权限。
- 手动新建连接的 `account-init` 任务中，只有取得并提交余额时 `refreshedBalance` 才为 `true`。跳过时保留 `balanceResult`，仅 `proxy_only` 不提示。首次查询失败或因 `site_disabled`、`identity_changed` 跳过时，连接已保存，任务仍为 `succeeded`，回执的 `coverageRefresh.balance` 提供 `{ success: false, error }`，完成事件为 `warning` 并标明部分完成。模型发现、路由重建独立执行。批量添加时，已创建且排队的每一项都返回其 `jobId`。
- 所有平台提交余额或记录查询失败时，在同一事务中先用 `withUnchangedSite` 核对站点平台和地址，再用 `lockAccountIdentity` 核对连接身份和站点归属。任一项变化都按 `identity_changed` 跳过，不写入余额、折算信息或健康状态，不触发提醒。自动重登、Sub2API 续期和健康检查失败或超时的写入也先核对站点，再按连接身份条件更新，站点变更后丢弃旧凭据并停止重试。
- 批量刷新把跳过的连接列入 `failedItems` 供重试，单个刷新仅在 `identity_changed` 时返回 409，健康检查将该项计为 `skipped` 并提示重试，签到和定时刷新均不把跳过时的旧余额当作本次读数。
- `convergeAccountMutation` 的 `initializing` 仅收集提示。官方 API Key 和 OpenRouter 管理 Key 查询余额失败时，`refreshBalance` 直接抛出错误，不改健康和启用状态，也不判断凭据是否过期。其他会话连接首次查询沿用普通刷新路径，记录运行健康，按原始错误判断是否过期。任务、健康原因、过期事件和通知仅使用受控的原因和状态码，不保留上游响应正文和凭据。
- DeepSeek 逐币种读取 `total_balance`，Kimi 读取 `available_balance`。前者已包含赠金，后者在现金为负时也不能用现金和代金券相加推算。美元部分加上人民币部分除以 `balanceCnyPerUsd`，写入 `accounts.balance` 并交给美元提醒。保留负数，未报告的 `used`、`quota` 为 `null`。
- `PUT /api/settings/runtime` 接受 1 至 100 之间的有限数值，含两端。偏好备份键 `balance_cny_per_usd` 缺失时恢复为 7。改动仅在下次成功刷新时用于折算。当次 `balanceConversion: { cny, usd?, cnyPerUsd }` 随余额在同一身份代次事务合入 `extraConfig`，纯美元结果清除旧折算信息。两代管理视图仅用该次快照解释原币金额。

### OpenRouter 与模型 Key

- 只按解析后的精确主机名 `openrouter.ai` 识别，预设和转发目标统一使用 `https://openrouter.ai/api/v1`。保留已显式选择其他平台的站点。适配器声明 `prefersNativeEndpoints` 时，三种对话协议按下游格式选择原生端点，仍经过共享能力排序和回退。
- OpenRouter 允许自定义 HTTPS 地址，HTTP 仅供本机回环使用。新建、编辑和切换平台时校验主地址和全部备用地址，包括保留的原列表。凭据请求、模型探测和转发共用该规则。端点池排序前排除旧配置或备份中不合规的地址，全部不合规时明确提示“OpenRouter 地址必须使用 HTTPS”。
- `usesManagementKey()` 声明管理凭据语义。普通 API Key 连接仅写 `apiToken`，管理 Key 使用 `accessToken`。新建、编辑、换绑和手填令牌用 `GET /key` 核对 `is_management_key`。管理 Key 不参与模型发现、探测、定价或转发回退。用模型 Key 读 `GET /models/user`，按文本输入和输出筛选，保留模型 ID 及上下文，失败不得回退到公开目录。`getModelPricing` 只发布可换算的固定单价，允许零价。
- 价格与路由参考价按连接共享，使用通道实际转发的模型 Key 和连接代理。刷新失败保留未过期的目录和参考价，不延长有效期。失败只记录该 Key 的 SHA-256 摘要，逐项保留 60 秒，每个连接最多 64 项，满额后等待旧记录到期。等待其他取价请求前先检查本次 Key 的失败记录，未到期立即返回空结果。其他请求合并查询，等待结束后再次核对是否可补查。
- 按 [OpenRouter Pricing Overrides](https://openrouter.ai/docs/guides/overview/models.md) 解析 `pricing.overrides`。仅支持以 `min_prompt_tokens` 为唯一条件的整次请求阶梯价。总输入严格超过阈值才切档，多档命中时取最高阈值。普通输入与缓存读写的数量相加，`promptTokensIncludeCache` 为 `true` 或 `null` 时先按既有口径从输入中扣除缓存，为 `false` 时缓存单独上报。
- 阶梯未覆盖的美元单价沿用基础价，每档独立换算倍率，输入免费时保留其他项目的独立单价。计费与日志明细使用同一档，价格目录和路由参考价只用基础档。时段价使用顶层当前价格，更新可能延迟一个 10 分钟缓存周期。跳过 `min_unit_index` 分段价、多条件组合、未知条件和价格无效的条目，保留基础价及其他有效档。
- 新建连接和更换管理身份时，已验证的手填模型 Key 与所属连接在同一事务内保存，跳过模型发现也必须有可管理的令牌记录。旧身份的令牌保持隔离，自动创建的令牌不再重复登记。
- 普通平台和管理 Key 平台新增连接时都要先锁定并复核站点的平台和地址，改变管理 Key 类型前先锁定站点再检查连接。SQLite 复用顶层事务队列，MySQL 和 Postgres 在事务内按站点、账号顺序使用 `FOR UPDATE`。
- 适配器声明 `supportsApiKeyBalance` 后，API Key 连接使用 `apiToken` 查询余额。没有平台或官方来源支持的 API Key 连接仍返回 `proxy_only`。余额查询与转发健康独立。OpenRouter 的 `quota` 和 `used` 分别取有限数字 `total_credits`、`total_usage`，差值为美元余额，允许负数，不混入赠送额度。汇总按连接计数。
- 只有新建连接显式传入 `autoCreateModelKey: true` 或用户从令牌页新建时，才可在校验管理 Key 后调用 `POST /keys`。名称默认 `metapi`。可选的 `limitUsd` 为正的有限美元数，独立于面板的整数 `remainQuota`。两个创建入口必须提供 UUID 格式的 `creationId`，缺失或格式错误时在验证凭据前返回 400。两代界面在提交前说明远端操作，同一表单按站点或连接复用该 ID。两代令牌页新建或粘贴时均发送首次选中连接的 `expectedIdentityRevision`，代次不符在登记和验证前返回 409。旧客户端可省略此字段，粘贴写入仍要在事务内复核验证前的连接代次，冲突时不留令牌。提交前按[账户与路由契约](./account-routing-contracts.md)在同一事务中登记操作、复核站点和已有连接身份，不在后台重发。
- 每次提交在 `submitted` 登记中写入独立的 `submissionId`。保存一次性 Key 的事务先按原登记快照条件更新，影响行数必须为 1，再复核站点、写入账号及令牌。账号恢复也先处理登记再替换这些数据。备份包含同一笔未完成登记时允许继续，登记缺失、已完成或被其他提交替换时整笔回滚，不覆盖恢复后的数据。明确未创建时也只释放原登记。
- 适配器通过 `ApiTokenCreationError.outcome` 区分明确未创建（`not_created`）和结果不明（`unknown`）。只有前者可以释放本次登记，允许用户修正后用原 `creationId` 再次提交。结果不明时保留登记，重试间隔不影响去重。释放失败时仍返回原始错误。
- `createApiToken()` 可返回原有布尔值或一次性的 `{ key, hash? }`。后者在事务中核对站点与连接身份、保存令牌、修复默认项，之后才刷新模型。仅将本地关联和可选的远端 hash 写入操作记录，完整凭据不得进入回执、日志或事件。`GET /keys` 只公开元数据，同步返回 `skipped / metadata_only`，不能据此修改本地令牌。普通令牌页的单条和批量删除只移除本地记录。
- 账号备份从同一事务快照导出站点、旧规则来源、账号、令牌、通道和完整的 `resourceIdentityOperations`。导出和恢复匹配都读取事务内的 `settings.legacy_payload_sites`，不依赖进程缓存。建 Key 登记中 `model-key` 归属连接，代次为正数。`site-model-key` 归属站点，代次为 0。原有 `account`、`token` 仍要求正数代次。历史清理按资源类型核对归属，不能因其他类型的编号相同删除登记。

### OpenRouter 已有 Key

- 管理端调用 `POST /api/account-tokens/openrouter`，必填 `siteId`、`accountId`、`expectedIdentityRevision`。服务端按连接串行核对身份、站点、管理凭据和工作区。所有上游请求走连接代理与适配器的 HTTPS、重定向和超时规则。
- `action: "list"` 按需请求 `GET /keys`，同时设置 `include_disabled=true`、`include_expired=true`，按实际条数推进 `offset` 到空页。重复或中途失败不发布部分清单。返回 `items`，每行携带短期 `ref`。每进程至多保留 64 份清单，15 分钟过期。管理 Key 和 hash 均不下发。
- `update`、`delete`、`use` 必须携带本次列表的 `ref`，提交前读取 `GET /keys/{hash}` 复核归属。仅接受 `changes: { disabled: boolean }` 或 `changes: { limit: number | null }`，原样单字段 PATCH。返回上游最新的 `item`，删除后为 `null`。
- DELETE 还要求 `confirm: true` 且上游原始名称未变。服务端在去除首尾空白和打码前计算名称指纹，保存在短期快照中。即使显示名相同，指纹有变化也返回 409，不发送 DELETE。被打码的原始名称和指纹不得进入响应、错误或日志。
- `use` 另外提交完整 `token`。按[官方说明](https://openrouter.ai/docs/guides/overview/auth/oauth#deep-link-to-the-users-key)将完整值的 SHA-256 小写十六进制与目标 hash 精确比对，再经 `GET /key` 验证类型。使用相同摘要保护当前管理 Key。复用 `resourceIdentityOperations` 的创建登记，已粘贴且确认匹配的令牌补记 `model-key`。备份恢复后始终重算当前身份完整值，已换值、隔离或已删除的令牌不能凭旧编号恢复关联。
- 分页未命中时，对仍有关联的已启用令牌再查单条。全部读取完成并锁定本地身份后，以同一个时间点核对所有 `expiresAt` 并计算回执的 `expired`。读到停用、过期或确认删除时，事务内关闭匹配令牌、修复默认项及 `apiToken`，提交后清除选路缓存。
- 恢复上游保留本地开关。单条和批量恢复 OpenRouter 本地令牌时，`restoreOpenRouterToken` 在同一次 `withAccountTokenSyncLock` 中核对关联 Key 并写入本地，与上游启停、删除串行。等锁超时单条返回 409，批量写入对应的 `failedItems`，不补跑。普通编辑和其他平台不进入该队列。
- 上游停用已确认但本地写入失败时，收到“本地状态未同步”后应先刷新列表，确认本地已停用，再到 OpenRouter 恢复 Key。对账只读取上游当前状态，不持久化未同步的停用操作。若先恢复上游再刷新，原本启用的本地令牌仍会保持启用，无需再次启用。

## 4. 错误与处理

| 条件 | 行为 |
|---|---|
| 官方余额接口 401、非零业务码、币种或金额无效、字段缺失 | 返回脱敏原因，保留原余额、折算明细、刷新时间和凭据状态，不发提醒 |
| 限额非零且不在 `[0.000001, 1000000)`、空变更或当前管理 Key | 400，不发送写请求 |
| 写入前连接代次、站点或清单引用变化 | 409，提示重新打开，不将旧结果写入新身份 |
| 单条目标返回 404 | 返回 `missing: true` 并停用关联令牌。凭据验证接口 404 不表示目标消失 |
| 变更时断线、超时、408、5xx 或回执不完整 | 502，`refreshRequired: true`，不重发，不回显正文，提示“结果未确认，请刷新列表核对” |
| PATCH 或 DELETE 已确认，本地事务失败或连接已换绑 | 409，`refreshRequired: true`，提示“上游操作已完成，本地状态未同步，请刷新列表核对”。不重发写入，下一次读取按当前身份核对，旧操作不得修改新身份 |
| OpenRouter 校验失败 | 401 表示凭据无效或过期，403、429、服务端错误和超时分别提示。类型不符不写入，不提交新建 |
| OpenRouter 余额查询失败或缺少有效字段 | 保留上次余额、刷新时间、连接开关和健康状态，403 提示余额权限不足 |
| 提交前校验失败，或新建返回 408 以外的 4xx | 确定未创建，若已登记则释放登记，允许用户手动重试 |
| 新建断线、超时、408、5xx 或 2xx 回执异常 | 保留登记，提示先核对，同一操作不得再次发出 POST。未分类错误也保留登记 |
| 上游已创建但原登记或连接身份变化，或本地保存失败 | 保持当前登记状态，提示名称和远端清理步骤 |
| 模型 Key 已保存但模型发现或路由重建失败 | 返回已提交的令牌回执和脱敏的 `coverageRefresh` 失败项，提示用户单独刷新模型 |
| 已移除上游或别名 | 拒绝创建和修改，旧备份在覆盖前拒绝，不转入其他平台 |
| 目标宿主不匹配 | 拒绝变更身份，保留原连接 |
| 普通页对有订阅的站点整站操作 | 单条返回 409，批量列入失败项，其余逐项执行 |
| 分页重复、页数冲突、后续请求失败 | 不发布部分列表，不误报删除。单删失败返回 502，换绑保留原 Key，令牌重新归属返回 422 |
| 模型列表游标重复、任意一页明确返回 `success: false` | 停止翻页，即使含 `data` 数组也不发布部分模型和上下文缓存。兼容未提供 `success` 字段的正常响应 |
| New API 发现模型时所有适用路径均失败 | 只有本次读取遇到验证页才返回固定验证提示，否则返回“模型获取失败”。遇到验证页仍须尝试备用路径，接受有效目录和空清单。不得把上游响应正文或账号凭据放进错误提示 |
| 恢复授权站点时传入额外字段或其他状态 | 返回 400，不改变站点或账号 |
| 恢复时站点不存在或平台、地址与登记信息不匹配 | 不存在返回 404，不匹配返回 409 |

## 5. 验收案例

默认汇率下，14 CNY 加 1.25 USD 为 3.25 USD。改为 8 后下次刷新得到 3 USD。包含官方主机名的其他域名不触发请求。

OpenRouter 限额 0 原样更新，取消限额发送 `null`，均保留重置周期。只改本地名称后仍按值关联，替换令牌后原关联失效。

首请求 p=0 且返回 page=1 时下一页取 2。目标在第 101 条能按编号删除。遇到 503、权限不足、打码值无法核对时，本地记录保留。普通 OpenAI API 站点不属于 Codex 官方授权宿主。自建 Codex 可用 API Key 发现模型。

## 6. 必需回归

- `platforms/officialBalance.test.ts` 检查固定来源、双币种、负数和无效响应。`routes/api/officialBalance.test.ts` 覆盖初始化、代理、保存、合计、提醒和健康隔离，核对跳过模型拉取时的 401、模型成功时的 429、会话错误脱敏和成功事件。`operationsRuntime.integration.test.ts` 覆盖汇率边界与备份。
- `routes/api/openrouterKeys.test.ts` 用回环服务覆盖完整分页、状态、限额、归属、权限、结果不明、恢复和实际选路。用受控 Promise 验证恢复与上游停用的顺序，用模拟时钟覆盖分页及补查期间到期，用本地写入失败验证只读恢复。
- `routes/api/openrouter.test.ts` 和 `proxy-core/conformance/protocol.integration.test.ts` 覆盖两类 Key、余额、两个创建入口在明确拒绝后可重试且在结果不明时不重发、仅本地同步语义和带斜杠模型的三种协议路径。
- `platforms/openrouter.pricing.test.ts` 覆盖阶梯边界、缓存口径、继承及零价。`protocol.integration.test.ts` 使用回环上游核对转发费用、日志明细、目录和路由参考价。
- 通过正式导出与导入回读两类建 Key 登记，覆盖默认 Key 失败后的并发取价、主备地址与探测校验、验证期间站点变更、手填令牌、连接代次冲突和提交后的刷新失败。
- `platforms/index.test.ts`、`platformIdentity.test.ts`、`retiredPlatforms.test.ts` 检查注册、别名、标题、地址、管理视图与批量边界。
- `newApi.accessToken.test.ts` 覆盖状态恢复、额度换算和并发刷新。`oauth.test.ts` 与 `retiredPlatforms.test.ts` 验证空宿主、已停用的混合宿主、拒绝错误地址与账号开关不变。
- `platforms/keyPagination.test.ts`、`platforms/newApiTokenList.test.ts`、`accountTokens.upstream.test.ts`、`accountTokens.sync.test.ts` 检查页码、远端请求和最终本地状态。
- `platforms/newApi.accessToken.test.ts`、`platforms/sub2api.test.ts`、`platforms/modelPages.test.ts` 检查状态、单位、跨页结果与缓存。
- `oauth/identityPreparation.test.ts`、`routes/api/oauth.test.ts`、`routes/proxy/gemini.test.ts` 检查授权切换、回调、下游协议和末帧。

## 7. 常见误区

同名、同掩码的上游 Key 可以有多个。必须按完整值的摘要和当前身份核对，禁止用名称、掩码或历史令牌 ID 推断。

只从注册表删除适配器，旧的可用模型仍可能生成路由。应先定向清理归属数据，再用新注册表重建。为所有站点统一展示 OAuth 会造成目标丢失，应分别按站点支持方式和提供方注册生成两个入口。
