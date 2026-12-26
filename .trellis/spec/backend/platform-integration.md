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

- 普通平台共 11 项，面板为 `new-api`、`sub2api`。可登记授权的提供方为 Codex、Claude、Antigravity。密码登录和原生签到能力、签到预设是独立的能力。New API 识别密码关闭、加密或二次确认，提示使用站点个人访问令牌。额度换算优先使用有效的 `quota_per_unit`，缺省为 500000，已换算的旧奖励不再除一次。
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
- 定价读取用 `normalizeCommonPricingPayload` 判断响应是否包含可用价格表。Cookie 返回的 JSON 无可用模型时，直接用同一凭据尝试 Bearer。价格表有效时不再请求。每份凭据的 Cookie 候选和验证页重试共用 8 秒，切换 Bearer 时另计 8 秒。Cookie 超时或网络失败时不再尝试同一凭据的 Bearer。自助日志各阶段仍共用调用方的时限和取消信号。
- 模型列表读取 OpenAI 的 `after`、Claude 的 `after_id`、Gemini 的 `pageToken`。只向原端点传递游标，全部成功再发布上下文缓存。云端发现与普通 Key 发现都要核对。
- Gemini CLI 客户端的下游生成、流式和计数仍可走保留通道。旧 OAuth 导入中的 gemini 和普通站点的 gemini 含义不同。不得按域名、模型名、客户端名判断待删除上游。

## 4. 错误与处理

| 条件 | 行为 |
|---|---|
| 已移除上游或别名 | 拒绝创建和修改，旧备份在覆盖前拒绝，不转入其他平台 |
| 目标宿主不匹配 | 拒绝变更身份，保留原连接 |
| 普通页对有订阅的站点整站操作 | 单条返回 409，批量列入失败项，其余逐项执行 |
| 分页重复、页数冲突、后续请求失败 | 不发布部分列表，不误报删除。单删失败返回 502，换绑保留原 Key，令牌重新归属返回 422 |
| 模型列表游标重复、任意一页明确返回 `success: false` | 停止翻页，即使含 `data` 数组也不发布部分模型和上下文缓存。兼容未提供 `success` 字段的正常响应 |
| New API 发现模型时所有适用路径均失败 | 只有本次读取遇到验证页才返回固定验证提示，否则返回“模型获取失败”。遇到验证页仍须尝试备用路径，接受有效目录和空清单。不得把上游响应正文或账号凭据放进错误提示 |
| 恢复授权站点时传入额外字段或其他状态 | 返回 400，不改变站点或账号 |
| 恢复时站点不存在或平台、地址与登记信息不匹配 | 不存在返回 404，不匹配返回 409 |

## 5. 验收案例

首请求 p=0 且返回 page=1 时下一页取 2。目标在第 101 条能按编号删除。遇到 503、权限不足、打码值无法核对时，本地记录保留。普通 OpenAI API 站点不属于 Codex 官方授权宿主。自建 Codex 可用 API Key 发现模型。

## 6. 必需回归

- `platforms/index.test.ts`、`platformIdentity.test.ts`、`retiredPlatforms.test.ts` 检查注册、别名、标题、地址、管理视图与批量边界。
- `newApi.accessToken.test.ts` 覆盖状态恢复、额度换算和并发刷新。`oauth.test.ts` 与 `retiredPlatforms.test.ts` 验证空宿主、已停用的混合宿主、拒绝错误地址与账号开关不变。
- `platforms/keyPagination.test.ts`、`platforms/newApiTokenList.test.ts`、`accountTokens.upstream.test.ts`、`accountTokens.sync.test.ts` 检查页码、远端请求和最终本地状态。
- `platforms/newApi.accessToken.test.ts`、`platforms/sub2api.test.ts`、`platforms/modelPages.test.ts` 检查状态、单位、跨页结果与缓存。
- `oauth/identityPreparation.test.ts`、`routes/api/oauth.test.ts`、`routes/proxy/gemini.test.ts` 检查授权切换、回调、下游协议和末帧。

## 7. 常见误区

只从注册表删除适配器，旧的可用模型仍可能生成路由。应先定向清理归属数据，再用新注册表重建。为所有站点统一展示 OAuth 会造成目标丢失，应分别按站点支持方式和提供方注册生成两个入口。
