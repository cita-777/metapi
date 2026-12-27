# 账户与路由维护契约

## 1. 范围与触发条件

修改账户创建、登录、验证、默认令牌维护、上游鉴权错误判断、路由摘要或粘性路由时遵守本契约。桌面后端版本传递和 Codex 默认客户端身份也属于跨层运行时契约。

## 2. 签名

- `POST /api/accounts`、`POST /api/accounts/login`、`POST /api/accounts/verify-token` 接受可选 `proxyUrl: string | null`。
- `TokenVerifyResult.platformUserId?: number` 表示已认证上游返回的用户 ID。
- `resolveVerifiedPlatformUserId(reportedPlatformUserId, requestedPlatformUserId, username)` 按已验证值、显式输入、用户名推断的顺序解析身份。
- `GET /api/routes/summary` 返回 `requestCount: number`，为实际渠道的 `successCount + failCount` 汇总。
- `POST /api/routes/decision/route-wide/batch` 和 `POST /api/routes/preview` 接受可选的 `protocol: 'chat' | 'messages' | 'responses' | 'gemini'`。
- `buildDesktopServerEnv({ ..., appVersion: string })` 将版本写入 `METAPI_RELEASE_VERSION`。
- `proxyChannelCoordinator.bindStickyChannel(key, channelId)` 不依赖账户的上游凭据种类。

## 3. 请求、存储和运行契约

账户代理复用 `parseSiteProxyUrlInput` 校验与规范化。空值继承站点/系统代理；非空值通过 `withAccountProxyOverride` 作用于验证、登录、初始 Token 发现与后台初始化，再保存至账户 `extraConfig.proxyUrl`。诊断请求和取价使用同一代理。计费、路由参考价和目录查询都传入连接的 `extraConfig`，由定价服务统一应用连接代理，未配置时沿用站点或系统代理。代理地址和凭据不进入价格缓存键、日志或计费明细。无效代理在发送凭据前返回 400。

新增连接时先在事务外完成凭据验证和上游读取。手动添加、密码登录、OAuth 写入及旧站点 Key 迁移通过 `withUnchangedSite` 在写入事务内复核站点 ID、平台和地址。模型 Key 创建及所有平台的身份变更在已有事务内使用 `requireUnchangedSite`。身份变更先锁定并复核启用中的目标站点，再写账号和令牌，与空站点切换管理 Key 类型互斥，冲突返回 409。若站点已变更，拒绝旧表单并提示重新打开。OAuth 手动、网页和本地回调均返回 409，手动回执和会话保留原提示，公开回调页只展示通用失败文案。切换管理 Key 类型先锁相同的站点，再确认没有关联连接。SQLite 使用同一事务队列，MySQL 和 PostgreSQL 使用行锁。备份恢复沿用整段恢复语义。

OpenRouter 粘贴、替换模型 Key 和轮换管理 Key 时在事务外验证凭据，在写入事务内通过 `siteWriteScope` 复核站点。编辑连接时仅非空 `apiToken` 触发模型 Key 验证和站点复核，传 `null` 或空字符串清空时跳过这两步。手填模型 Key 与账号默认项必须一致，选中停用的 Key 返回 409 并回滚，先在令牌管理中启用才能选择。

OpenRouter 新增连接自动创建和令牌页新建模型 Key 都要求 UUID 格式的 `creationId`。共享请求契约在校验后统一转为小写，同一 UUID 的大小写形式共用一笔登记。缺少或格式错误时，在验证管理 Key、写入登记和访问上游之前返回 400。同一操作重试必须复用原值，结果不明时登记一直阻止重复创建。仅登记管理 Key、粘贴已有 Key 和其他平台无需提供。

两个入口在验证前拒绝无法落实的面板限制、分组和非 `manual` 来源，返回 400 并指出字段。空白文本、`expiredTime: -1`、`unlimitedQuota: true` 和 `modelLimitsEnabled: false` 不表示限制。美元限额使用 `limitUsd`。令牌页支持仅在本地生效的 `modelAllowlist`。新增连接自动创建时，模型范围只接受省略、`null` 或空数组，非空时提示先创建再到令牌页设置。首个模型 Key 固定名为 `metapi`，启用并设为默认，拒绝自定义 `name`、`enabled: false`、`isDefault: false` 和非空 `token`。

验证通过后，短事务按登记、站点、已有连接的顺序加锁。先插入创建登记，再用 `requireUnchangedSite(tx, site, 'active')` 复核站点仍启用且平台、地址未变。已有连接还须通过 `lockAccountIdentity` 锁定验证时的 `identityRevision` 并比对 `siteId` 和 `accessToken`。连接删除或任一条件冲突均返回 409，回滚登记，恢复后可重用原 `creationId`。事务提交后才发起 `POST /keys`。保存一次性回执时按相同顺序复核，若仅站点变为停用则保留 Key，平台、地址或连接身份变化则提示用户核对上游已创建的 Key。

实现 `getModelPricing` 的平台按实际转发通道或路由单元成员的 Key 刷新参考价。按连接合并请求，第一个 Key 失败后允许其他 Key 补查，保留仍有效的目录和参考价。其他平台仍按连接去重。

账号备份在同一只读查询事务中顺序读取账号、令牌、创建登记和通道。SQLite 复用顶层事务队列，MySQL 和 PostgreSQL 使用 `repeatable read`。

新建与重绑必须保存 NewAPI 验证成功响应中的 `platformUserId`，不能用旧配置或用户名后缀覆盖权威 ID。

同一身份只换登录凭据时，复用验证回调提供的清单，未提供时可回退调用 `getApiTokens`。仅当适配器明确给出 `canConfirmAbsence === true` 且清单中确实没有原 Key，才用站点返回的可用 Key 替换它。读取失败或没有完整性信息时保留原选择。不得按条数推断完整性。用户明确填写、清空 Key 或迁移身份仍按原流程处理。

通用 New API 先用当前凭据和用户 ID 请求 `GET /api/user/checkin?month=YYYY-MM`。共享的 `readNewApiCheckinStatus` 只接受布尔类型的 `data.stats.checked_in_today` 和 `data.checked_in`。两值冲突时停止。已签到按今日已签到处理，关闭签到按跳过处理。状态接口存在时，只有查询明确拒绝凭据才可改用同一 ID 的其他凭据形式。全部被拒时尚未提交，允许按原规则自动重登一次，再用新凭据重新查询。确认已签则不提交，未签只提交一次。提交被拒后不重登、不重发。用户 ID 不匹配、超时、网络异常、无法处理的验证页、429 和 5xx 均不提交。

状态接口明确不存在（404、405 或对应接口的 Invalid URL）才走旧协议，保留 Cookie 的 `POST /api/user/sign_in`。仅旧协议提交明确拒绝凭据时可换用同一 ID 的其他凭据形式。全部被拒后由调度层按原规则最多重登并重试一次。身份不匹配、权限范围不足、人工验证、限流、服务异常或回执不明均不触发此回退。

查询成功但完全没有签到状态字段时，允许向标准接口提交一次。提交不跟随重定向。超时、回执不明或收到 5xx（含 JSON 错误，已识别的人工验证除外）时只回读一次状态，不重发。回读明确已签才记成功，奖励未知时不按余额差推算。收到 5xx 响应头后即使正文中断，回读仍无法确认时也返回 `unconfirmed` 并保留原 HTTP 状态码。

凭据被拒时保留首个有效原因，HTTP 401 保留状态码供调度层识别凭据过期。状态查询或旧协议提交明确拒绝凭据时返回 `claimState: 'not_accepted'`，有状态接口的面板提交被拒时返回 `rejected`。提交失败时严格匹配已签到回执，不能把 `not already checked in` 等否定文案记成成功或更新 `lastCheckinAt`。带 `claimState` 的结果中仅 `not_accepted` 可自动重登。此字段不进入接口或日志。

提交回执中的 `reward` 已按展示单位换算，`quota_awarded` 按站点额度单位换算。只有扁平 `checked_in` 状态才允许将 `data.quota` 作为奖励。忽略负数和非有限数，奖励字段优先于消息中的数字。站点级访问令牌仅从“获得”“奖励”“reward”“received”等明确提示后读取金额，不能把天数或日期作为奖励。仅直接签到成功且奖励字段和消息均无有效数值时，才允许按近期余额差推算。任一处明确为零都不推算。失败回执中的 PoW（独立单词）、工作量证明和 Turnstile 分别保留具体原因，按 `skipped` 记录和提醒。仅在提交失败且原因不明时读取一次公开状态，只有 `pow_enabled === true` 才提示 PoW。查询失败保留原错误。

New API 站点级访问令牌由 `usesNewApiAccessToken(platform, token)` 按归一化平台和 `isNewApiAccessToken` 判断。预览、新建、PUT 更换凭据和 `rebind-session` 各用 Bearer 读取一次资料，以返回的用户 ID 为准，不探测 ID 或追加诊断。资料和 Key 发现共用 25 秒上限，超时取消在途请求，迟到的列表不再触发补全。换绑在本次验证内复用 Key 列表。

使用该令牌查余额和签到时，先用不带本地 ID 的 `/api/user/self` 核对身份。上游提供 `status` 时必须为数字 `1`。未保存 ID 时允许查余额，已保存但格式无效时拒绝刷新。绑定签到要求显式保存正整数 ID，不能从用户名推测。核对后走上文的通用状态查询和单次提交流程。Cookie 仅在本次签到内传递，提交后不跟随重定向、不重放。

站点级访问令牌的提交回执即使标记成功，也要在替换上游提示前识别 Turnstile 校验。需要人工验证时记为 `skipped`，不记奖励、不更新最近签到时间。成功回执仅提到 PoW 时仍算成功。已签到提示沿用调度层的宽松匹配，紧跟天数的中英文短语只表示签到统计，保留本次奖励。同一回执另有“今日已签到”等重复提示时，奖励仍为零。

同一进程内，同一连接、身份代次和规范化目标地址共享签到过程。提交前仍须核对代次、凭据和设置。按站点 ID、规范化目标地址和已核实的上游用户 ID 合并重叠的领取。同用户换令牌不重复提交，切换地址或用户独立执行。并发查询中迟到的未签状态不能再次提交。

同一连接的重叠触发只记录一次。不同连接核实为同一用户时，各自记录结果，按各自身份代次更新状态和余额。奖励只归提交方，其他连接成功时记录今日已签到、奖励为零。提交方凭据失效时，其他连接保留自身凭据状态，按未确认签到记录失败以便重试。

单连接手动签到可在自动签到已关闭时发起，批量任务只处理启用的连接。读取期间由开转关时两者都不提交。`scheduleMode` 控制已签到时的时间记录，触发来源优先取 `trigger`。旧调用只传 `scheduleMode` 时仍视作定时任务。

签到记录和事件归属发起时的身份。上游已确认领取或今日已签到时，连接变更不影响成功回执和原奖励。预设引擎确认余额增加后保留 `verified`，余额奖励大于零但未能确认到账时保留 `unverified`，已签到且没有本次奖励时不补核验标记。领取前发生续期冲突或结果未确认时记失败，不重新提交。

健康、过期事件和账号更新在 `withUnchangedSite` 事务内先锁站点再核对账号身份，提交后才发送通知和刷新余额。站点地址、平台或身份变更时跳过这些操作，不用新站点的余额推算旧奖励。仅停用站点时保留原有签到时间规则。状态事务因其他错误回滚时，记录账号编号和脱敏错误类别，仍独立保存签到记录和事件，批量任务沿用汇总事件并继续处理其他账号。签到记录写入失败仍向上抛出。

续期返回后先核对连接身份与凭据，已被替换时按 `AccountUpdateConflictError` 处理，即使上游续期失败也不标记新连接异常。健康检查按判断能力时的身份代次和站点快照查询余额。查询前连接或站点已变更时不发请求，连接删除或换绑时不读取新连接的健康状态，均计为 `skipped`（`identity_changed`）。健康检查失败后写入健康状态遇到其他数据库错误时向上抛出。

初始化时余额刷新因 `site_disabled` 或 `identity_changed` 跳过，保留已保存的连接，在任务和事件中提示原因，按原计划继续模型发现与路由重建。`proxy_only` 不提示。余额提交后，提醒处理失败只记录错误类别，仍返回已保存的余额。

单独刷新余额时，跳过回执保留 `used` 和 `quota` 的原值（含 `null`），账号和站点都启用后按无健康记录处理旧的 `disabled`。

过期不等于停用。V2g 编辑 `expired` 连接（含 OAuth）时默认开启，未操作开关则省略 `status`，操作后按当前值提交，重试也一样。除非明确停用，`PUT /api/accounts/:id` 更换 API Key 后在模型发现成功时恢复；新 Session Token 通过验证后恢复并在本次保存中发现模型。空白 `status` 视为未提交。`commitVerifiedAccountIdentity` 未收到 `status` 时只将 `expired` 改为 `active`，保留原有启停选择，模型覆盖仍待刷新。

已有 ready 令牌的 `enabled` 是本地选择，普通同步保留该选择。当前身份原本启用的令牌被上游明确标为 `expired` 或 `quota_exhausted` 时，服务端记录 `source=sync_unavailable` 并暂停使用。后续同步明确确认同一令牌可用才恢复。接口默认值、单 Key 回退、打码匹配不唯一和未声明状态都不能确认恢复。原本停用、用户主动停用、首次读取即失效、已隔离或已换身份的令牌没有恢复资格。手动停用、替换凭据须清除旧资格，外部提交和备份不能自行赋予资格。保留其他仍可用的默认令牌。

新令牌按上游状态初始化。首次读取即停用的打码令牌在补全后仍保持停用。`ensureDefaultTokenForAccount` 的名称默认值仅用于创建，维护已有令牌不改变名称或隐式重置分组。验证见 `accountTokens.sync.test.ts` 的明文、打码、批量和状态回退场景。

单 Key 回退缺少原始名称和分组，无法排除对应现有打码占位时，保留原有开关和模型范围。不能用自动生成的名字另建启用副本或设为默认。后续拿到完整清单时，若同名同组的候选可能把停用选择或模型范围套到其他令牌上，保留占位，由用户核对并手动填写完整 Key。没有这些约束时可按匹配规则补全。

站点无法自动检测时，创建和检测端点返回 400 与 `{ error }`。前端添加成功须收到有效正整数站点 ID；检测过期响应不得覆盖新表单状态。

显式群组的调用次数沿用当前有效来源渠道集合，不能把群组历史快照与来源渠道重复累加。计数是渠道累计尝试次数，包含失败和重试，不等同于独立下游请求数。

粘性绑定按下游 Key、客户端、请求路径、模型和会话隔离，适用于 Session、OAuth 和 API Key 渠道；仍须通过路由资格与健康检查，失败/失效释放绑定。该改动不把 Session 专属并发锁扩展到 API Key。

对话请求通过 `DownstreamRoutingPolicy.protocolRouting` 传递协议和策略。字段缺省或模式为 `default` 时直接复用原候选，不读协议证据、不额外消耗随机数。普通选择、预览、指定、粘性、换通道与全部解释入口共用 `TokenRouter.selectProtocolTier`。先检查实际模型、密钥授权、站点、账号、令牌、冷却和本次已尝试项，再按请求的文件和工具前文约束筛选。解释结果中，被后移的候选保留资格且本轮概率为零，被排除的候选不可用。

选路和 `countModelProtocolChannels` 用同一函数读取实际模型在当前账号身份下的缓存目录与运行时证据，交给 `channelProtocolSupport` 判断。不得在此处取价、探测或触发路由刷新。OAuth 池按可用成员中的最高档计一个外层通道，实际派发也只在该档成员内选择。筛选不得改写缓存中的成员集合。

路由缓存只保存尚未按协议分档的数据。读取缓存后再按本次请求的策略筛选，粘性绑定和上轮通道也要重新校验。模型详情按全部协议统计能力，切换策略不改变统计口径。未指定协议的解释和快照继续使用通用结果。指定协议时按请求开始时的策略即时计算，模拟的每一轮复用该策略，不能写入通用快照。候选的 `protocolDisposition` 仅在协议导致排除（`excluded`）或后移（`deferred`）时出现，同时返回可展示的 `reason`。

`prefer` 只把当前最高可用档交给原路由策略，档次依次是支持、未知、不支持。换通道重新计算，沿用请求尝试上限。首选或粘性通道低于当前档时重新选择，成功后按原规则更新绑定。模型测试指定通道时只在该通道内分档。选路预览不记录通道或成员的选择，也不写入粘性绑定。`strict` 只允许已确认支持的候选。回归见 `tokenRouter.downstream-policy.test.ts` 与 `tokenRouter.oauth-route-units.test.ts`。

Codex 转发与额度探测共用 `src/server/shared/codexClientIdentity.ts` 的默认版本和 User-Agent。升级时核对官方稳定 Release，保留显式下游版本；HTTP、重试及多轮请求均必须保留 `store=false`。

桌面主进程使用 `app.getVersion()`，不能从打包后的 Resources 工作目录推断版本。

## 4. 校验与错误矩阵

| 输入或场景 | 结果 |
| --- | --- |
| 平台检测失败 | HTTP 400，站点未入库，无成功提示 |
| 预览协议无效，或批量解释指定了协议和 `persistSnapshots: true` | HTTP 400，不修改通用快照 |
| 无效 proxyUrl | HTTP 400，未发送上游验证或登录请求 |
| `POST /api/accounts/:id/identity-change` 用 API Key 验证时模型获取失败或目录为空 | 端点池完成切换和健康记录后再处理错误。读取失败和空目录分别提示“模型获取失败”和“未返回可用模型”，均返回 HTTP 422，身份未变更。保留已有 `ResourceIdentityError`，普通异常不回显上游正文或凭据 |
| `POST /api/account-tokens/:id/reassign` 读取目标令牌清单失败 | HTTP 422，原令牌保持不变，不写身份操作记录 |
| HTTP 401 模型不支持、计费错误 | 不认定整个账户令牌过期 |
| HTTP 400 invalid_argument/input token limit | 不认定令牌过期 |
| 明确 invalid access token 或 token expired | 认定凭据失效，即使外层类型是 invalid_request_error |
| 过期连接只改名称或备注，或过期 API Key 仅请求启用 | 保持 `expired` |
| 更新 API Key 或 Session 时明确要求 `disabled` | 保存为停用，不发现模型 |
| 过期连接的新 Session 验证失败 / 新 API Key 模型发现失败 | 前者保留原凭据，后者保留新 Key；均保持 `expired` |
| New-Api-User 不匹配或签到缺少 Cookie | 提示配置/会话上下文问题，不直接认定 Token 过期 |
| New API 已签到或明确回复重复签到 | 成功，奖励为 `0`，不按余额差额推断 |
| New API 绑定身份不符或状态字段冲突 | 不提交，保留人工验证、接口不支持和凭据失效的独立分类 |
| New API 站点级访问令牌签到被拒 | 明确过期或已失效时标为 `expired`，普通 403、请求编号 401 与 `ACCESS_TOKEN_SCOPE_DENIED` 不使连接过期。只记录固定提示，不回显上游正文 |
| 提交已收到 HTTP 401 响应头但正文中断 | 保留 401，不回读状态。有状态接口返回 `rejected`，旧面板按既有规则换用凭据 |
| 本地禁用 Key、上游启用 | 同步后保持本地禁用 |
| 无下游会话 ID | 不建立粘性绑定 |

## 5. 正常、基本与异常案例

- 正常：连接填写代理后，验证与创建共用该代理；验证响应返回 ID 5566，用户名 alice_999 不改变保存结果。
- 基本：省略 proxyUrl，沿用原有站点代理；新建令牌可以使用默认名称。
- 异常：请求中的 token limit 与 invalid_argument 不能被单词拼接规则误认成失效凭据。
- 桌面：Resources 没有 package.json，后端仍显示 Electron 传入的 1.4.0。

## 6. 必需测试

- `accounts.proxyUrl.test.ts`：代理实际 dispatcher URL、验证/登录/创建/后台初始化/诊断、空值继承与非法值拒绝。
- `newApi.test.ts`、`accounts.rebind-session.test.ts`：认证 ID 从 adapter 到持久化。
- `platforms/newApiCheckin.test.ts`、`checkinService.autoRelogin.test.ts`、`manualCheckinReminderService.test.ts` 检查两种签到状态、旧协议、读写次数、凭据和 ID、奖励、人工验证与历史记录。
- `sessionRefresh.siteChange.test.ts`、`checkinService.detection.test.ts`、`checkinService.presets.test.ts` 覆盖续期冲突、签到状态回滚后的回执归属和奖励核验。
- `accounts.healthRefreshRuntimeState.test.ts`、`accountMutationWorkflow.test.ts` 和 `routes/api/officialBalance.test.ts` 覆盖健康检查绑定的连接、初始化提示和余额提醒的事务边界。
- `accounts.newApiAccessToken.test.ts`、`newApi.boundProfile.test.ts`、`checkinService.newApiAccessToken.test.ts` 覆盖验证次数、换绑、Key 和模型读取、单次提交与奖励落库。
- `accountCredentialUpdateService.test.ts`、`accounts.newApiAccessToken.test.ts` 验证单页 10 条可确认缺失、两页合计 101 条未命中仍保留原 Key。`accounts.apiSite.test.ts`、`accountTokens.upstream.test.ts` 核对 422、端点切换与原数据不变。
- `accountTokens.sync.test.ts`：完整与掩码匹配路径都保留本地开关，默认维护保留名称和分组。
- `alertRules.test.ts`：已知非鉴权错误反例与明确凭据错误正例。
- `sites.detection-failure.test.ts`：400、无入库、显式指定平台后成功。
- `tokens.route-update-rebuild.test.ts`：普通路由与来源群组的调用次数。
- `proxyChannelCoordinator.test.ts`、`sharedSurface.test.ts`：粘性 TTL、下游隔离、失效释放与正常路由资格检查。
- `protocolRouting.integration.test.ts` 通过管理接口切换策略，核对实际派发、请求字节、进行中的重试、粘性及多轮复用、缓存、能力计数、解释、模拟和通用快照。
- `headerUtils.test.ts`、`responses.codex-oauth.test.ts`：默认版本匹配 User-Agent，显式版本保留，第二轮仍为 store=false。
- `runtime.test.ts`、`updateCenterVersionService.test.ts`：打包工作目录下版本传递。

## 7. 错误与正确方式

错误：`status === 401` 立即永久禁用账户；同步直接写入上游 enabled；每次维护默认令牌写 name=default。

正确：先识别明确凭据和已知非鉴权错误；保留已有本地状态；默认字段只在新建记录时使用。
