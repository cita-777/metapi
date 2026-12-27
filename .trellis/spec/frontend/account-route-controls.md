# 连接与路由筛选契约

## 1. 范围与触发条件

适用于站点/连接隐藏禁用项、连接创建代理字段、模型使用统计、协议选路和路由调用次数排序。1.x 与 V2g 的界面不同，未注明版本的契约两边都适用。

## 2. 签名

1.x（`src/web/pages`）：

- `EnabledOnlyToggle({ checked, onChange })` 与 `useStoredBoolean(storageKey)` 共同维护筛选。
- `AccountProxyField({ value, onChange })` 在 Session、API Key 和密码登录表单复用。

V2g（`src/web/v2g/src/pages`）：

- `connectionState(account)` 返回“可用”“异常”“凭据失效”“已停用”之一，供站点页筛选。
- `ConnectionEditor` 的“代理地址”在“高级设置”里，各种连接方式共用。
- `moveChannelToTier(channels, connId, tier)` 把通道移到某一档。

共用：

- 路由摘要包含可选 `requestCount`；缺失按 0 处理。
- `protocolRoutingMode` 和可选预览参数 `protocol` 分别使用 `tokenRouteContract` 的模式和协议列表，选项与提示复用 `domain/protocolRouting.ts`。
- 模型排行读取已有 `tokens` 与 `window`，复用 `formatCompactTokenMetric`。

## 3. 契约

### 1.x 筛选

“隐藏已禁用”仅排除 status=disabled；账户所属站点禁用也排除，过期但未禁用账户继续显示。开关分别存储在 `appLocalState.ts` 定义的站点/账户 key，恢复出厂设置清理这些 key。关闭开关可找回隐藏项。

开启筛选后移除被隐藏行的批量选择，但保留其他凭据分类中的正常选择。上下移动只交换当前可见的同一置顶分组成员，隐藏项保留排序槽位。

### V2g 站点与连接

`/sites` 只管理普通站点和普通连接。按 `connectionModes` 显示凭据方式，缺失时复用共享 `getSiteConnectionModes()`。订阅账号在 `/oauth` 独立管理，旧连接地址先用完整账号集判定归属。OAuth 入口不展示普通站点选择和账号密码。普通 API Key 模式不发起订阅授权。订阅站点旧链接转到 `/oauth?siteId=` 时，使用 `GET /api/oauth/connections?siteId=` 先按站点过滤再分页，确保目标在第 101 条时也能找到。

`ordinarySites()` 在视图层计算站点、连接数量、余额和筛选范围，纯授权宿主不占用普通列表。Claude 官方站点可同时承载两种连接，同一站点存在订阅时，普通页仍可管理单条普通连接。两代界面的站点编辑、删除、批量、禁用模型和 POST 探测使用查询参数 `scope=ordinary`，流式探测另用 `siteScope=ordinary`，保留 `scope=single|all` 的原意。界面和服务端均复核共享范围。模型、日志和路由页继续使用完整资源。

两代 OAuth 页从完整站点列表读取服务端已验证的 `oauthProvider`。已停用的宿主在没有账号或账号被筛选时仍提供恢复操作。恢复前说明共享影响并确认，使用 `scope=oauth` 仅启用站点，账号需要单独启用。

签到历史用 `includeDetached=1` 声明接受空账号 ID，按快照展示且不提供重试。今日状态用 `includeDetached=0` 在分页之前排除无关联记录，避免占用 500 条上限。无名记录先翻译占位再渲染，列表与详情均保留用户原名。原版站点自定义排序保留只读行和隐藏行的位置，按排序号、ID 核对交换结果。固定行之间没有可表示的顺序时不发部分更新。

站点和连接在 `/sites` 同一页。分段按站点筛选：全部、需要处理、没有连接、已停用；“筛选”里可按连接状态、连接方式和平台缩小范围，并按余额排序。按连接状态或方式筛选时，卡片里只留下符合的连接，没有符合连接的站点不显示。所属站点停用的连接算“已停用”，过期连接始终算“凭据失效”。

批量选择可以同时包含站点和单独的连接。被分段或筛选隐藏的记录不参与批量操作；只被搜索或翻页隐藏的仍然保留。部分失败时保留选择，并写明失败的是哪一个、为什么。

`/accounts` 的旧链接由 `legacyConnectionTarget` 转换：令牌分段到 `/tokens`，其余到 `/sites`。

### V2g 通道分档

通道按 `priority` 从小到大显示为 P0、P1……，数值不连续时也从 P0 连续编号；换档后重新编号，空档合并。拖动、方向键和档位菜单都能换档，保存路由后生效；触屏上用档位菜单。轮询策略不分档，合并路由的通道只能在来源路由里修改。

### 协议选路与模拟

1.x 的路由策略和 V2g 的路由与请求共用“沿用现状”“优先同协议”“仅同协议”三档。仅同协议时提示排除未知通道及新版模型详情的统计入口。失败后切换端点的开关独立保存，不能随选路模式改写。

1.x 展开路由后按所选协议读取批量解释，V2g 模拟时将协议与草稿一起发送。未指定时省略协议。展示后端返回的排除或后移原因，不能通过翻译后的文本判断通道资格。变更协议后清除旧预览，旧请求的迟到响应不得覆盖新结果。

### OpenRouter 新建模型 Key

两代界面的 OpenRouter 新建表单按目标记住创建 ID。添加连接以站点为目标，新建模型 Key 以连接为目标。切换输入方式或切走再切回时复用原 ID，关闭后重新打开才开始新操作。换绑和更换所属连接仍使用独立的 `operationKey`。

两代令牌页新建或粘贴模型 Key 时都发送首次选中连接的 `expectedIdentityRevision`，刷新列表不能替换这个代次。粘贴不发送创建 ID 或消费限额。

- 旧版连接页桌面和移动端都要求 `hasModelKey === false` 且 `isAccountSyncable(account)` 才显示“新建或粘贴”。即登录类连接处于 active，站点未禁用。V2g 的 `SiteCard` 在 `hasModelKey === false` 时提供该链接，令牌编辑器按 `hasSiteTokens` 排除 API Key 和 OAuth 连接。
- 令牌页新建成功但模型发现或路由重建失败时，服务端返回已保存的令牌 ID 和 `coverageRefresh` 失败项。旧版 `modelKeyRefreshWarning` 提示“模型 Key 已保存，模型或路由刷新未完成，请单独刷新模型”，关闭表单并刷新。V2g `useResourceAction` 显示“部分操作未完成”及 `commandWarnings` 中的具体提示，保留令牌 ID 和代次，后续保存走更新。仅在无警告时关闭抽屉。
- 新增连接自动创建 Key 后，若明确返回 `modelKeyRebuildWarning`，两代界面均提示“模型 Key 已保存，但路由重建失败。请刷新模型，不要重新创建 Key”。跳过发现时不报重建失败。旧版按 `jobId` 跟踪后台初始化，无法读取结果时提示稍后检查模型和路由，离开页面或切换登录身份时停止。V2g 保留已保存的连接并展示具体失败项。

### OpenRouter 已有 Key

两代令牌页的“管理上游 Key”只列出启用中、站点可用的 OpenRouter 管理连接。原版用 `CenteredModal`，V2g 用 `Editor`，共享 `OpenRouterKeys`、`api.manageOpenRouterKeys` 和[服务端契约](../backend/platform-integration.md#openrouter-已有-key)。进入时固定连接代次，切换连接丢弃原列表和粘贴值。按名称或掩码搜索，分页展示状态、美元金额、重置和到期时间。标明工作区范围和当前管理 Key，后者不提供修改操作。

金额空白或未变时禁止保存，0 与显式不限额分别提交 `{ limit: 0 }` 和 `{ limit: null }`。采用回执中的实际状态。删除上游只能单条发起，二次确认写明名称、不可恢复和其他程序失效。本地删除仍独立。列表读取不加入轮询。

- 结果不明及上游已完成但本地未同步都按 `refreshRequired: true` 限制写入，分别显示回执提示，成功读回后才恢复操作。客户端断线或回执无效也按结果不明处理。
- 关闭弹窗取消列表读取，已发出的写入继续执行。写入结束无论成败都通知父页面重读本地令牌，不能再更新已卸载的弹窗。
- 列表请求中断时，服务端可能已完成本地对账。两代父页面用 `useOpenRouterKeySync` 按站点、账号和代次记录列表取消、读取失败或写入失败。该连接首次成功读回（含重新打开）即使 `localChanged: false` 也通知父页面一次。已取消请求的迟到回执不处理，其他正常读取只在本地有变更时通知。
- 旧版令牌页用 `useAsyncResource` 统一加载令牌和连接，仅最新请求能更新数据、选中项和加载状态。被取代的读取返回空快照，待补全项按 ID 在最新列表中定位。

### 连接初始化与余额

V2g 通过 `waitForCommandTasks` 读取单个添加回执中的 `jobId`。旧版单个添加时，只有连接支持余额刷新或创建了模型 Key，才读取已排队的初始化任务。批量添加时，两代界面都通过该函数读取已创建项的 `jobId`。

批量初始化分别统计余额刷新失败和其他需要检查的连接数，合计最多列出三条名称和原因，优先列出余额刷新失败项。创建失败与初始化警告分别呈现，已保存的连接不重复提交。

V2g 关闭编辑器时停止读取任务，旧版关闭面板后继续读取。离开页面或切换会话时，两代界面都停止读取。停止读取不影响后台任务执行。

首次余额刷新成功后重新读取列表。1.x 的 `Accounts` 用 `useAsyncResource` 管理快照、加载状态和错误提示，忽略被后续请求取代的结果。读取旧版运行设置时，只有缺少 `balanceCnyPerUsd` 才使用共享默认汇率。局部保存设置不补写未编辑的汇率。

### 代理、用量与排序

代理字段在验证、创建和密码登录中发送相同的去空白值；留空省略，沿用站点/系统配置。改变站点、凭据、用户 ID 或代理后使已有验证失效，并忽略迟到响应。

1.x 的模型 Tokens 属于当前统计窗口，图表限制前 10 项，但用量排行包含全部模型并按每页 10 项显示，界面明确显示范围。路由使用次数默认降序，次数相同按名称排序。

## 4. 校验与错误矩阵

| 场景 | 结果 |
| --- | --- |
| 上游 Key 变更回执不明或本地未同步 | 只提交一次，刷新失败继续限制写入，成功读回后刷新本地令牌 |
| 浏览器存储不可用 | 当前页面筛选仍正常工作 |
| 旧后端缺少协议选路字段 | 显示“沿用现状”，仅在读取时补默认值，局部保存不得补写 |
| 协议选路保存失败 | 保留选择并提示错误，允许重试 |
| 已选行被筛选隐藏 | 从当前批量操作移除 |
| 验证期间修改代理 | 原响应不恢复成功状态 |
| 添加站点返回 error 或缺少有效 id | 错误提示，表单保留 |
| 创建站点返回有效 id | 1.x 成功提示与既有跳转；V2g 接着打开该站点的添加连接 |

## 5. 正常、基本与异常案例

- 正常：1.x 在 375px 筛选抽屉中开启隐藏，刷新后仍生效。
- 基本：缺少 requestCount 的历史响应按 0 排序。
- 异常：旧代理验证晚于新输入返回，不可据此允许保存。

## 6. 必需验证

1.x：`accounts.proxy-and-filter.test.tsx`、`sites.failure-and-filter.test.tsx` 覆盖请求字段、失败与迟到响应、持久化、批量选择。`tokenRoutes.snapshot-load.test.tsx` 验证次数排序；`listSorting.test.ts` 验证隐藏项排序；模型统计组件测试验证 Tokens 和范围。

V2g：`SitesPage.test.tsx` 覆盖筛选、批量选择和部分失败；`RoutesPage.test.tsx` 与 `routePresentation.test.ts` 覆盖次数排序和分档；`ConnectionEditor*.test.tsx` 覆盖凭据与状态；`app/routing.test.ts` 覆盖旧地址。

`accounts.openrouter.test.tsx` 和 `management/OpenRouter.test.tsx` 覆盖创建入口、部分失败、按需读取、管理 Key 保护、粘贴、限额、删除确认和结果不明后的刷新。

桌面与 375px 浅深色展开新控件，检查横向溢出和标签关联。

`settings.protocol-routing.test.tsx` 和 `SettingsPage.test.tsx` 验证旧设置、保存失败与回显。`tokenRoutes.protocol-routing.test.tsx` 和 `RoutesPage.test.tsx` 验证协议参数、通道原因及预览切换。

## 7. 错误与正确方式

错误：在隐藏之后仍用旧选择列表批量操作，或跨分类清空所有选择。

正确：只删除实际被筛选隐藏的已选 ID，以完整列表计算资格。
