# 🛠️ 管理 API

本文档说明如何直接调用 Metapi 管理后台的 `/api/*` 接口，用脚本完成站点与账号管理。

[返回文档首页](/)

---

## 适用范围

这组接口适合以下场景：

- 初始化新实例，批量导入站点和账号
- 用 Shell / Python / CI 脚本维护现有管理数据
- 在外部系统里接入 Metapi 后台能力，而不是手工点页面

> [!IMPORTANT]
> 本页介绍的是 **管理 API**，不是下游客户端调用的 `/v1/*` 代理接口。
> - 管理 API 使用 `AUTH_TOKEN`
> - 代理接口使用 `PROXY_TOKEN`

## 认证方式

所有受保护的管理接口都需要携带：

```http
Authorization: Bearer <AUTH_TOKEN>
```

其中：

- `AUTH_TOKEN` 就是你启动 Metapi 时配置的管理员令牌
- 如果你后来在「设置」里修改过管理员令牌，脚本里也要同步改成新值
- 管理端如果启用了 `ADMIN_IP_ALLOWLIST`，脚本调用方的来源 IP 也必须命中白名单

管理 API 不需要额外先调用“登录接口”；脚本直接带 `AUTH_TOKEN` 即可。

管理端每分钟最多允许 60 次错误令牌尝试。只有非空令牌与 `AUTH_TOKEN` 不符时才计数。代理端单独限流，每分钟 120 次，只统计未知令牌（`invalid`）；已知 key 被禁用、过期、费用或次数超额均不计数。两端缺失凭据、管理员 IP 白名单拒绝、成功鉴权和数据库异常都不计数，在途请求不占额度。

限流按单进程内的客户端 IPv4 地址或 IPv6 `/64` 前缀统计。反向代理部署需正确设置 `TRUSTED_PROXIES`。收到 `429` 时，检查脚本中的令牌，并按 `Retry-After` 响应头指定的秒数等待。详见[鉴权失败限流](./configuration.md#鉴权失败限流)。

推荐先准备两个环境变量：

```bash
export METAPI_ADMIN_BASE_URL="http://127.0.0.1:4000"
# 或者
# export METAPI_ADMIN_BASE_URL="https://your-domain.com"
export METAPI_AUTH_TOKEN="your-admin-token"
```

之后所有请求都可以复用：

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/sites" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}"
```

## 通用约定

使用 `application/json` 提交请求体。按操作检查 HTTP 状态码和回执字段。验证请求返回 `200` 时还要检查 `verified`，授权会话要检查 `status`。创建账号返回 `201` 表示已保存，初始化进度另看 `initialization.status`。删除授权连接成功返回 `204`，不要解析空响应体。

遇到 `400` 检查参数，`401` 或 `403` 核对管理员令牌和来源 IP，`409` 重新读取目标并核对身份。若写请求超时、断开或回执不完整，先核对实际状态。自动重发可能重复创建资源或触发上游操作。

## 迁移到 2.x

以下 21 项是脚本可用的管理操作。升级前请对照部署版本的 [OpenAPI 3.1 文件](https://github.com/cita-777/metapi/blob/main/src/server/contracts/generated/admin.openapi.json) 更新参数、状态码和响应解析。即使路径相同，回执也可能改变。移除旧的 `view=management` 参数。OAuth 会话改用发起授权时返回的 `sessionId`，站点探测流改用 POST 并等到 `complete` 事件。

设置、凭据轮换、备份、监控、更新和测试台等功能请使用管理界面。内部通信接口随版本变化。桌面健康检查、授权回调和下游代理继续使用各自的协议。

| 升级前 | 2.x | OpenAPI 操作名 | 状态码与回执 |
| --- | --- | --- | --- |
| `GET /api/sites` | `GET /api/sites` | `listSites` | 200 `totalBalanceUsd` |
| `GET /api/sites/{id}` | `GET /api/sites/{id}` | `getSite` | 200 `id` · 404 |
| `GET /api/sites/checkin-presets` | `GET /api/checkin-presets` | `listCheckinPresets` | 200 `automationMode` |
| `POST /api/sites/{id}/checkin-detect` | `POST /api/sites/{id}/checkin-detections` | `detectSiteCheckin` | 200 `state` |
| `POST /api/sites/detect` | `POST /api/site-detections` | `detectSite` | 200 `platform` · 400 |
| `POST /api/sites` | `POST /api/sites` | `createSite` | 201 `id` · 409 |
| `PUT /api/sites/{id}` | `PATCH /api/sites/{id}` | `patchSite` | 200 `status` · 409 |
| `POST /api/sites/{id}/probe-now` | `POST /api/sites/{id}/probes` | `probeSite` | 200 `details` |
| `GET /api/sites/{id}/probe-stream` | `POST /api/sites/{id}/probes/stream` | `streamSiteProbe` | 200 SSE `complete` / `error` |
| `GET /api/accounts` | `GET /api/accounts` | `listAccounts` | 200 `accounts`, `sites` |
| `POST /api/accounts/verify-token` | `POST /api/account-verifications` | `verifyAccount` | 200 `verified` |
| `POST /api/accounts` | `POST /api/accounts` | `createAccount` | 201 `accountId` · 409 |
| `POST /api/accounts/{id}/rebind-session` | `PUT /api/accounts/{id}/session` | `replaceAccountSession` | 200 `identityRevision` · 409 |
| `GET /api/oauth/providers` | `GET /api/oauth/providers` | `listOAuthProviders` | 200 `providers` |
| `POST /api/oauth/providers/{provider}/start` | `POST /api/oauth/providers/{provider}/sessions` | `startOAuthSession` | 201 `sessionId` |
| `GET /api/oauth/sessions/{state}` | `GET /api/oauth/sessions/{sessionId}` | `getOAuthSession` | 200 `status` · 404 |
| `POST /api/oauth/sessions/{state}/manual-callback` | `POST /api/oauth/sessions/{sessionId}/callbacks` | `submitOAuthCallback` | 200 `status` · 409 |
| `GET /api/oauth/connections` | `GET /api/oauth/connections` | `listOAuthConnections` | 200 `items`, `total` |
| `POST /api/oauth/connections/{accountId}/rebind` | `POST /api/oauth/connections/{accountId}/sessions` | `startOAuthRebind` | 201 `sessionId` · 409 |
| `DELETE /api/oauth/connections/{accountId}` | `DELETE /api/oauth/connections/{accountId}` | `deleteOAuthConnection` | 204 · 409 |
| `GET /api/checkin/logs` | `GET /api/checkin/logs` | `listCheckinLogs` | 200 `items` |

## 常用脚本流程

下面的 Node.js 26 示例会探测并创建一个新的 New API 站点，验证上游 API Key，再保存一个**停用**的账号。确认目标是可信站点，准备好上面的两个管理员环境变量，再通过环境变量提供站点地址 `METAPI_SITE_URL` 和对应的 `METAPI_UPSTREAM_KEY`。脚本会联系上游。遇到错误后请先核对站点和账号列表，不要直接重跑。完成后在管理界面检查初始化结果，按需启用。

使用官方预设时，按[预设创建说明](#_4-使用官方预设创建站点)传递 `initializationPresetId`。订阅授权请使用 [OAuth 接口](#oauth-接口)。

```bash
node --input-type=module <<'JS'
const {
  METAPI_ADMIN_BASE_URL: base, METAPI_AUTH_TOKEN: token,
  METAPI_SITE_URL: url, METAPI_UPSTREAM_KEY: accessToken,
} = process.env
if (![base, token, url, accessToken].every(value => value?.trim())) {
  throw new Error('Set all four environment variables first')
}

async function post(path, body, expected) {
  const response = await fetch(base.replace(/\/$/, '') + path, {
    method: 'POST', redirect: 'error', signal: AbortSignal.timeout(30000),
    headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  if (response.status !== expected) throw new Error(path + ' HTTP ' + response.status)
  return response.json().catch(() => { throw new Error(path + ' invalid receipt') })
}

const { platform } = await post('/api/site-detections', { url }, 200)
if (platform !== 'new-api') throw new Error('Check the site platform')
const { id: siteId } = await post('/api/sites', { name: 'Relay', url, platform }, 201)
if (!Number.isSafeInteger(siteId) || siteId < 1) throw new Error('Check the saved site')

const credentials = { siteId, credentialMode: 'apikey', accessToken }
const check = await post('/api/account-verifications', credentials, 200)
if (check.verified !== true || check.credentialMode !== 'apikey') {
  throw new Error('Check the credential and site')
}
const account = await post('/api/accounts', { ...credentials, status: 'disabled' }, 201)
if (!Number.isSafeInteger(account.accountId) || account.accountId < 1 ||
    account.status !== 'disabled' || !['queued', 'skipped', 'completed', 'failed'].includes(account.initialization?.status)) {
  throw new Error('Check the saved account')
}
console.log({ siteId, accountId: account.accountId, initialization: account.initialization.status })
JS
```

## 站点接口

下列九项站点操作都使用管理鉴权头。示例里的 `7` 代表站点 ID。成功后按对应的状态码与回执读取结果。请求错误通常返回 `{ "code": "...", "message": "..." }`，鉴权和限流错误返回 `{ "error": "..." }`。创建或探测遇到超时、断开或无法解析的回执时，请先核对站点和禁用模型，切勿自动重发。

### 1. 获取站点列表

`GET /api/sites` 返回站点数组，`GET /api/sites/{id}` 返回单个站点。成功为 `200`，找不到站点为 `404`。删除以前的 `?view=management` 参数，旧参数会返回 `400`。

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/sites" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}"

curl -sS "${METAPI_ADMIN_BASE_URL}/api/sites/7" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}"
```

两种响应都包含 `connectionModes`、`oauthProvider`、`oauthAccountCount`、`checkinPreset`、`checkinDetection` 和 `apiEndpoints`。用 `totalBalanceUsd` 替换 `totalBalance`，只汇总有余额读数的连接，没有读数时为 `null`。订阅摘要 `subscriptionSummary` 内的金额也以美元计。代理与自定义请求头只显示 `hasProxy`、`hasCustomHeaders`。

### 签到预设

将原来的 `/api/sites/checkin-presets` 改为 `GET /api/checkin-presets`。返回的数组列出 `id`、`label`、`platform`、`automationMode` 和 `rewardKind`。自动化方式可以是自动、按条件执行或仅识别（`recognize_only`）。仅识别时需要手动签到。

将原来的 `checkin-detect` 改为 `POST /api/sites/{id}/checkin-detections`，无需正文。它使用可用的活动会话，只向上游读取状态，不提交签到，也不改变所选预设。`200` 返回检测结果，缺少会话时可见 `state: "needs_login"`。可从站点的 `checkinDetection` 回读结果。站点停用或平台不支持时返回 `422`。

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/checkin-presets" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}"

curl -sS -X POST "${METAPI_ADMIN_BASE_URL}/api/sites/7/checkin-detections" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}"
```

### 2. 自动识别站点类型

将原来的 `/api/sites/detect` 改为 `POST /api/site-detections`。成功返回 `200` 和 `url`、`platform`，匹配官方预设时还会返回 `initializationPresetId`。无法识别时返回 `400 PLATFORM_UNDETECTED`，可手动指定平台。识别不会创建站点。

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/site-detections" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"url":"https://coding.dashscope.aliyuncs.com/v1"}'
```

### 3. 创建站点

`POST /api/sites` 必填 `name` 与 `url`。省略 `platform` 时自动识别。站点地址须使用 HTTP 或 HTTPS，不能包含凭据、查询参数或片段。创建时移除旧的 `status` 字段。需要停用时，在创建后单独修改。

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/sites" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"name":"Relay","url":"https://relay.example.test","platform":"new-api","apiEndpoints":[{"url":"https://backup.example.test","enabled":true,"sortOrder":0}]}'
```

创建成功返回 `201`。用回执中的 `id` 读取站点或创建连接。遇到 `409` 时，按[站点创建冲突](#站点创建冲突)核对已有站点，不要自动重发创建请求。

```json
{"id":7,"initializationPresetId":null,"checkinPreset":"auto"}
```

创建和普通修改共用以下可选设置。

- `apiEndpoints` 只用于 API 请求。签到使用主地址及其路径前缀。`checkinPreset` 可设为 `auto`（默认）、`none` 或平台支持的预设 ID。
- 手动签到地址 `externalCheckinUrl` 只接受 HTTP(S) 页面，不能含用户信息或凭据。主机名、路径和参数值都会检查是否含有凭据特征。不合规的旧链接读为 `null`。修改其他设置时请省略此字段，传 `null` 会清空原值。
  - 片段可省略。非空片段只支持以 `#/` 或 `#!/` 开头的路由，如 `#/user?tab=checkin`。页面和片段的路径经百分号解码后都必须以单个 `/` 开头，只能含 Unicode 字母、数字和 `.`、`_`、`~`、`-`、`/`。
  - 两个 `/` 之间的完整路径段不能是 `auth`、`authorization`、`token`、`key`、`session`、`password`、`secret` 或 `code`，不区分大小写。因此即使没有查询参数或凭据，`/auth/checkin` 也会被拒绝。
  - 同样受限的还有 `token` 前加 `access`、`auth`、`refresh`、`id` 或 `session`，以及 `key` 前加 `api` 的写法。前缀可与后面的词连写或用 `-`、`_` 分隔。`-token` 和 `_token` 也受限。
  - 页面和片段路由的查询参数名只允许 `action`、`from`、`lang`、`locale`、`mode`、`page`、`section`、`tab`、`type`、`view`，不区分大小写。解码后的值为 1–64 个 Unicode 字母、数字、`-` 或 `_`。
- `customHeaders` 使用键和值均为字符串的 JSON 对象。旧脚本需去掉外层字符串编码。`proxyUrl` 支持 HTTP(S) 或 SOCKS 代理。传 `null` 可清空对应配置。凭据只放在请求体的专用字段内。
- `useSystemProxy` 控制系统代理，`preserveOriginalContent` 控制[同协议时保留原始内容](./upstream-integration.md#同协议时保留原始内容)。`isPinned`、`sortOrder`、`globalWeight` 和 `maxConcurrency` 分别设置置顶、显示顺序、权重与最大并发。

### 4. 使用官方预设创建站点

将识别结果中的 `initializationPresetId` 随创建请求提交。回执返回生效的预设 ID。

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/sites" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"name":"Aliyun CodingPlan","url":"https://coding.dashscope.aliyuncs.com/v1","platform":"openai","initializationPresetId":"codingplan-openai"}'
```

### 5. 编辑站点或恢复授权站点

将原来的 `PUT` 改为 `PATCH /api/sites/{id}`，把 `scope` 移入 JSON 正文。普通修改用 `ordinary`，只传需要改的字段。修改站点的 `status` 不会改动连接开关。带订阅账号的共享站点会拒绝普通整站写入（`409`）。成功返回 `200` 和 `{"id":7,"status":"active"}`。

```bash
curl -sS -X PATCH "${METAPI_ADMIN_BASE_URL}/api/sites/7" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"scope":"ordinary","name":"Relay A"}'
```

恢复内置授权站点时，只能发送下面这两个字段。服务端核对提供方平台与地址，只启用站点，保留用户停用的账号。

```bash
curl -sS -X PATCH "${METAPI_ADMIN_BASE_URL}/api/sites/8" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"scope":"oauth","status":"active"}'
```

### 6. 探测站点模型

将 `probe-now` 改为 `POST /api/sites/{id}/probes`。在正文中指定站点范围 `siteScope`（普通编辑用 `ordinary`，允许共享站点时用 `all`）和模型范围 `scope`（`single` 或 `all`）。可指定 `accountId`、单项的 `modelName` 和 `latencyThresholdMs`。全量探测不能同时指定模型名。探测会向上游发送请求，可能产生费用并禁用模型。

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/sites/7/probes" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"siteScope":"ordinary","scope":"single","modelName":"model-a","latencyThresholdMs":3000}'
```

成功返回 `200`。逐项状态为 `supported`、`unsupported`、`inconclusive` 或 `skipped`。汇总中的 `unsupported` 统计不支持或结果不确定而被禁用的模型。

```json
{"scope":"single","probed":1,"unsupported":0,"details":[{"modelName":"model-a","status":"supported","latencyMs":210,"reason":"探测成功"}]}
```

### 7. 接收实时探测结果

需要进度时，改用 `POST /api/sites/{id}/probes/stream` 发起一次探测。移除旧的 `GET probe-stream` 和 URL 查询参数。两种探测方式二选一，重复调用会重复探测。开流前先检查 HTTP 状态，参数错误 `400`、未认证 `401`、站点不存在 `404`、共享冲突 `409`、无法执行 `422` 都返回普通 JSON。

```bash
curl -sS -N "${METAPI_ADMIN_BASE_URL}/api/sites/7/probes/stream" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}" \
  -H "Accept: text/event-stream" \
  -H "Content-Type: application/json" \
  -d '{"siteScope":"ordinary","scope":"single","modelName":"model-a","latencyThresholdMs":3000}'
```

`200 text/event-stream` 按空行分帧，每帧的 `event` 与 JSON 的 `type` 相同。以下是一次成功探测。

```text
event: start
data: {"type":"start","scope":"single","modelsCount":1,"modelsToProbe":["model-a"]}

event: model
data: {"type":"model","modelName":"model-a","status":"supported","latencyMs":210,"reason":"探测成功"}

event: complete
data: {"type":"complete","result":{"scope":"single","probed":1,"unsupported":0,"details":[{"modelName":"model-a","status":"supported","latencyMs":210,"reason":"探测成功"}]}}

```

`start` 列出目标，`model` 报告每个结果，顺序可能不同。禁用成功时还会收到 `action`，如 `{"type":"action","modelName":"model-a","action":"disabled"}`。只有 `complete` 含最终汇总。`error`（如 `{"type":"error","code":"SITE_CONFLICT","message":"站点已变更"}`）表示失败。断流、缺帧或没有终态时，先刷新站点并核对禁用模型，禁止自动重连或重发。

## 账号接口

以下示例中的站点 ID 为 `7`，请替换成你已核对的站点编号。

### 1. 获取账号列表

`GET /api/accounts`

响应包含生成时间 `generatedAt`、账号 `accounts` 和站点 `sites`。用 `includeOauth=false` 排除授权账号，关联站点仍保留。需要最新快照时传 `refresh=true`。金额以美元计，未知余额为 `null`。记录目标的 `id`、`identityRevision` 和 `status`，供换绑时核对。

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/accounts?refresh=true&includeOauth=false" -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}"
```

### 2. 验证凭证

`POST /api/account-verifications`

指定 `credentialMode` 为 `apikey`、`session` 或 `auto`。HTTP 200 时先看 `verified`，成功后读取识别出的 `credentialMode`，失败时按 `reason` 处理。凭据只放在请求体，不会返回派生的 Key。

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/account-verifications" -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}" -H 'Content-Type: application/json' -d '{"siteId":7,"credentialMode":"apikey","accessToken":"example-api-key"}'
```

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/account-verifications" -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}" -H 'Content-Type: application/json' -d '{"siteId":7,"credentialMode":"session","accessToken":"example-session","platformUserId":42}'
```

### 3. 保存账号

`POST /api/accounts`

每次提交一个账号。HTTP 201 和有效的 `accountId` 表示账号已经保存。用列表按 ID 核对，不要因初始化失败、断线或响应不完整而重复创建。OpenRouter 自动建模型 Key 还需要 `autoCreateModelKey: true` 和本次操作唯一的 UUID `creationId`。

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/accounts" -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}" -H 'Content-Type: application/json' -d '{"siteId":7,"credentialMode":"apikey","accessToken":"example-api-key"}'
```

```json
{"accountId":7,"identityRevision":1,"status":"active","initialization":{"status":"queued","taskId":"example","reused":false}}
```

`initialization.status` 表示后续工作进度。`queued` 已排队，`skipped` 跳过，`completed` 已完成，`failed` 时看 `failedSteps`。例如 `schedule` 表示任务未启动，`models` 表示未读到模型。可用 `GET /api/accounts?refresh=true` 检查健康状态、模型数和余额。

### 4. 重新绑定 Session Token

`PUT /api/accounts/{id}/session`

先读取最新的身份代次，核对同一平台用户，并明确选择 `active` 或 `disabled`。停用的连接应保留 `disabled`。HTTP 200 返回账号 ID、新身份代次、状态和独立的初始化结果。遇到 409 时重新读取并核对身份后再操作。

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/accounts/7/session" -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}" -X PUT -H 'Content-Type: application/json' -d '{"expectedIdentityRevision":1,"status":"disabled","accessToken":"example-new-session","platformUserId":42}'
```

## OAuth 接口

七个操作都需要管理员鉴权。提供方回调页仅告知授权是否完成。授权链接和最终跳转地址含敏感材料，请避免写入日志和命令行历史。

| 操作 | 用法和结果 |
| --- | --- |
| `GET /api/oauth/providers` | 查看提供方是否可用、支持的能力和系统代理默认设置。 |
| `POST /api/oauth/providers/{provider}/sessions` | 发送 `{}`，也可指定 `projectId`、`proxyUrl`、`useSystemProxy` 或 `initialStatus`。HTTP 201 返回 `sessionId`、`authorizationUrl` 和 `instructions`。 |
| `GET /api/oauth/sessions/{sessionId}` | 授权完成或请求失联时查询。使用发起时返回的 UUID，提供方的 `state` 留在跳转地址中。 |
| `POST /api/oauth/sessions/{sessionId}/callbacks` | 自动回调无法到达服务器时，把浏览器最终跳转的完整地址放在 JSON 的 `callbackUrl` 字段。HTTP 200 返回当前状态，已完成会话不会二次交换授权码。 |
| `GET /api/oauth/connections` | 按 `siteId` 或 `accountId` 筛选后计数和分页。`limit` 搭配 `offset` 或 `beforeId`。分别查看账号 `accountStatus`、站点 `site.status` 和综合状态 `status`。 |
| `POST /api/oauth/connections/{accountId}/sessions` | 提交 `expectedIdentityRevision` 和可选代理设置。HTTP 201 对同一身份重新授权，原停用账号保持停用。省略 `proxyUrl` 沿用代理，传 `null` 清除。 |
| `DELETE /api/oauth/connections/{accountId}` | 核对连接后在 JSON 请求体提交 `expectedIdentityRevision`。成功返回 HTTP 204，无响应体。 |

HTTP 500 且 `code` 为 `OAUTH_DELETED_ROUTE_REBUILD_FAILED` 表示连接已删除，但路由重建失败。不要重发 `DELETE`。

1. 如果删掉的是某个来源模型的最后一个连接，合并路由可能还引用该来源。普通重建会保留这些引用。在「路由调度」逐一打开相关合并路由，核对「合并哪些路由」。
2. 只取消勾选确认不再需要的来源并保存。「0 条通道」也可能只是暂时不可用。若要移除唯一来源，先勾选替代路由，不能留空保存。没有合适的替代时先保留。只有确认不再需要整个合并路由时才删除它。
3. 在页首「更多操作」中点「刷新模型并重新生成」，完成后核对来源和通道。列表为空且仍有可用连接时，点「按现有连接生成」。

超时、断线或结果不明时，先用 `GET /api/oauth/connections?accountId={accountId}` 核对连接，不要直接重发 `DELETE`。只有确认 Metapi 在写入前限流（HTTP 429、正文为 `{"error":"请求过于频繁，请稍后再试"}`、`Retry-After` 为 1–60 的整数）时，才可等待指定秒数后沿用原 `expectedIdentityRevision` 重试。

先查提供方是否可用。以下示例选择 Codex，并让新连接初始停用。

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/oauth/providers" -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}"
curl -sS "${METAPI_ADMIN_BASE_URL}/api/oauth/providers/codex/sessions" -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}" -H 'Content-Type: application/json' -d '{"initialStatus":"disabled"}'
```

在浏览器打开返回的 `authorizationUrl`。把发起时收到的 `sessionId` 设为 `SESSION_ID`，再查询授权结果。

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/oauth/sessions/${SESSION_ID}" -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}"
```

仅当自动回调无法到达 Metapi 时，才手动回填一次。以下 HTTP 示例省略了相同的鉴权头。替换会话编号和完整跳转地址，请勿自行拼接授权码。

```http
POST /api/oauth/sessions/<sessionId>/callbacks HTTP/1.1
Content-Type: application/json

{"callbackUrl":"https://example.test/callback?code=example-code&state=example-state"}
```

重新授权或删除前，先查连接列表，核对提供方、账号主体和最新身份代次。以下两个写请求是独立示例，假设账号编号为 `42`，当前身份代次为 `3`。删除会移除连接。

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/oauth/connections?limit=20" -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}"
```

```http
POST /api/oauth/connections/42/sessions HTTP/1.1
Content-Type: application/json

{"expectedIdentityRevision":3}
```

```http
DELETE /api/oauth/connections/42 HTTP/1.1
Content-Type: application/json

{"expectedIdentityRevision":3}
```

即使返回 HTTP 200，也要读取 `status`。`pending` 表示仍在处理，`prepared` 需要在管理端确认身份变更，`success` 返回 `accountId`、`siteId` 和 `identityRevision`。`error` 时检查 `code`。遇到冲突或写入结果不明确，请先重新读取连接并核实，不自动重发写请求。

未知或过期会话返回 404。如果换新凭据后仍在回滚，短时间内只读查询可能返回 `pending`，或返回带 `recovery` 的 `error`。这不会延长授权。核对当前提供方、账号主体和身份代次后，若 `recovery.created` 为真，可在管理端检查保留的停用连接，按需启用并刷新模型。否则原有设置和模型已恢复。不要仅按编号启用连接。

## 签到日志

`GET /api/checkin/logs`（`listCheckinLogs`）只读历史。迁移时去掉 `view=query`，把原来的数组读取改为读取 `items`。每条记录直接提供字段，不再嵌套 `checkin_logs` 或返回完整账号和站点。脚本无法触发签到或修改排程。提交结果不明时，请先查历史核实。

以下示例查找站点 7 在指定日期的签到，包含保留的已解除关联记录。使用 `--data-urlencode` 可以保留时区偏移的加号。

```bash
curl -sS -G "${METAPI_ADMIN_BASE_URL}/api/checkin/logs" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}" \
  --data-urlencode 'siteId=7' --data-urlencode 'includeDetached=true' \
  --data-urlencode 'from=2026-01-01T00:00:00+08:00' \
  --data-urlencode 'to=2026-01-02T00:00:00+08:00' \
  --data-urlencode 'limit=1' --data-urlencode 'offset=0'
```

```json
{
  "items": [{
    "id": 17, "accountId": null, "accountName": "Example", "identityRevision": 1,
    "siteId": 7, "siteName": "Local", "status": "success", "message": "OK",
    "reward": "1.25", "rewardKind": "balance", "verificationState": "verified",
    "presetId": null, "presetLabel": null, "outcomeLabel": "OK",
    "balanceReward": 1.25, "createdAt": "2026-01-01 10:00:00", "canRetry": false
  }],
  "total": 2, "limit": 1, "offset": 0,
  "summary": { "success": 1, "skipped": 0, "failed": 1 },
  "retryTargets": [{ "logId": 16, "accountId": 5, "identityRevision": 2 }],
  "retryLimitReached": false
}
```

- `limit` 默认为 30，范围为 1 至 100。`offset` 从 0 开始。按时间从新到旧排列，同秒按记录 ID 降序。HTTP 200 的 `total` 和 `summary` 统计满足全部条件的记录，翻页不改变统计范围。
- 可按正整数 `siteId`、`accountId` 和 `status`（`all`、`success`、`skipped`、`failed`）筛选。`q` 最长 200 个字符，匹配签到时的账号名、站点名、消息和奖励。时间用带时区的 ISO 8601，包含 `from`，不包含 `to`。`createdAt` 使用 UTC。
- `includeDetached` 默认为 `false`，也接受 `true`、`1` 和 `0`。设为真时，仍保留的旧记录参与分页和统计，按快照显示名称。`accountId` 为空的记录只能查看，`canRetry` 为假。换绑前的记录也只能查看。
- `retryTargets` 列出同一范围内各连接最近一次签到失败且仍可重试的记录，忽略状态筛选和分页。每项包含日志 ID、账号 ID 和签到时的身份代次。上例的失败记录在下一页。管理端重试时会重新核对原记录和身份，失效项会跳过。清单按账号 ID 升序，最多 500 项。若 `retryLimitReached` 为真，请缩小范围。
- `presetId`、`presetLabel`、`rewardKind`（`balance`、`points`、`welfare`、`expiring`）和 `verificationState`（`verified`、`unverified`、`not_applicable`）可为空。`outcomeLabel` 说明结果。`reward` 保留奖励文本，统计到账美元只累加 `balanceReward`，积分等非余额奖励和未核实的金额不计入。
- 旧参数、重复字段、非法数字或无效时间范围返回 HTTP 400 和 `{"code":"BAD_REQUEST","message":"…"}`。缺少管理凭据返回 401，凭据或来源地址不允许返回 403，限流返回 429，这三种响应读取 `error`。

## 常见失败返回

### 站点创建冲突

如果规范化后的 `(platform, url)` 已存在，`POST /api/sites` 返回 `409`。将旧脚本中匹配 `error` 文本的逻辑改为检查 `code` 是否为 `DUPLICATE_SITE`。`message` 用于展示错误原因。

```json
{
  "code": "DUPLICATE_SITE",
  "message": "该平台和地址的站点已存在",
  "existingSiteId": 7
}
```

`existingSiteId` 是可选字段。有这个 ID 时，用 `GET /api/sites/{id}` 读取站点。没有时，用 `GET /api/sites` 查找。核对平台和地址一致后再添加连接。

### 账号验证失败

验证返回的 `reason` 或保存失败返回的 `code` 为 `needs-user-id` 时补充 `platformUserId`，为 `invalid-user-id` 时核对用户归属。遇到 `shield-blocked` 可改用站点签发的 API Key。验证请求遇到 429 时按 `Retry-After` 等待。

## 下一步

- [上游接入](./upstream-integration.md) — 查看不同站点类型应该怎么填 URL、凭证和 User ID
- [OAuth 管理](/oauth) — 查看浏览器授权、回调和重绑逻辑
- [配置说明](./configuration.md) — 查看 `AUTH_TOKEN`、`ADMIN_IP_ALLOWLIST`、系统代理等配置项
- [客户端接入](./client-integration.md) — 如果你要接的是 `/v1/*` 代理接口而不是后台管理接口，请看这里
