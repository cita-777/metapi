# 🛠️ Management API {#🛠️-管理-api}

This document explains how to call the Metapi admin backend’s `/api/*` endpoint directly and use scripts to manage sites and accounts.

[Back to documentation home](/)

---

## Scope {#适用范围}

These APIs are suitable for the following scenarios:

- Initializing a new instance and importing sites and accounts in bulk
- Maintaining existing admin data with Shell / Python / CI scripts
- Integrating Metapi admin capabilities into external systems instead of manually using the UI

> [!IMPORTANT]
> This page describes the **Management API**, not the downstream client-facing `/v1/*` proxy API.
> - The Management API uses `AUTH_TOKEN`
> - The proxy API uses `PROXY_TOKEN`

## Authentication {#认证方式}

All protected management endpoints require:

```http
Authorization: Bearer <AUTH_TOKEN>
```

Where:

- `AUTH_TOKEN` is the admin token configured when you start Metapi
- If you later change the admin token in “Settings”, update the value in your scripts as well
- If the admin interface has `ADMIN_IP_ALLOWLIST` enabled, the calling script’s source IP must also match the allowlist

The Management API does not require you to call a “login endpoint” first; scripts can send `AUTH_TOKEN` directly.

The admin interface allows up to 60 invalid-token attempts per minute. Only a non-empty token that does not match `AUTH_TOKEN` is counted. The proxy interface is rate-limited separately to 120 attempts per minute and counts only unknown tokens (`invalid`); known keys that are disabled, expired, or over their cost or request limits are not counted. Missing credentials on either interface, admin IP allowlist rejections, successful authentication, and database errors are not counted. In-flight requests do not use up the quota.

Rate limits are tracked per client IPv4 address or IPv6 `/64` prefix within a single process. For reverse-proxy deployments, set `TRUSTED_PROXIES` correctly. If you receive `429`, check the token in your script and wait for the number of seconds specified in the `Retry-After` response header. See [Rate Limiting for Authentication Failures](./configuration.md#鉴权失败限流).

We recommend preparing two environment variables first:

```bash
export METAPI_ADMIN_BASE_URL="http://127.0.0.1:4000"
# 或者
# export METAPI_ADMIN_BASE_URL="https://your-domain.com"
export METAPI_AUTH_TOKEN="your-admin-token"
```

After that, all requests can reuse:

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/sites" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}"
```

## General Conventions {#通用约定}

| Item | Description |
|------|------|
| Endpoint prefix | Management endpoints all use `/api/*` |
| Request body | Uses `application/json` by default |
| Authentication | `Authorization: Bearer <AUTH_TOKEN>` |
| Success criteria | Check the HTTP status code as well as `success` / `error` / `message` in the response body |
| Business failure response | Some endpoints may return `200`, while the response body contains `success: false` |
| Common error codes | `400` invalid parameters, `401/403` authentication failure, `409` resource conflict, `429` rate limit exceeded |

> [!TIP]
> For scripts, the safest approach is:
> 1. Check the HTTP status code first
> 2. Then check `success`, `error`, and `message` in the returned JSON
> 3. Do not rely only on `200` to determine whether a call succeeded

## Common Script Workflow {#常用脚本流程}

To add a new site and bind an account using a script, the usual sequence is:

1. `POST /api/sites/detect` automatically detects the platform
2. If an official preset matches, note the returned `initializationPresetId`
3. `POST /api/sites` creates the site
4. `POST /api/accounts/verify-token` validates the credentials
5. `POST /api/accounts` saves the account

If you’re automating provider authorization for Codex / Claude / Antigravity, see the **OAuth API** section later in this document instead of trying to use the regular account import flow.

Minimal workflow example:

```bash
# 1. 自动识别站点类型
curl -sS "${METAPI_ADMIN_BASE_URL}/api/sites/detect" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "url": "https://api.example.com"
  }'

# 2. 创建站点
curl -sS "${METAPI_ADMIN_BASE_URL}/api/sites" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "My New API",
    "url": "https://api.example.com",
    "platform": "new-api"
  }'

# 3. 验证 API Key 或 Session Token
curl -sS "${METAPI_ADMIN_BASE_URL}/api/accounts/verify-token" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "siteId": 1,
    "accessToken": "sk-or-session-token",
    "credentialMode": "apikey"
  }'

# 4. 保存账号
curl -sS "${METAPI_ADMIN_BASE_URL}/api/accounts" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "siteId": 1,
    "accessToken": "sk-or-session-token",
    "credentialMode": "apikey"
  }'
```

## Site Endpoints {#站点接口}

### 1. Get the Site List {#_1-获取站点列表}

`GET /api/sites`

Use `GET /api/sites?view=management` to retrieve regular connection method `connectionModes`, the matching authorization provider `oauthProvider`, and the number of subscribed accounts `oauthAccountCount`.

- When the regular site editor performs whole-site modifications, deletions, batch operations, or model disabling, pass the query parameter `scope=ordinary`. Whole-site operations are rejected if the same site has subscription accounts; batch requests return the failure reason for each item.
- When the regular editor probes models, use `POST /api/sites/:id/probe-now?scope=ordinary`. If the site has subscription accounts, the API returns `409`. In the request body, `scope` can also be set to `single` or `all` to specify the probe scope.
- For streaming probes, use `GET /api/sites/:id/probe-stream?siteScope=ordinary&scope=single`. `siteScope=ordinary` requires the server to check shared sites first. If a site has subscription accounts, the server returns `409` before opening the event stream. The probe scope `scope` accepts only `single` or `all`. Passing `scope=ordinary` by mistake returns `400`.
- To restore a built-in authorized site in “OAuth accounts”, use `PUT /api/sites/:id?view=management&scope=oauth`. The request body allows only `{"status":"active"}`. The server checks the site against the provider’s registered platform and address, restores only the site itself, and preserves the enabled or disabled state of each connection.

Returns all current sites. In addition to each site’s own fields, the response includes aggregated `totalBalance` and `subscriptionSummary`.

Example:

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/sites" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}"
```

Example response:

```json
[
  {
    "id": 1,
    "name": "My New API",
    "url": "https://api.example.com",
    "platform": "new-api",
    "checkinPreset": "auto",
    "status": "active",
    "useSystemProxy": false,
    "totalBalance": 42.5,
    "subscriptionSummary": null
  }
]
```

`GET /api/sites/:id` returns the configuration for a single site, including `checkinPreset` and `apiEndpoints`. Returns `404` if the site does not exist.

### Check-In Presets {#签到预设}

`GET /api/sites/checkin-presets` returns the current preset array. Each item contains `id`, `label`, `platform`, `automationMode`, and `rewardKind`. `recognize_only` means detection only; Metapi will not submit a check-in. When an active account requires manual action, the scheduled task sends at most one reminder per day.

When creating a site or updating one via `PUT /api/sites/:id`, you can set `checkinPreset` to `auto`, `none`, or a preset ID supported by the current platform. For example, you can choose `sub2api-qingxiang-streak` (Qingxiang AI) or `sub2api-chatflows-period` (ChatflowsAI, resets at 12:00 PM Beijing time). Refer to the list endpoint for the full catalog. `auto` is the default; on the first check-in, it only queries the status of known presets. `none` does not run preset check-ins. When using a preset, check-ins use the existing path prefix of the primary site URL, not `apiEndpoints`.

`POST /api/sites/:id/checkin-detect` runs a GET-only check using the site’s first available active session account. It does not perform a check-in or change the selected preset. The result is also available in the `checkinDetection` field of the individual site and list responses.

When updating, omitting `checkinPreset` preserves its existing value. When switching to an incompatible platform, explicitly select `auto`, `none`, or a preset supported by the new platform in the same request; otherwise, the API returns `400`.

### 2. Automatically Detect Site Type {#_2-自动识别站点类型}

`POST /api/sites/detect`

Use this endpoint to detect the platform type from a URL before actually creating a site. If the URL matches an official preset, the response also includes `initializationPresetId`.

Request body:

| Field | Type | Required | Description |
|------|------|------|------|
| `url` | `string` | Yes | Address of the site to detect. For a generic platform, usually pass the root address. To match an official preset, pass its complete corresponding address directly. |

Example:

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/sites/detect" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "url": "https://api.example.com"
  }'
```

Successful response:

```json
{
  "url": "https://api.example.com",
  "platform": "new-api"
}
```

When a preset matches, the response may look like:

```json
{
  "url": "https://coding.dashscope.aliyuncs.com/v1",
  "platform": "openai",
  "initializationPresetId": "codingplan-openai"
}
```

Failure response:

```json
{
  "error": "Could not detect platform"
}
```

### 3. Create a Site {#_3-创建站点}

`POST /api/sites`

Request body fields:

| Field | Type | Required | Description |
|------|------|------|------|
| `name` | `string` | Yes | Site name |
| `url` | `string` | Yes | Site address. For generic platforms, this is usually the root URL; for official presets, you can keep the full official path |
| `platform` | `string` | No | Platform type; if left blank, the server will try to detect it again |
| `initializationPresetId` | `string` | No | Official preset ID; used to preserve preset semantics, initialization recommendations, and subsequent redirects |
| `proxyUrl` | `string \| null` | No | Site-specific proxy address; supports `http(s)` / `socks` |
| `useSystemProxy` | `boolean` | No | Whether to use the global `SYSTEM_PROXY_URL` |
| `customHeaders` | `string \| null` | No | Custom request headers; note that this must be passed as a **JSON string** |
| `externalCheckinUrl` | `string \| null` | No | External check-in URL; must be `http(s)` |
| `checkinPreset` | `string` | No | `auto` (default), `none`, or a check-in preset ID matching the site platform |
| `status` | `string` | No | `active` or `disabled` |
| `isPinned` | `boolean` | No | Whether to pin to the top |
| `sortOrder` | `number` | No | Sort value, a non-negative integer |
| `globalWeight` | `number` | No | Site-wide weight; must be a positive number |
| `apiEndpoints` | `array` | No | Data-plane address pool used only for API requests; does not replace the primary site URL |

Example:

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/sites" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Proxy Site",
    "url": "https://proxy-site.example.com",
    "platform": "new-api",
    "proxyUrl": "socks5://127.0.0.1:1080",
    "useSystemProxy": true,
    "customHeaders": "{\"cf-access-client-id\":\"site-client-id\",\"x-site-scope\":\"internal\"}",
    "externalCheckinUrl": "https://checkin.example.com/welfare",
    "globalWeight": 1.5
  }'
```

Example of a successful response:

```json
{
  "id": 1,
  "name": "Proxy Site",
  "url": "https://proxy-site.example.com",
  "platform": "new-api",
  "proxyUrl": "socks5://127.0.0.1:1080",
  "useSystemProxy": true,
  "customHeaders": "{\"cf-access-client-id\":\"site-client-id\",\"x-site-scope\":\"internal\"}",
  "externalCheckinUrl": "https://checkin.example.com/welfare",
  "status": "active",
  "globalWeight": 1.5
}
```

Common failures:

- `409`: the same `(platform, url)` already exists
- `400`: invalid format for fields such as `proxyUrl`, `externalCheckinUrl`, `customHeaders`, and `globalWeight`

> [!TIP]
> `customHeaders` is a JSON string, not an object; its value must also be a string.

### 4. Create a Site Using an Official Preset {#_4-使用官方预设创建站点}

If you obtained `initializationPresetId` in the previous step, `detect`, we recommend explicitly including it when creating the site:

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/sites" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Aliyun CodingPlan",
    "url": "https://coding.dashscope.aliyuncs.com/v1",
    "platform": "openai",
    "initializationPresetId": "codingplan-openai"
  }'
```

This way, the response will also retain the preset information, making it easier for scripts to route subsequent actions based on preset type.

## Account Endpoints {#账号接口}

### 1. Get the Account List {#_1-获取账号列表}

`GET /api/accounts`

OAuth connections are included by default. Pass `includeOauth=false` to retrieve only regular accounts and API Key connections; the site list is unaffected. This parameter also applies to `view=management` and can be used together with `refresh=1`.

Returns an account snapshot object, not a bare array. The response includes:

- `generatedAt`: snapshot generation time
- `accounts`: accounts returned by this query, along with aggregated fields such as associated sites, credential modes, capabilities, today's spending, and runtime health status
- `sites`: snapshot of the site list commonly used by the frontend

Example:

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/accounts" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}"
```

Example response:

```json
{
  "generatedAt": "2026-04-09T06:00:00.000Z",
  "accounts": [
    {
      "id": 1,
      "siteId": 1,
      "username": "alice",
      "status": "active",
      "credentialMode": "apikey",
      "capabilities": {
        "canCheckin": false,
        "canRefreshBalance": false,
        "proxyOnly": true
      },
      "site": {
        "id": 1,
        "name": "My New API",
        "url": "https://api.example.com",
        "platform": "new-api"
      }
    }
  ],
  "sites": [
    {
      "id": 1,
      "name": "My New API",
      "url": "https://api.example.com",
      "platform": "new-api"
    }
  ]
}
```

### 2. Validate Credentials {#_2-验证凭证}

`POST /api/accounts/verify-token`

It is recommended to call this once before actually saving an account. This allows scripts to get more specific error information before storing it.

Request body fields:

| Field | Type | Required | Description |
|------|------|------|------|
| `siteId` | `number` | Yes | Target site ID |
| `accessToken` | `string` | Yes | Session Token / Session Cookie / API Key |
| `platformUserId` | `number` | No | Some `new-api` / `anyrouter` sites require this to be passed manually |
| `credentialMode` | `string` | No | `auto` / `session` / `apikey`; passing this explicitly in scripts is recommended |

#### Validate API Key {#验证-api-key}

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/accounts/verify-token" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "siteId": 1,
    "accessToken": "sk-fast-verify",
    "credentialMode": "apikey"
  }'
```

Successful response:

```json
{
  "success": true,
  "tokenType": "apikey",
  "modelCount": 2,
  "models": ["gpt-5-mini", "gpt-4o-mini"]
}
```

#### Validate Session Token {#验证-session-token}

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/accounts/verify-token" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "siteId": 1,
    "accessToken": "session=xxxx",
    "credentialMode": "session"
  }'
```

Successful response:

```json
{
  "success": true,
  "tokenType": "session",
  "userInfo": {
    "username": "alice"
  },
  "balance": 12.34,
  "apiToken": "sk-generated-by-upstream"
}
```

> [!TIP]
> For sites such as `new-api` / `anyrouter`, if `needsUserId: true` is returned, add `platformUserId` to the script and retry.

### 3. Save Account {#_3-保存账号}

`POST /api/accounts`

Request body fields:

| Field | Type | Required | Description |
|------|------|------|------|
| `siteId` | `number` | Yes | Target site ID |
| `accessToken` | `string` | Yes | Input credential; even in API Key mode, put it here first |
| `username` | `string` | No | Username; in Session mode, this can usually be identified automatically by the server |
| `apiToken` | `string` | No | API Key to save can be specified explicitly; if left blank, the server will infer it automatically |
| `platformUserId` | `number` | No | Platform user ID, commonly used by New API-based sites |
| `checkinEnabled` | `boolean` | No | Whether to enable check-in in Session mode |
| `credentialMode` | `string` | No | `auto` / `session` / `apikey` |
| `refreshToken` | `string` | No | A `sub2api` session can include a refresh token |
| `tokenExpiresAt` | `number \| string` | No | `sub2api` session expiration timestamp |
| `skipModelFetch` | `boolean` | No | Immediate model fetching can be skipped when set to `true` |

#### Save API Key Account {#保存-api-key-账号}

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/accounts" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "siteId": 1,
    "accessToken": "sk-proxy-only",
    "credentialMode": "apikey"
  }'
```

Successful response example:

```json
{
  "id": 1,
  "siteId": 1,
  "tokenType": "apikey",
  "credentialMode": "apikey",
  "capabilities": {
    "canCheckin": false,
    "canRefreshBalance": false,
    "proxyOnly": true
  },
  "modelCount": 1,
  "apiTokenFound": true,
  "queued": true,
  "jobId": "task_xxx",
  "message": "已添加为 API Key 账号，后台正在同步模型和路由信息。"
}
```

#### Save Session Account {#保存-session-账号}

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/accounts" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "siteId": 1,
    "accessToken": "session=xxxx",
    "credentialMode": "session",
    "platformUserId": 1001,
    "checkinEnabled": true
  }'
```

Common failures:

- `400` + `requiresVerification: true`: The credential has not yet passed validation; it is recommended to call `/api/accounts/verify-token` first
- `400`: `siteId` does not exist, the Token is empty, or the credential type does not match `credentialMode`

> [!TIP]
> For script-only import scenarios, always pass `credentialMode` explicitly; do not rely on inference from `auto`.

### 4. Rebind Session Token {#_4-重新绑定-session-token}

`POST /api/accounts/:id/rebind-session`

Used to write a new Session Token back to an account directly from a script after the account Session expires.

Request body fields:

| Field | Type | Required | Description |
|------|------|------|------|
| `accessToken` | `string` | Yes | New Session Token |
| `platformUserId` | `number` | No | Override or supplement the platform user ID |
| `status` | `string` | No | Only `disabled` is accepted. It keeps the connection disabled throughout rebinding. Omitting this field enables the connection on success. |
| `refreshToken` | `string` | No | `sub2api` can be attached to the session |
| `tokenExpiresAt` | `number \| string` | No | `sub2api` session expiration timestamp |

Example:

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/accounts/1/rebind-session" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "accessToken": "session=new-token",
    "platformUserId": 1001
  }'
```

Successful response example:

```json
{
  "success": true,
  "tokenType": "session",
  "credentialMode": "session",
  "apiTokenFound": true
}
```

## OAuth API {#oauth-接口}

If you want to automate provider authorization for providers such as Codex / Claude / Antigravity, use the following APIs.

### 1. Get available providers {#_1-获取可用-provider}

`GET /api/oauth/providers`

Example:

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/oauth/providers" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}"
```

Example response:

```json
{
  "providers": [
    {
      "provider": "codex",
      "label": "Codex",
      "platform": "codex",
      "enabled": true,
      "loginType": "oauth",
      "requiresProjectId": false,
      "supportsDirectAccountRouting": true,
      "supportsCloudValidation": true,
      "supportsNativeProxy": true
    }
  ]
}
```

### 2. Start OAuth authorization {#_2-启动-oauth-授权}

`POST /api/oauth/providers/:provider/start`

Request body fields:

| Field | Type | Required | Description |
|------|------|------|------|
| `proxyUrl` | `string \| null` | No | Explicit proxy for this OAuth flow; pass `null` to clear the inherited proxy |

Example:

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/oauth/providers/codex/start" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{}'
```

Successful response:

```json
{
  "provider": "codex",
  "state": "oauth-state-123",
  "authorizationUrl": "https://auth.example.com/authorize?...",
  "instructions": {
    "redirectUri": "http://localhost:1455/auth/callback",
    "callbackPort": 1455,
    "callbackPath": "/auth/callback",
    "manualCallbackDelayMs": 15000
  }
}
```

### 3. Check OAuth session status {#_3-查询-oauth-会话状态}

`GET /api/oauth/sessions/:state`

Example:

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/oauth/sessions/oauth-state-123" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}"
```

Typical statuses include:

- `pending`
- `success`
- `error`

### 4. Manually submit the callback URL {#_4-手动回填-callback-url}

`POST /api/oauth/sessions/:state/manual-callback`

If the browser has completed authorization but the callback did not automatically reach Metapi, you can manually submit the final callback URL.

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/oauth/sessions/oauth-state-123/manual-callback" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "callbackUrl": "http://localhost:1455/auth/callback?code=demo&state=oauth-state-123"
  }'
```

### 5. List existing OAuth connections {#_5-列出已有-oauth-连接}

`GET /api/oauth/connections`

You can use a positive integer `siteId` to filter by site before pagination. The returned total is the number of subscribed accounts on that site. You can still use `accountId` to locate a specific account.

`status` indicates the overall health of the connection. `accountStatus` and `site.status` indicate the status of the account and site, respectively. After restoring a site, accounts in the `disabled` state must still be enabled individually.

Example:

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/oauth/connections?limit=50&offset=0" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}"
```

### 6. Rebind or delete an OAuth connection {#_6-重绑或删除-oauth-连接}

| API | Purpose |
|------|------|
| `POST /api/oauth/connections/:accountId/rebind` | Reinitiate authorization for an existing OAuth account |
| `DELETE /api/oauth/connections/:accountId` | Delete an OAuth connection |

## Check-in Logs {#签到日志}

If an account is deleted after being moved to another site, check-in records retained by the original site may no longer be associated with an account. By default, `GET /api/checkin/logs?view=query` returns only records that are still associated with an account. Clients that support empty account IDs can add `includeDetached=1` so pagination and statistics include records that have been disassociated. For these records, `accountId` is `null`; the displayed name is taken from the snapshot at check-in time, and the record cannot be retried.

`GET /api/checkin/logs` supports `limit`, `offset`, and `accountId`. The original list, without `view=query`, paginates only records still associated with an account and site. Each result’s `checkin_logs` contains `presetId`, `rewardKind` (`balance`, `points`, `welfare`, or `expiring`), and `verificationState` (`verified`, `unverified`, or `not_applicable`). These are `null` when no corresponding record exists. Results also provide `presetLabel` and `outcomeLabel`. Unverified balance rewards are retained in the logs but are not counted as balance earnings.

## Common Error Responses {#常见失败返回}

### Site creation conflict {#站点创建冲突}

When the same `(platform, url)` already exists, the following is returned:

```json
{
  "error": "A new-api site with URL https://api.example.com already exists."
}
```

### Platform user ID required {#需要补平台用户-id}

Some `new-api` / `anyrouter` sites return:

```json
{
  "success": false,
  "needsUserId": true,
  "message": "This site requires a user ID. Please fill in your site user ID."
}
```

In this case, add `platformUserId` to `/api/accounts/verify-token` or `/api/accounts`.

### Platform User ID Mismatch {#平台用户-id-不匹配}

```json
{
  "success": false,
  "invalidUserId": true,
  "message": "The provided user ID does not match this token. Please check your site user ID."
}
```

### Blocked by the Protection Shield {#命中防护盾}

```json
{
  "success": false,
  "shieldBlocked": true,
  "message": "This site is shielded by anti-bot challenge. Create an API key on the target site and import that key."
}
```

This usually means the account password or Session flow was blocked by the protection page. The API Key mode is a better choice.

### Verification Too Frequent {#验证过于频繁}

`POST /api/accounts/verify-token` applies rate limits to the same source IP. Once the limit is exceeded, it returns:

```json
{
  "success": false,
  "message": "请求过于频繁，请稍后再试"
}
```

We recommend adding retries with backoff for this type of error.

## Next Steps {#下一步}

- [Upstream Integration](./upstream-integration.md) — See how to fill in the URL, credentials, and User ID for different site types
- [OAuth Management](/oauth) — See how browser authorization, callbacks, and rebinding work
- [Configuration](./configuration.md) — See configuration options such as `AUTH_TOKEN`, `ADMIN_IP_ALLOWLIST`, and system proxies
- [Client Integration](./client-integration.md) — If you need to connect to the `/v1/*` proxy API rather than the admin API, see this page
