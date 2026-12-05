# 🛠️ Admin API {#🛠️-管理-api}

**Note: The following content is intended for users with some technical experience; otherwise, please skip this page!!!**

This document explains how to directly call the Metapi admin backend's `/api/*` API to manage sites and accounts with scripts.

[Back to documentation maintenance page](./README.md)

[Back to documentation home](/)

---

## Scope {#适用范围}

These APIs are suitable for the following scenarios:

- Initializing a new instance and bulk importing sites and accounts
- Maintaining existing admin data with Shell / Python / CI scripts
- Integrating Metapi admin capabilities into external systems instead of manually clicking through pages

> [!IMPORTANT]
> This page describes the **Admin API**, not the `/v1/*` proxy API called by downstream clients.
> - The Admin API uses `AUTH_TOKEN`
> - The proxy API uses `PROXY_TOKEN`

## Authentication {#认证方式}

All protected Admin APIs require the following header:

```http
Authorization: Bearer <AUTH_TOKEN>
```

Where:

- `AUTH_TOKEN` is the admin token you configured when starting Metapi
- If you later changed the admin token in Settings, update the scripts to the new value as well
- If `ADMIN_IP_ALLOWLIST` is enabled on the admin side, the source IP of the script caller must also match the whitelist

The Admin API does not require calling a separate login endpoint first; scripts can include `AUTH_TOKEN` directly.

Recommended: first prepare two environment variables:

```bash
export METAPI_ADMIN_BASE_URL="http://127.0.0.1:4000"
# 或者
# export METAPI_ADMIN_BASE_URL="https://your-domain.com"
export METAPI_AUTH_TOKEN="your-admin-token"
```

After that, all requests can reuse them:

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/sites" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}"
```

## General Conventions {#通用约定}

| Item | Description |
|------|-------------|
| API prefix | Admin APIs are all under `/api/*` |
| Request body | `application/json` is used by default |
| Authentication | `Authorization: Bearer <AUTH_TOKEN>` |
| Success check | In addition to the HTTP status code, also check `success` / `error` / `message` in the response body |
| Business failure response | Some APIs return `200`, but the response body contains `success: false` |
| Common error codes | `400` parameter error, `401/403` authentication failure, `409` resource conflict, `429` rate limit triggered |

> [!TIP]
> For scripts, the safest approach is:
> 1. First check the HTTP status code
> 2. Then check `success`, `error`, and `message` in the returned JSON
> 3. Do not rely only on `200` to determine whether the call succeeded

## Common Script Workflow {#常用脚本流程}

To add a new site and bind an account via script, usually follow this order:

1. `POST /api/sites/detect` automatically identifies the platform
2. If an official preset matches, note the returned `initializationPresetId`
3. `POST /api/sites` creates the site
4. `POST /api/accounts/verify-token` verifies credentials
5. `POST /api/accounts` saves the account

If you want to automate provider authorization for Codex / Claude / Gemini CLI / Antigravity, see the **OAuth API** later in this document instead; do not force it through regular account import.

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

## Site APIs {#站点接口}

### 1. Get Site List {#_1-获取站点列表}

`GET /api/sites`

Returns all current sites. In addition to the site's own fields, the response also includes the aggregated `totalBalance` and `subscriptionSummary`.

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

`GET /api/sites/:id` returns the configuration of a single site, including `checkinPreset` and `apiEndpoints`; returns `404` when it does not exist.

### Check-in Presets {#签到预设}

`GET /api/sites/checkin-presets` returns the current preset array. Each item contains `id`, `label`, `platform`, `automationMode`, and `rewardKind`. `recognize_only` means detect only; Metapi will not submit a check-in. When an active account requires manual action, the scheduled task sends at most one reminder per day.

When creating or updating a site via `PUT /api/sites/:id`, you can set `checkinPreset` to `auto`, `none`, or a preset ID supported by the current platform. For example, you can choose `sub2api-qingxiang-streak` (Qingxiang AI) or `sub2api-chatflows-period` (ChatflowsAI, resets at 12:00 noon Beijing time); the complete catalog is subject to the list API. `auto` is the default value; on the first check-in, it only queries the status of known presets; `none` does not perform preset check-ins. When using a preset, check-in uses the original path prefix of the main site URL, not `apiEndpoints`.

`POST /api/sites/:id/checkin-detect` uses the site's first available active session account to run a GET-only detection; it does not perform check-in and does not change the selected preset. The result can also be read from the `checkinDetection` field in the single-site and list responses.

When updating, omitting `checkinPreset` keeps the original value; when switching to an incompatible platform, you must explicitly select `auto`, `none`, or a preset supported by the new platform in the same request; otherwise, `400` is returned.

### 2. Automatically Detect Site Type {#_2-自动识别站点类型}

`POST /api/sites/detect`

Used to detect the platform type based on the URL before actually creating a site; if an official preset matches, `initializationPresetId` is also returned.

Request body:

| Field | Type | Required | Description |
|------|------|------|------|
| `url` | `string` | Yes | Site URL to identify. For generic platforms, usually pass the root URL; if you want to match an official preset, pass the preset's full URL directly. |

Example:

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/sites/detect" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "url": "https://api.example.com"
  }'
```

Success response:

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
| `url` | `string` | Yes | Site URL. For generic platforms, usually use the root URL; for official presets, you can keep the full official path directly. |
| `platform` | `string` | No | Platform type; if left blank, the server will attempt automatic detection again. |
| `initializationPresetId` | `string` | No | Official preset ID; used to preserve preset semantics, initialization suggestions, and subsequent navigation. |
| `proxyUrl` | `string \| null` | No | Site-specific proxy URL; supports `http(s)` / `socks`. |
| `useSystemProxy` | `boolean` | No | Whether to use the global `SYSTEM_PROXY_URL`. |
| `customHeaders` | `string \| null` | No | Custom request headers; note that this is a **JSON string**. |
| `externalCheckinUrl` | `string \| null` | No | External check-in URL; must be `http(s)`. |
| `checkinPreset` | `string` | No | `auto` (default), `none`, or a check-in preset ID matching the site platform. |
| `status` | `string` | No | `active` or `disabled`. |
| `isPinned` | `boolean` | No | Whether to pin to top. |
| `sortOrder` | `number` | No | Sort value; a non-negative integer. |
| `globalWeight` | `number` | No | Site global weight; must be a positive number. |
| `apiEndpoints` | `array` | No | Data-plane address pool used only for API requests; does not replace the primary site URL. |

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

Success response example:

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
- `400`: fields such as `proxyUrl`, `externalCheckinUrl`, `customHeaders`, and `globalWeight` have invalid formats

> [!TIP]
> `customHeaders` is not an object but a JSON string; and the value must be a string.

### 4. Create a Site Using an Official Preset {#_4-使用官方预设创建站点}

If you obtained `initializationPresetId` in the previous step, `detect`, it is recommended to explicitly pass it back during creation:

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

This way, the preset information will also be retained in the response, making it easier for scripts to route follow-up handling by preset type.

## Account API {#账号接口}

### 1. Get Account List {#_1-获取账号列表}

`GET /api/accounts`

Returns an account snapshot object rather than a bare array. The response contains:

- `generatedAt`: snapshot generation time
- `accounts`: all current accounts, along with aggregated fields such as associated sites, credential mode, capability information, today's spending, and runtime health status
- `sites`: site list snapshot commonly used by the frontend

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

It is recommended to call this once before actually saving the account. This allows the script to obtain clearer error information before writing to the database.

Request body fields:

| Field | Type | Required | Description |
|------|------|------|------|
| `siteId` | `number` | Yes | Target site ID |
| `accessToken` | `string` | Yes | Session Token / Session Cookie / API Key |
| `platformUserId` | `number` | No | Some `new-api` / `anyrouter` sites require it to be passed manually |
| `credentialMode` | `string` | No | `auto` / `session` / `apikey`; it is recommended to pass it explicitly in scripts |

#### Verify API Key {#验证-api-key}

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

#### Verify Session Token {#验证-session-token}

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
> For sites such as `new-api` / `anyrouter`, if `needsUserId: true` is returned, add `platformUserId` in the script and retry.

### 3. Save Account {#_3-保存账号}

`POST /api/accounts`

Request body fields:

| Field | Type | Required | Description |
|------|------|------|------|
| `siteId` | `number` | Yes | Target site ID |
| `accessToken` | `string` | Yes | Input credential; even in API Key mode, put it here first |
| `username` | `string` | No | Username; in Session mode, it can usually be automatically identified by the server |
| `apiToken` | `string` | No | Can explicitly specify the API Key to save; if left blank, the server will automatically infer it |
| `platformUserId` | `number` | No | Platform user ID; commonly used by New API family sites |
| `checkinEnabled` | `boolean` | No | Whether to enable check-in in Session mode |
| `credentialMode` | `string` | No | `auto` / `session` / `apikey` |
| `refreshToken` | `string` | No | The `sub2api` session can include a refresh token |
| `tokenExpiresAt` | `number \| string` | No | `sub2api` session expiration timestamp |
| `skipModelFetch` | `boolean` | No | When set to `true`, immediate model fetching can be skipped |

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

- `400` + `requiresVerification: true`: The credential has not passed verification; it is recommended to call `/api/accounts/verify-token` first
- `400`: `siteId` does not exist, the Token is empty, or the credential type does not match `credentialMode`

> [!TIP]
> For pure script import scenarios, it is recommended to always pass `credentialMode` explicitly and not rely on `auto` inference.

### 4. Rebind Session Token {#_4-重新绑定-session-token}

`POST /api/accounts/:id/rebind-session`

Used after an account's Session expires, so the script can write the new Session Token directly back to the account.

Request body fields:

| Field | Type | Required | Description |
|------|------|------|------|
| `accessToken` | `string` | Yes | New Session Token |
| `platformUserId` | `number` | No | Override or supplement the platform user ID |
| `refreshToken` | `string` | No | Can be attached to `sub2api` sessions |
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

If you need to automate authorization for providers such as Codex / Claude / Gemini CLI / Antigravity, use the following set of endpoints.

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
| `projectId` | `string` | No | Optional project ID for certain providers, such as Gemini CLI |
| `proxyUrl` | `string \| null` | No | Explicit proxy to use for this OAuth flow; pass `null` to clear the inherited proxy |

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

### 3. Query OAuth session status {#_3-查询-oauth-会话状态}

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

### 4. Manually fill in the callback URL {#_4-手动回填-callback-url}

`POST /api/oauth/sessions/:state/manual-callback`

When the browser has completed authorization but the callback was not automatically sent to Metapi, you can manually submit the final callback URL.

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

Example:

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/oauth/connections?limit=50&offset=0" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}"
```

### 6. Rebind or delete OAuth connections {#_6-重绑或删除-oauth-连接}

| Endpoint | Purpose |
|------|------|
| `POST /api/oauth/connections/:accountId/rebind` | Start authorization again for an existing OAuth account |
| `DELETE /api/oauth/connections/:accountId` | Delete an OAuth connection |

## Check-in Logs {#签到日志}

`GET /api/checkin/logs` supports `limit`, `offset`, and `accountId`. The `checkin_logs` for each result contains `presetId`, `rewardKind` (`balance`, `points`, `welfare`, or `expiring`), and `verificationState` (`verified`, `unverified`, or `not_applicable`); when there is no corresponding record, it is `null`. The result also provides `presetLabel` and `outcomeLabel`. Unverified balance rewards remain in the log but are not counted toward balance earnings.

## Common Failure Responses {#常见失败返回}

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

In this case, add `platformUserId` in `/api/accounts/verify-token` or `/api/accounts`.

### Platform user ID mismatch {#平台用户-id-不匹配}

```json
{
  "success": false,
  "invalidUserId": true,
  "message": "The provided user ID does not match this token. Please check your site user ID."
}
```

### Protection shield triggered {#命中防护盾}

```json
{
  "success": false,
  "shieldBlocked": true,
  "message": "This site is shielded by anti-bot challenge. Create an API key on the target site and import that key."
}
```

This usually means the username/password or Session flow was blocked by a protection page, and switching to API Key mode is more appropriate.

### Too many verification attempts {#验证过于频繁}

`POST /api/accounts/verify-token` has a rate limit for the same source IP. After exceeding the limit, the following is returned:

```json
{
  "success": false,
  "message": "请求过于频繁，请稍后再试"
}
```

It is recommended that scripts use backoff and retry for these errors.

## Next Steps {#下一步}

- [Upstream Integration](./upstream-integration.md) — See how to fill in the URL, credentials, and User ID for different site types
- [OAuth Management](/oauth) — See the browser authorization, callback, and rebinding logic
- [Configuration](./configuration.md) — See configuration items such as `AUTH_TOKEN`, `ADMIN_IP_ALLOWLIST`, and the system proxy
- [Client Integration](./client-integration.md) — If you are connecting to the `/v1/*` proxy interface rather than the admin management interface, see here
