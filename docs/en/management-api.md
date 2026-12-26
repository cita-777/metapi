# 🛠️ Management API {#🛠️-管理-api}

This document explains how to call the `/api/*` endpoints of the Metapi admin backend directly to manage sites and accounts using scripts.

[Back to Documentation Home](/)

---

## Use Cases {#适用范围}

These endpoints are suitable for the following scenarios:

- Initializing a new instance and importing sites and accounts in bulk
- Maintaining existing admin data using Shell / Python / CI scripts
- Integrating Metapi admin functionality into external systems without manually navigating the UI

> [!IMPORTANT]
> This page covers the **Management API**, not the `/v1/*` proxy endpoints used by downstream clients.
> - The Management API uses `AUTH_TOKEN`
> - The proxy endpoints use `PROXY_TOKEN`

## Authentication {#认证方式}

All protected management endpoints require the following:

```http
Authorization: Bearer <AUTH_TOKEN>
```

Where:

- `AUTH_TOKEN` is the admin token you configured when starting Metapi
- If you subsequently changed the admin token in Settings, you must also update your scripts to use the new value
- If `ADMIN_IP_ALLOWLIST` is enabled on the admin backend, the source IP address of the script making the request must also be on the allowlist

The Management API does not require a separate call to a login endpoint. Simply include `AUTH_TOKEN` in your script's requests.

The admin backend allows up to 60 invalid token attempts per minute. An attempt counts only when a nonempty token does not match `AUTH_TOKEN`. The proxy has a separate rate limit of 120 attempts per minute and counts only unknown tokens (`invalid`). Known keys that are disabled, expired, or over their spending or request limits do not count. Neither rate limit counts missing credentials, requests rejected by the admin IP allowlist, successful authentication, or database errors. In-flight requests do not consume the quota.

Rate limits are tracked per process by client IPv4 address or IPv6 `/64` prefix. If you deploy Metapi behind a reverse proxy, configure `TRUSTED_PROXIES` correctly. If you receive `429`, check the token in your script and wait for the number of seconds specified in the `Retry-After` response header. For details, see [Authentication Failure Rate Limits](./configuration.md#鉴权失败限流).

We recommend setting up two environment variables first:

```bash
export METAPI_ADMIN_BASE_URL="http://127.0.0.1:4000"
# 或者
# export METAPI_ADMIN_BASE_URL="https://your-domain.com"
export METAPI_AUTH_TOKEN="your-admin-token"
```

You can then reuse them in all subsequent requests:

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/sites" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}"
```

## General Conventions {#通用约定}

| Item | Description |
|------|------|
| Endpoint prefix | All management endpoints share the `/api/*` prefix |
| Request body | Defaults to `application/json` |
| Authentication | `Authorization: Bearer <AUTH_TOKEN>` |
| Determining success | Check both the HTTP status code and `success` / `error` / `message` in the response body |
| Application-level failures | Some endpoints return `200` with `success: false` in the response body |
| Common error codes | `400` Invalid parameters, `401/403` Authentication failed, `409` Resource conflict, `429` Rate limit exceeded |

> [!TIP]
> The most reliable approach for scripts is to:
> 1. Check the HTTP status code first
> 2. Then check `success`, `error`, and `message` in the JSON response
> 3. Avoid relying solely on `200` to determine whether the call succeeded

## Common Scripting Workflow {#常用脚本流程}

To add a new site and link an account using a script, typically follow these steps:

1. `POST /api/sites/detect` Automatically detect the platform
2. If the platform matches an official preset, note the returned `initializationPresetId`
3. `POST /api/sites` Create the site
4. `POST /api/accounts/verify-token` Verify the credentials
5. `POST /api/accounts` Save the account

If you're automating authorization for providers such as Codex / Claude / Antigravity, see the **OAuth Endpoints** section later in this document instead of using the standard account import workflow.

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

### 1. List Sites {#_1-获取站点列表}

`GET /api/sites`

Use `GET /api/sites?view=management` for the administrative projection. Each site includes the ordinary `connectionModes`, the matching `oauthProvider` when present, and `oauthAccountCount`. An ordinary site editor should send `scope=ordinary` for site changes, model exclusions, and probes. A shared site with subscription accounts rejects such site-wide changes, with per-site errors for batches.

Returns all current sites. In addition to each site's own fields, the response includes the aggregated values of `totalBalance` and `subscriptionSummary`.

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

`GET /api/sites/:id` returns the configuration for a single site, including `checkinPreset` and `apiEndpoints`. If the site does not exist, it returns `404`.

### Check-in Presets {#签到预设}

`GET /api/sites/checkin-presets` returns an array of current presets. Each entry contains `id`, `label`, `platform`, `automationMode`, and `rewardKind`. `recognize_only` indicates detection only, meaning Metapi will not submit a check-in. When an active account requires manual action, the scheduled task sends at most one reminder per day.

When creating a site or updating one via `PUT /api/sites/:id`, you can set `checkinPreset` to `auto`, `none`, or a preset ID supported by the current platform. For example, you can select `sub2api-qingxiang-streak` (Qingxiang AI) or `sub2api-chatflows-period` (ChatflowsAI, resets at noon Beijing time). See the list endpoint for the complete catalog. `auto` is the default and only queries the status of known presets on the first check-in. `none` skips preset-based check-ins. When a preset is selected, check-ins use the existing path prefix of the main site URL instead of `apiEndpoints`.

`POST /api/sites/:id/checkin-detect` runs a GET-only detection check using the site's first available account with an active session. It does not perform a check-in or change the selected preset. The results are also available in the `checkinDetection` field in both individual site and site list responses.

Omitting `checkinPreset` during an update preserves its existing value. When switching to an incompatible platform, you must explicitly select `auto`, `none`, or a preset supported by the new platform in the same request. Otherwise, the server returns `400`.

### 2. Automatically Detect the Site Type {#_2-自动识别站点类型}

`POST /api/sites/detect`

Detects the platform type from the URL before creating the site. If the URL matches an official preset, the response also includes `initializationPresetId`.

Request body:

| Field | Type | Required | Description |
|------|------|------|------|
| `url` | `string` | Yes | Site URL to identify. For general-purpose platforms, typically provide the root URL. To match an official preset, provide the full URL associated with that preset |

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

If a preset matches, the response might look like this:

```json
{
  "url": "https://coding.dashscope.aliyuncs.com/v1",
  "platform": "openai",
  "initializationPresetId": "codingplan-openai"
}
```

Error response:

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
| `url` | `string` | Yes | Site URL. For general-purpose platforms, typically use the root URL. For official presets, you can keep the full official path |
| `platform` | `string` | No | Platform type. If left blank, the server attempts automatic detection again |
| `initializationPresetId` | `string` | No | Official preset ID. Preserves preset-specific behavior, setup recommendations, and subsequent navigation |
| `proxyUrl` | `string \| null` | No | Site-specific proxy URL. Supports `http(s)` / `socks` |
| `useSystemProxy` | `boolean` | No | Whether to use the global `SYSTEM_PROXY_URL` |
| `customHeaders` | `string \| null` | No | Custom request headers. Pass this value as a **JSON string** |
| `externalCheckinUrl` | `string \| null` | No | External check-in URL. Must be `http(s)` |
| `checkinPreset` | `string` | No | `auto` (default), `none`, or a check-in preset ID compatible with the site's platform |
| `status` | `string` | No | `active` or `disabled` |
| `isPinned` | `boolean` | No | Whether to pin the site to the top |
| `sortOrder` | `number` | No | Sort order. Must be a non-negative integer |
| `globalWeight` | `number` | No | Global site weight. Must be a positive number |
| `apiEndpoints` | `array` | No | Data plane address pool used exclusively for API requests. Does not replace the main site URL |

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

Example success response:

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

Common errors:

- `409`: A site with the same `(platform, url)` already exists
- `400`: One or more fields, such as `proxyUrl`, `externalCheckinUrl`, `customHeaders`, or `globalWeight`, have an invalid format

> [!TIP]
> `customHeaders` is a JSON string, not an object, and each value must be a string.

### 4. Create a Site Using an Official Preset {#_4-使用官方预设创建站点}

If you already obtained `initializationPresetId` from `detect` in the previous step, we recommend explicitly including it in the site creation request:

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

This ensures that the response also includes the preset information, making it easier for scripts to route subsequent processing based on the preset type.

## Account API {#账号接口}

### 1. List Accounts {#_1-获取账号列表}

`GET /api/accounts`

OAuth connections are included by default. Pass `includeOauth=false` to retrieve only standard accounts and API Key connections. The site list is unaffected. This parameter also applies to `view=management` and can be used together with `refresh=1`.

Returns an account snapshot object rather than a bare array. The response includes:

- `generatedAt`: The time the snapshot was generated
- `accounts`: The accounts returned by the query, along with aggregated fields such as associated sites, credential modes, capabilities, today's spending, and operational health
- `sites`: A snapshot of the site list commonly used by the frontend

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

### 2. Verify Credentials {#_2-验证凭证}

`POST /api/accounts/verify-token`

We recommend calling this endpoint once before saving an account. This allows scripts to obtain more specific error messages before writing the account to the database.

Request body fields:

| Field | Type | Required | Description |
|------|------|------|------|
| `siteId` | `number` | Yes | Target site ID |
| `accessToken` | `string` | Yes | Session Token / Session Cookie / API Key |
| `platformUserId` | `number` | No | Must be supplied manually for some `new-api` / `anyrouter` sites |
| `credentialMode` | `string` | No | `auto` / `session` / `apikey`. We recommend setting this explicitly in scripts. |

#### Verify an API Key {#验证-api-key}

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

#### Verify a Session Token {#验证-session-token}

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
> For sites such as `new-api` / `anyrouter`, if the response contains `needsUserId: true`, add `platformUserId` to your script and retry.

### 3. Save an Account {#_3-保存账号}

`POST /api/accounts`

Request body fields:

| Field | Type | Required | Description |
|------|------|------|------|
| `siteId` | `number` | Yes | Target site ID |
| `accessToken` | `string` | Yes | Input credential. Supply it here first, even in API Key mode. |
| `username` | `string` | No | Username. In Session mode, the server can usually detect it automatically. |
| `apiToken` | `string` | No | Explicitly specifies the API Key to save. If left blank, the server infers it automatically. |
| `platformUserId` | `number` | No | Platform user ID, commonly used by New API–based sites |
| `checkinEnabled` | `boolean` | No | Whether to enable check-ins in Session mode |
| `credentialMode` | `string` | No | `auto` / `session` / `apikey` |
| `refreshToken` | `string` | No | Optional refresh token for `sub2api` sessions |
| `tokenExpiresAt` | `number \| string` | No | Expiration timestamp for `sub2api` sessions |
| `skipModelFetch` | `boolean` | No | Set to `true` to skip fetching models immediately |

#### Save an API Key Account {#保存-api-key-账号}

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

Example successful response:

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

#### Save a Session Account {#保存-session-账号}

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

Common errors:

- `400` + `requiresVerification: true`: The credentials have not yet been verified. We recommend calling `/api/accounts/verify-token` first.
- `400`: `siteId` does not exist, the token is empty, or the credential type does not match `credentialMode`.

> [!TIP]
> For script-only imports, always pass `credentialMode` explicitly instead of relying on `auto` for inference.

### 4. Rebind a Session Token {#_4-重新绑定-session-token}

`POST /api/accounts/:id/rebind-session`

After an account's session expires, scripts can use this endpoint to write a new Session Token directly to the account.

Request body fields:

| Field | Type | Required | Description |
|------|------|------|------|
| `accessToken` | `string` | Yes | New Session Token |
| `platformUserId` | `number` | No | Override or supply the platform user ID |
| `refreshToken` | `string` | No | Can be included with `sub2api` sessions |
| `tokenExpiresAt` | `number \| string` | No | Expiration timestamp for the `sub2api` session |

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

Example success response:

```json
{
  "success": true,
  "tokenType": "session",
  "credentialMode": "session",
  "apiTokenFound": true
}
```

## OAuth Endpoints {#oauth-接口}

Use the following endpoints to automate authorization for providers such as Codex / Claude / Antigravity.

### 1. Get Available Providers {#_1-获取可用-provider}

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

### 2. Start OAuth Authorization {#_2-启动-oauth-授权}

`POST /api/oauth/providers/:provider/start`

Request body fields:

| Field | Type | Required | Description |
|------|------|------|------|
| `proxyUrl` | `string \| null` | No | Explicit proxy for this OAuth flow. Pass `null` to clear the inherited proxy setting |

Example:

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/oauth/providers/codex/start" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{}'
```

Success response:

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

### 3. Check OAuth Session Status {#_3-查询-oauth-会话状态}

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

### 4. Manually Submit the Callback URL {#_4-手动回填-callback-url}

`POST /api/oauth/sessions/:state/manual-callback`

If authorization is complete in the browser but the callback has not reached Metapi automatically, you can manually submit the final callback URL.

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/oauth/sessions/oauth-state-123/manual-callback" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "callbackUrl": "http://localhost:1455/auth/callback?code=demo&state=oauth-state-123"
  }'
```

### 5. List Existing OAuth Connections {#_5-列出已有-oauth-连接}

`GET /api/oauth/connections`

Pass a positive `siteId` to filter by site before pagination. The response total counts subscriptions for that site. `accountId` can still target one specific account.

Example:

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/oauth/connections?limit=50&offset=0" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}"
```

### 6. Rebind or Delete an OAuth Connection {#_6-重绑或删除-oauth-连接}

| Endpoint | Purpose |
|------|------|
| `POST /api/oauth/connections/:accountId/rebind` | Restart authorization for an existing OAuth account |
| `DELETE /api/oauth/connections/:accountId` | Delete an OAuth connection |

## Check-in Logs {#签到日志}

A record retained from an earlier site after its account moved may have a null `accountId`. In the query view, use the stored display names. Such records cannot be retried.

`GET /api/checkin/logs` supports `limit`, `offset`, and `accountId`. Each result's `checkin_logs` contains `presetId`, `rewardKind` (`balance`, `points`, `welfare`, or `expiring`), and `verificationState` (`verified`, `unverified`, or `not_applicable`). If no corresponding record exists, the value is `null`. Each result also includes `presetLabel` and `outcomeLabel`. Unverified balance rewards remain in the logs but are excluded from balance gains.

## Common Error Responses {#常见失败返回}

### Site Creation Conflict {#站点创建冲突}

If the same `(platform, url)` already exists, the endpoint returns:

```json
{
  "error": "A new-api site with URL https://api.example.com already exists."
}
```

### Platform User ID Required {#需要补平台用户-id}

Some `new-api` / `anyrouter` sites return:

```json
{
  "success": false,
  "needsUserId": true,
  "message": "This site requires a user ID. Please fill in your site user ID."
}
```

In this case, provide `platformUserId` in `/api/accounts/verify-token` or `/api/accounts`.

### Platform User ID Mismatch {#平台用户-id-不匹配}

```json
{
  "success": false,
  "invalidUserId": true,
  "message": "The provided user ID does not match this token. Please check your site user ID."
}
```

### Protection Shield Triggered {#命中防护盾}

```json
{
  "success": false,
  "shieldBlocked": true,
  "message": "This site is shielded by anti-bot challenge. Create an API key on the target site and import that key."
}
```

This usually means a protection page has blocked the username/password or Session authentication flow. Switching to API Key mode is recommended.

### Too Many Verification Attempts {#验证过于频繁}

`POST /api/accounts/verify-token` enforces a rate limit per source IP address. Exceeding the limit returns the following response:

```json
{
  "success": false,
  "message": "请求过于频繁，请稍后再试"
}
```

Scripts should retry with backoff when encountering this type of error.

## Next Steps {#下一步}

- [Upstream Integration](./upstream-integration.md) — Learn how to enter URLs, credentials, and User IDs for different site types
- [OAuth Management](/oauth) — Learn how browser authorization, callbacks, and account relinking work
- [Configuration Reference](./configuration.md) — Review settings such as `AUTH_TOKEN`, `ADMIN_IP_ALLOWLIST`, and the system proxy
- [Client Integration](./client-integration.md) — See this guide if you want to connect to the `/v1/*` proxy API rather than the admin API
