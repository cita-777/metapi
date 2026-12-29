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
| Success criteria | Check the HTTP status code and the response fields documented for each endpoint |
| Business failure response | Some endpoints may return `200`, while the response body contains `success: false` |
| Common error codes | `400` invalid parameters, `401/403` authentication failure, `409` resource conflict, `429` rate limit exceeded |

> [!TIP]
> For scripts, the safest approach is:
> 1. Check the HTTP status code first
> 2. Check the result. For example, creating a site returns an `id` on success and a `code` for a duplicate
> 3. Do not rely only on `200` to determine whether a call succeeded

## Common Script Workflow {#常用脚本流程}

To add a new site and bind an account using a script, the usual sequence is:

1. `POST /api/site-detections` automatically detects the platform
2. If an official preset matches, note the returned `initializationPresetId`
3. `POST /api/sites` creates the site
4. `POST /api/account-verifications` validates the credentials
5. `POST /api/accounts` saves the account

If you’re automating provider authorization for Codex / Claude / Antigravity, see the **OAuth API** section later in this document instead of trying to use the regular account import flow.

Minimal workflow example:

```bash
# 1. 自动识别站点类型
curl -sS "${METAPI_ADMIN_BASE_URL}/api/site-detections" \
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
curl -sS "${METAPI_ADMIN_BASE_URL}/api/account-verifications" \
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

All nine site operations require the admin authorization header. Replace `7` with a site ID. Check the documented HTTP status and response for each operation. Request errors usually return `{ "code": "...", "message": "..." }`. Authentication and rate-limit errors return `{ "error": "..." }`. If a create or probe request times out, disconnects, or returns an unreadable receipt, check the site and its disabled models before taking further action. Never retry automatically.

### 1. Get the Site List {#_1-获取站点列表}

`GET /api/sites` returns an array. `GET /api/sites/{id}` returns one site. Both return `200` on success. A missing site returns `404`. Remove the old `?view=management` parameter. Sending it returns `400`.

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/sites" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}"

curl -sS "${METAPI_ADMIN_BASE_URL}/api/sites/7" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}"
```

Both responses include `connectionModes`, `oauthProvider`, `oauthAccountCount`, `checkinPreset`, `checkinDetection` and `apiEndpoints`. Replace `totalBalance` with `totalBalanceUsd`. It sums connections with recorded balances and is `null` if none have a reading. Monetary values in `subscriptionSummary` are also in USD. Only `hasProxy` and `hasCustomHeaders` indicate whether a proxy or custom headers are configured.

### Check-In Presets {#签到预设}

Replace `/api/sites/checkin-presets` with `GET /api/checkin-presets`. The array includes `id`, `label`, `platform`, `automationMode` and `rewardKind`. Modes are automatic, conditional and recognition only (`recognize_only`). The last mode requires manual check-in.

Replace `checkin-detect` with `POST /api/sites/{id}/checkin-detections` without a request body. It uses an available active session for read-only upstream checks. It never checks in or changes the selected preset. A `200` response contains the detection result. A missing session can yield `state: "needs_login"`. Read the saved result from `checkinDetection`. Disabled sites and unsupported platforms return `422`.

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/checkin-presets" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}"

curl -sS -X POST "${METAPI_ADMIN_BASE_URL}/api/sites/7/checkin-detections" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}"
```

### 2. Automatically Detect Site Type {#_2-自动识别站点类型}

Replace `/api/sites/detect` with `POST /api/site-detections`. A successful response returns `200` with `url`, `platform` and, for a matching official preset, `initializationPresetId`. If detection returns `400 PLATFORM_UNDETECTED`, specify the platform manually. Detection never creates a site.

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/site-detections" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"url":"https://coding.dashscope.aliyuncs.com/v1"}'
```

### 3. Create a Site {#_3-创建站点}

`POST /api/sites` requires `name` and `url`. Omit `platform` for automatic detection. Use HTTP or HTTPS site URLs without credentials, query parameters or fragments. Remove the old `status` field from create requests. To disable a site, update it after creation.

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/sites" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"name":"Relay","url":"https://relay.example.test","platform":"new-api","apiEndpoints":[{"url":"https://backup.example.test","enabled":true,"sortOrder":0}]}'
```

Successful creation returns `201`. Use the returned `id` to read the site or add a connection. On `409`, follow the steps under [Site creation conflict](#站点创建冲突) to verify the existing site. Do not retry the request automatically.

```json
{"id":7,"initializationPresetId":null,"checkinPreset":"auto"}
```

The following optional settings apply to both creation and ordinary updates.

- `apiEndpoints` applies to API traffic only. Check-ins use the primary URL with its path prefix. Set `checkinPreset` to `auto` (default), `none`, or a supported preset ID.
- Use `externalCheckinUrl` for an HTTP(S) check-in page without user information or credentials. Metapi checks the hostname, paths, and parameter values for credential patterns. Older links that fail validation appear as `null`. Omit this field when editing other settings. Sending `null` clears the stored URL.
  - The optional fragment must be empty or a route starting with `#/` or `#!/`, such as `#/user?tab=checkin`. After percent-decoding, both the page path and the fragment route path must start with a single `/` and contain only Unicode letters and numbers, `.`, `_`, `~`, `-`, or `/`.
  - A complete path segment between two `/` characters cannot be `auth`, `authorization`, `token`, `key`, `session`, `password`, `secret`, or `code`, regardless of case. For example, Metapi rejects `/auth/checkin` even without a query or credentials.
  - This restriction also covers `token` prefixed with `access`, `auth`, `refresh`, `id`, or `session`, and `key` prefixed with `api`. The prefix can be joined directly or separated by `-` or `_`. The restriction also applies to `-token` and `_token`.
  - Page and fragment route queries accept only `action`, `from`, `lang`, `locale`, `mode`, `page`, `section`, `tab`, `type`, and `view` as parameter names, regardless of case. Decoded values must contain 1–64 Unicode letters, numbers, `-`, or `_`.
- Send `customHeaders` as a JSON object with string keys and values. Remove the extra string encoding in old scripts. `proxyUrl` supports HTTP(S) and SOCKS proxies. Send `null` to clear either setting. Keep credentials in the designated body fields.
- Use `useSystemProxy` for the system proxy and `preserveOriginalContent` to [preserve original content for matching protocols](./upstream-integration.md#同协议时保留原始内容). `isPinned`, `sortOrder`, `globalWeight` and `maxConcurrency` control pinning, display order, weight and maximum concurrency.

### 4. Create a Site Using an Official Preset {#_4-使用官方预设创建站点}

Include the detected `initializationPresetId` when creating the site. The receipt contains the effective preset ID.

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/sites" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"name":"Aliyun CodingPlan","url":"https://coding.dashscope.aliyuncs.com/v1","platform":"openai","initializationPresetId":"codingplan-openai"}'
```

### 5. Edit a Site or Restore an OAuth Site {#_5-编辑站点或恢复授权站点}

Replace `PUT` with `PATCH /api/sites/{id}` and move `scope` into the JSON body. Use `ordinary` and send only the changed fields. Changing site `status` preserves each connection’s enabled state. Sites with subscription accounts reject ordinary site-wide writes with `409`. Success returns `200` and `{"id":7,"status":"active"}`.

```bash
curl -sS -X PATCH "${METAPI_ADMIN_BASE_URL}/api/sites/7" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"scope":"ordinary","name":"Relay A"}'
```

When restoring a built-in OAuth site, send exactly these two fields. The server verifies the provider platform and URL and enables the site alone. Accounts disabled by the user stay disabled.

```bash
curl -sS -X PATCH "${METAPI_ADMIN_BASE_URL}/api/sites/8" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"scope":"oauth","status":"active"}'
```

### 6. Probe Site Models {#_6-探测站点模型}

Replace `probe-now` with `POST /api/sites/{id}/probes`. In the body, set `siteScope` to `ordinary` for ordinary sites or `all` to allow shared sites. Set the model `scope` to `single` or `all`. Optional fields include `accountId`, `modelName` for a single probe and `latencyThresholdMs`. Omit the model name for an all-model probe. Probes send upstream requests, may incur charges and may disable models.

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/sites/7/probes" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"siteScope":"ordinary","scope":"single","modelName":"model-a","latencyThresholdMs":3000}'
```

Success returns `200`. Model statuses are `supported`, `unsupported`, `inconclusive` and `skipped`. The `unsupported` count includes models disabled after an unsupported or inconclusive result.

```json
{"scope":"single","probed":1,"unsupported":0,"details":[{"modelName":"model-a","status":"supported","latencyMs":210,"reason":"探测成功"}]}
```

### 7. Stream Probe Results {#_7-接收实时探测结果}

For progress, start a probe with `POST /api/sites/{id}/probes/stream`. Remove the old `GET probe-stream` request and its query parameters. Choose one probe endpoint per run. Calling both starts two probes. Check the HTTP status before parsing the stream. Invalid input (`400`), missing authentication (`401`), missing site (`404`), shared-site conflicts (`409`) and unavailable probes (`422`) return regular JSON.

```bash
curl -sS -N "${METAPI_ADMIN_BASE_URL}/api/sites/7/probes/stream" \
  -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}" \
  -H "Accept: text/event-stream" \
  -H "Content-Type: application/json" \
  -d '{"siteScope":"ordinary","scope":"single","modelName":"model-a","latencyThresholdMs":3000}'
```

A `200 text/event-stream` response has blank lines between events. Each `event` field matches the JSON `type`. This example shows a successful probe.

```text
event: start
data: {"type":"start","scope":"single","modelsCount":1,"modelsToProbe":["model-a"]}

event: model
data: {"type":"model","modelName":"model-a","status":"supported","latencyMs":210,"reason":"探测成功"}

event: complete
data: {"type":"complete","result":{"scope":"single","probed":1,"unsupported":0,"details":[{"modelName":"model-a","status":"supported","latencyMs":210,"reason":"探测成功"}]}}

```

`start` lists targets. Each `model` reports a result, possibly out of order. A successful disable also emits `action`, for example `{"type":"action","modelName":"model-a","action":"disabled"}`. Only `complete` carries the final summary. An `error` event such as `{"type":"error","code":"SITE_CONFLICT","message":"站点已变更"}` ends the probe in failure. If the stream breaks, frames are missing or no terminal event arrives, refresh the site and check disabled models. Never reconnect or replay automatically.

## Account Endpoints {#账号接口}

### 1. Get the Account List {#_1-获取账号列表}

`GET /api/accounts`

The snapshot includes `generatedAt`, `accounts` and `sites`. Use `includeOauth=false` to exclude OAuth accounts while retaining their sites. Request `refresh=true` for a fresh snapshot. Amounts use USD. An unknown balance is `null`. Keep the target’s `id`, `identityRevision` and `status` for rebinding.

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/accounts?refresh=true&includeOauth=false" -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}"
```

### 2. Validate Credentials {#_2-验证凭证}

`POST /api/account-verifications`

Set `credentialMode` to `apikey`, `session` or `auto`. On HTTP 200, check `verified`. Read `credentialMode` on success or `reason` on failure. Send credentials only in the body. Derived keys are never returned.

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/account-verifications" -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}" -H 'Content-Type: application/json' -d '{"siteId":1,"credentialMode":"apikey","accessToken":"example-api-key"}'
```

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/account-verifications" -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}" -H 'Content-Type: application/json' -d '{"siteId":1,"credentialMode":"session","accessToken":"example-session","platformUserId":42}'
```

### 3. Save Account {#_3-保存账号}

`POST /api/accounts`

Submit one account per request. HTTP 201 with a valid `accountId` confirms the save. Check the account list by ID after a failed initialization, disconnect or incomplete response. Avoid submitting the creation again. Automatic OpenRouter key creation also requires `autoCreateModelKey: true` and a unique UUID `creationId` for this operation.

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/accounts" -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}" -H 'Content-Type: application/json' -d '{"siteId":1,"credentialMode":"apikey","accessToken":"example-api-key"}'
```

```json
{"accountId":7,"identityRevision":1,"status":"active","initialization":{"status":"queued","taskId":"example","reused":false}}
```

Read `initialization.status` separately. It can be `queued`, `skipped`, `completed` or `failed`. Check `failedSteps` for failures such as `schedule` (task could not start) or `models` (model discovery failed). Check health, model count and balance with `GET /api/accounts?refresh=true`.

### 4. Rebind Session Token {#_4-重新绑定-session-token}

`PUT /api/accounts/{id}/session`

Read the latest revision and verify the same upstream user. Choose `active` or `disabled` explicitly. Preserve `disabled` on disabled accounts. HTTP 200 returns the account ID, new revision, status and initialization result. After a 409, read the account again and check its identity before proceeding.

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/accounts/7/session" -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}" -X PUT -H 'Content-Type: application/json' -d '{"expectedIdentityRevision":1,"status":"disabled","accessToken":"example-new-session","platformUserId":42}'
```

## OAuth API {#oauth-接口}

Use an admin bearer token for these seven operations. The provider callback page only reports whether authorization completed. Keep the authorization link and the final redirect URL private. Avoid logging either value or including them in shell history.

| Operation | Result |
| --- | --- |
| `GET /api/oauth/providers` | Read provider availability, capabilities and the system proxy default. |
| `POST /api/oauth/providers/{provider}/sessions` | Send `{}` or specify `projectId`, `proxyUrl`, `useSystemProxy` or `initialStatus`. HTTP 201 returns `sessionId`, `authorizationUrl` and `instructions`. |
| `GET /api/oauth/sessions/{sessionId}` | Check the session after authorization or a lost response. Use the UUID from the start request. The provider’s `state` stays in the redirect URL. |
| `POST /api/oauth/sessions/{sessionId}/callbacks` | If the automatic redirect cannot reach the server, send the full redirect URL as the JSON field `callbackUrl`. HTTP 200 includes the current status. A completed session cannot exchange the code again. |
| `GET /api/oauth/connections` | Filter by `siteId` or `accountId` before counting and paging. Use `limit` with `offset` or `beforeId`. Compare `accountStatus`, `site.status` and overall `status`. |
| `POST /api/oauth/connections/{accountId}/sessions` | Send `expectedIdentityRevision` and any proxy changes. HTTP 201 starts authorization for the same identity and preserves a disabled account. Omit `proxyUrl` to keep the proxy or set it to `null` to clear it. |
| `DELETE /api/oauth/connections/{accountId}` | Send `expectedIdentityRevision` in the JSON body after verifying the account. HTTP 204 has an empty body. |

HTTP 500 with `code` set to `OAUTH_DELETED_ROUTE_REBUILD_FAILED` means the connection was deleted but the route rebuild failed. Do not repeat `DELETE`.

1. If this was the last connection for a source model, merged routes may still reference it. A regular rebuild preserves those references. In “Routes”, open each affected merged route and check “Routes to merge”.
2. Uncheck only sources you are sure you no longer need and save your changes. A source with “0 channels” may be temporarily unavailable. To remove the only source, select a replacement first. You cannot save an empty selection. If there is no suitable replacement, keep the source. Delete the merged route only if you no longer need it.
3. At the top of the page, open “More actions” and select “Refresh models and regenerate”. Check the sources and channels when it finishes. If the list is empty and usable connections remain, select “Generate from connections”.

After a timeout, disconnect, or other uncertain outcome, first check `GET /api/oauth/connections?accountId={accountId}`. Retry `DELETE` only if Metapi rate-limited the request before the write (HTTP 429, body `{"error":"请求过于频繁，请稍后再试"}`, and a `Retry-After` header containing an integer from 1 to 60). Wait that many seconds and reuse the original `expectedIdentityRevision`.

For example, start a disabled connection and check the result after opening the returned link in your browser. Substitute the returned UUID for `SESSION_ID`.

```bash
curl -sS "${METAPI_ADMIN_BASE_URL}/api/oauth/providers/codex/sessions" -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}" -H 'Content-Type: application/json' -d '{"initialStatus":"disabled"}'
curl -sS "${METAPI_ADMIN_BASE_URL}/api/oauth/sessions/${SESSION_ID}" -H "Authorization: Bearer ${METAPI_AUTH_TOKEN}"
```

Check `status` even on HTTP 200. `pending` means work is still in progress. `prepared` requires you to confirm a change of identity in the admin UI. `success` includes `accountId`, `siteId` and `identityRevision`. For `error`, check `code`. After a conflict or an uncertain write, read the connection again before taking any further action. Never retry a write automatically.

A missing or expired session returns 404. If a credential renewal is still being rolled back, a read may briefly report `pending` or `error` with a read-only `recovery` record. This cannot extend authorization. Compare the live provider, identity and revision with the intended account. When `recovery.created` is true, review the disabled connection in the UI, enable it if appropriate and refresh models. Otherwise the original settings and models were restored. Never enable a connection based on its number alone.

## Check-in Logs {#签到日志}

`GET /api/checkin/logs` (`listCheckinLogs`) reads check-in history. Remove `view=query` and read `items` instead of a top-level array. Each record now exposes its fields directly. The response omits the nested `checkin_logs` object and full account and site data. Scripts cannot submit check-ins or change the schedule. If a submission has an unknown outcome, check the history first.

This example reads one day of check-ins for site 7, including retained records that no longer have an account. Use `--data-urlencode` to preserve the plus sign in the time zone offset.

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

- `limit` defaults to 30 and accepts 1 through 100. `offset` starts at 0. Records appear newest first, with higher record IDs first within a second. HTTP 200 includes `total` and `summary` for all matching records across pages.
- Filter by positive integer `siteId` or `accountId` and by `status` (`all`, `success`, `skipped`, `failed`). Use up to 200 characters in `q` to search account and site names at check-in time, messages and rewards. Use ISO 8601 timestamps with a time zone. The range includes `from` and excludes `to`. The server reports `createdAt` in UTC.
- `includeDetached` defaults to `false` and also accepts `true`, `1` and `0`. Enabling it includes retained records in pagination and totals and shows names from the original snapshot. Records with a null `accountId` are read-only and have a false `canRetry` value. Records from a previous identity are also read-only.
- `retryTargets` lists connections whose latest check-in in the range failed and remains eligible for retry. It ignores the status filter and pagination. Each entry gives the log ID, account ID and identity revision at check-in time. In this example the failed record appears on the next page. The admin interface rechecks the original record and identity before retrying and skips invalid entries. The list includes up to 500 eligible entries in ascending account ID order. Narrow the range if `retryLimitReached` is true.
- The fields `presetId`, `presetLabel`, `rewardKind` (`balance`, `points`, `welfare`, `expiring`) and `verificationState` (`verified`, `unverified`, `not_applicable`) can be null. Read `outcomeLabel` for the result and `reward` for the reward text. Sum only `balanceReward` for credited US dollars. It excludes points, other non-balance rewards and unverified amounts.
- Obsolete parameters, repeated fields, invalid numbers or invalid time ranges return HTTP 400 with `{"code":"BAD_REQUEST","message":"…"}`. Missing credentials return 401, rejected credentials or source addresses return 403, and rate limits return 429. Read `error` for those three responses.

## Common Error Responses {#常见失败返回}

### Site creation conflict {#站点创建冲突}

If the normalized `(platform, url)` pair already exists, `POST /api/sites` returns `409`. Update scripts that match the old `error` text to check whether `code` equals `DUPLICATE_SITE`. Use `message` to display the reason.

```json
{
  "code": "DUPLICATE_SITE",
  "message": "该平台和地址的站点已存在",
  "existingSiteId": 7
}
```

`existingSiteId` is optional. If present, use it with `GET /api/sites/{id}` to read the site. Otherwise, look up the site with `GET /api/sites`. Verify that the platform and URL match before adding a connection.

### Account verification failures {#账号验证失败}

For a verification `reason` or save error `code` of `needs-user-id`, supply `platformUserId`. For `invalid-user-id`, check account ownership. For `shield-blocked`, use a site-issued API key. Respect `Retry-After` when verification returns 429.

## Next Steps {#下一步}

- [Upstream Integration](./upstream-integration.md) — See how to fill in the URL, credentials, and User ID for different site types
- [OAuth Management](/oauth) — See how browser authorization, callbacks, and rebinding work
- [Configuration](./configuration.md) — See configuration options such as `AUTH_TOKEN`, `ADMIN_IP_ALLOWLIST`, and system proxies
- [Client Integration](./client-integration.md) — If you need to connect to the `/v1/*` proxy API rather than the admin API, see this page
