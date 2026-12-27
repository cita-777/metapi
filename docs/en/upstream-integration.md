# 🔌 Upstream Integration Guide {#🔌-上游接入指南}

This document explains in detail how to integrate different types of AI aggregator platforms, officially compatible endpoints, and OAuth connections with Metapi.

---

## Overview {#概述}

Metapi currently supports three types of upstream integrations:

1. **Aggregator platforms** — New API / AnyRouter / Sub2API / CPA, etc.
2. **Official API endpoints** — Direct connections to OpenAI / Claude (Anthropic) / Gemini (Google)
3. **Official presets and OAuth connections** — Compatible endpoints such as Coding Plan / DeepSeek / Moonshot / MiniMax / ModelScope / Infinite Galaxy, as well as provider account authorization

Among these:

- **Platform type** determines protocol adaptation and management capabilities
- **Official presets** still use platforms such as `openai` / `claude`, but automatically populate the official URL and recommended models

Integration steps vary slightly by method. This document explains each type separately.

---

## 🎯 Quick Integration Steps {#🎯-快速接入流程}

### General steps {#通用步骤}

1. **Sign in to the admin console** — Visit `http://your-metapi-host:4000` and sign in with `AUTH_TOKEN`
2. **Open the site list** — In 2.x, select “Sites and connections”; in 1.x, select “Site Management”
3. **Add a site** — Click the “Add site” button
4. **Enter site information** — Fill in the relevant fields for the site type; for an official endpoint, you can also select a preset directly
5. **Add a connection** — In 2.x, select “Add connection” within the site. In 1.x, add a panel account under “Connections”, or select “Add Key” on an existing site. Subscription accounts can be authorized directly under “OAuth accounts”
6. **Verify the connection** — The system automatically verifies account availability and retrieves the model list

### A quick way to choose the right path {#一句话判断该走哪条路}

| What you have | Recommended entry point | Recommended method |
|------|------|------|
| An aggregator site with an admin panel | Sites and connections (2.x) or Site Management (1.x) | Add the site first, then add an account / Session |
| Only a compatible endpoint's Base URL + API Key | Sites and connections (2.x) or Site Management (1.x) | Add the site first, then add an API Key |
| An official Coding / API-compatible endpoint | Sites and connections (2.x) or Site Management (1.x) | Select an official preset directly |
| A provider account | [OAuth accounts](./oauth.md) | Browser authorization |

---

## 📦 Integrating Aggregator Platforms {#📦-中转聚合平台接入}

### New API {#new-api}

**Supported platforms:** New API and its derivatives (AnyRouter, VO-API, Super-API, RIX-API, Neo-API, etc.)

#### Site configuration {#站点配置}

| Field | Description | Example |
|------|------|------|
| **Site name** | A custom name for easy identification | `我的 New API` |
| **Site URL** | New API deployment URL (**without** the `/v1` suffix) | `https://api.example.com` |
| **Platform type** | Select `new-api` | - |
| **Proxy URL** | (Optional) A proxy URL dedicated to this site | `http://proxy.example.com:7890` |
| **Use system proxy** | Whether to use the global `SYSTEM_PROXY_URL` | Off by default |

#### Account credential types {#账号凭证类型}

For long-term site management, we recommend choosing a **site-level access token**. Create a personal access token in the site's security settings. Newer New API `nap_` tokens do not require a user ID to be entered separately. Select the permissions required for the features you want to use.

| Permission | Purpose |
|---|---|
| `profile:read` | Verify the account and read the balance, models, and groups |
| `api_key:read`, `api_key:reveal` | Read the token list and full Keys |
| `api_key:write` | Create and delete API Keys on the site |
| `wallet:write` | Check in when check-in is enabled on the site |

Password-based login depends on the site's settings. If the site requires encrypted login or secondary confirmation, sign in to the site first, then use a personal access token. Some compatible panels also accept session Cookies. If you only need to make model calls, select **API Key** and enter the model-calling Key issued by the site.

Metapi reads tokens in batches. When it finds the target, it submits a deletion request to the upstream service using the token's number. If the target is not found after multiple pages, the list is incomplete, or the masked value cannot be verified, Metapi retains the local record so you can check it and try again. A token can be confirmed as no longer present directly only when a single response covers the complete list.

When a panel explicitly reports that a token has expired or its quota has been exhausted, Metapi pauses use of that token. A token that was previously enabled is automatically re-enabled after a subsequent sync confirms that it is available again. Tokens manually disabled by the user, tokens that were unavailable at the first sync, and tokens whose status cannot be confirmed are not automatically re-enabled.

---

### Sub2API {#sub2api}

**Supported platform:** Sub2API subscription-based aggregator platform

#### Site configuration {#站点配置-1}

| Field | Description | Example |
|------|------|------|
| **Site name** | A custom name | `Sub2API 订阅站` |
| **Site URL** | Sub2API deployment URL | `https://sub2api.example.com` |
| **Platform type** | Select `sub2api` | - |

#### Account credentials {#账号凭证}

If the site allows email-and-password login, select username and password when adding a connection, then enter the email address and password for that site. When the upstream service returns `refresh_token`, Metapi can renew it automatically. If login requires a TOTP code, bind an already signed-in browser session.

To use a Session, first inspect the session fields for the site in your browser's developer tools:

![Sub2API authentication field example](./screenshots/sub2api-auth-f12.png)

Then return to the account-adding screen in Metapi:

![Sub2API Session configuration](./screenshots/sub2api-session-config.png)

Select Session credential mode, paste `auth_token`, and verify it. You can optionally enter `refresh_token` to enable automatic renewal. `token_expires_at` is an optional timestamp in milliseconds. You do not need to enter a user ID.

Sub2API does not have a standard native check-in endpoint; some sites support check-in through presets. Keys that have expired or exhausted their quota are not selected as the default token. If you only need proxy calls, you can use API Key mode directly. If `GET /v1/models` is empty, make sure the account already has a usable user API Key. Metapi will try to use it to discover models.

---

### CLIProxyAPI / CPA {#cliproxyapi-cpa}

**Supported platform:** Standard API providers such as CLIProxyAPI / CPA

#### Site configuration {#站点配置-2}

| Field | Description | Example |
|------|------|------|
| **Site Name** | Custom name | `本地 CPA` |
| **Site URL** | Base URL exposed by CPA | `http://127.0.0.1:8317` |
| **Platform Type** | Select `cliproxyapi` | - |

#### Account Credentials {#账号凭证-1}

For sites such as CPA, using an **API Key** directly is recommended:

- Enter the key provided by CPA in the “API Token” field
- It is not recommended to treat it as a traditional panel site that supports check-ins, balance queries, or account login

#### Special Notes {#特殊说明}

- The common default local address is `http://127.0.0.1:8317`
- Remote instances may also be identified automatically through URLs in the style of `cliproxy` / `cpa` or response headers
- Current support focuses on **model discovery** and **proxy requests**
- Username and password login, automatic check-ins, and site balance / user information retrieval are not supported

---

## 🌐 Connecting to Official API Endpoints {#🌐-官方-api-端点接入}

### OpenAI {#openai}

**Use cases:** Direct connection to the official OpenAI API or OpenAI-compatible endpoints

#### Site Configuration {#站点配置-3}

| Field | Description | Example |
|------|------|------|
| **Site Name** | Custom name | `OpenAI 官方` |
| **Site URL** | OpenAI API endpoint (**excluding** the `/v1` suffix) | `https://api.openai.com` |
| **Platform Type** | Select `openai` | - |
| **Proxy URL** | (Recommended) Configure a proxy to access OpenAI | `http://proxy.example.com:7890` |

#### Account Credentials {#账号凭证-2}

**API Key only:**

- Enter `sk-proj-xxxxxxxxxxxxxx` in the “API Token” field
- Username and password login is not supported (OpenAI does not provide this endpoint)

#### Feature Limitations {#功能限制}

| Feature | Support |
|------|----------|
| Fetch model list | ✅ Supported (`/v1/models`) |
| Proxy requests | ✅ Supported |
| Balance query | ❌ Not supported (OpenAI has no public endpoint) |
| Automatic check-in | ❌ Not applicable |
| Account token management | ❌ Not applicable |

---

### OrcaRouter {#orcarouter}

**Supported platform:** Official OpenAI-compatible gateway from [OrcaRouter](https://www.orcarouter.ai)

#### Site Configuration {#站点配置-4}

| Field | Description | Example |
|------|------|------|
| **Site Name** | Custom name | `OrcaRouter 网关` |
| **Site URL** | OrcaRouter API endpoint (**excluding** the `/v1` suffix) | `https://api.orcarouter.ai` |
| **Platform Type** | Select `orcarouter` | - |

#### Account Credentials {#账号凭证-3}

**API Key only:**

- Enter `sk-orca-xxxxxxxxxxxxxx` in the “API Token” field
- Username and password login is not supported (OrcaRouter does not provide this endpoint)

#### Feature Limitations {#功能限制-1}

| Feature | Support |
|------|----------|
| Fetch model list | ✅ Supported (`/v1/models`) |
| Proxy requests | ✅ Supported |
| Balance query | ❌ Not supported (OrcaRouter has no public endpoint) |
| Automatic check-in | ❌ Not applicable |
| Account token management | ❌ Not applicable |

---

### Cheaper Inference {#cheaper-inference}

**Supported platform:** Official OpenAI-compatible gateway from [Cheaper Inference](https://cheaperinference.com)

#### Site Configuration {#站点配置-5}

| Field | Description | Example |
|------|------|------|
| **Site Name** | Custom name | `Cheaper Inference 网关` |
| **Site URL** | Cheaper Inference API endpoint (**excluding** the `/v1` suffix) | `https://api.cheaperinference.com` |
| **Platform Type** | Select `cheaperinference` | - |

#### Account Credentials {#账号凭证-4}

**API Key only:**

- Enter `ci_live_xxxxxxxxxxxxxx` in the “API Token” field
- Username and password login is not supported (Cheaper Inference does not provide this endpoint)

#### Feature Limitations {#功能限制-2}

| Feature | Support |
|------|----------|
| Fetch model list | ✅ Supported (`/v1/models`) |
| Proxy requests | ✅ Supported |
| Balance query | ❌ Not supported (Cheaper Inference has no public endpoint) |
| Automatic check-in | ❌ Not applicable |
| Account token management | ❌ Not applicable |

---

### Nodecode {#nodecode}

**Supported platform:** Official OpenAI-compatible gateway from [Nodecode](https://nodecode.ai/abliterated)

#### Site Configuration {#站点配置-6}

| Field | Description | Example |
|------|------|------|
| **Site Name** | Custom name | `Nodecode 网关` |
| **Site URL** | Nodecode API endpoint (**excluding** the `/v1` suffix) | `https://api.nodecode.ai` |
| **Platform Type** | Select `nodecode` | - |

#### Account Credentials {#账号凭证-5}

**API Key only:**

- Enter `sk-nc-xxxxxxxxxxxxxx` in the “API Token” field
- Username and password login is not supported (Nodecode does not provide this endpoint)

#### Feature Limitations {#功能限制-3}

| Feature | Support |
|------|----------|
| Fetch model list | ✅ Supported (`/v1/models`) |
| Proxy requests | ✅ Supported |
| Balance query | ❌ Not supported (Nodecode has no public endpoint) |
| Automatic check-in | ❌ Not applicable |
| Account token management | ❌ Not applicable |

---

### Anubis Router {#anubisrouter}

**Supported platform:** Official OpenAI-compatible gateway from [Anubis Router](https://anubisrouter.com)

#### Site Configuration {#anubisrouter-site-configuration}

| Field | Description | Example |
|------|------|------|
| **Site Name** | Custom name | `Anubis Router` |
| **Site URL** | Anubis Router API endpoint (**excluding** the `/v1` suffix) | `https://api.anubisrouter.com` |
| **Platform Type** | Select `anubisrouter` | - |

#### Account Credentials {#anubisrouter-account-credentials}

**API Key only:**

- Create a key at <https://anubisrouter.com/console/keys> and enter it in the “API Token” field.
- Username and password login is not supported.
- Model IDs are `maker/model` names (for example `deepseek/deepseek-v4.1-flash`). IDs ending in `-abliterated` are uncensored open-weight variants.

#### Feature Limitations {#anubisrouter-feature-limitations}

| Feature | Support |
|------|----------|
| Fetch model list | ✅ Supported (`/v1/models`) |
| Proxy requests | ✅ Supported |
| Balance query | ❌ Not implemented in this adapter |
| Automatic check-in | ❌ Not applicable |
| Account token management | ❌ Not applicable |

---

### Claude (Anthropic) {#claude-anthropic}

**Use case:** Direct connection to the Anthropic Claude API

#### Site Configuration {#站点配置-7}

| Field | Description | Example |
|------|------|------|
| **Site Name** | Custom name | `Claude 官方` |
| **Site URL** | Anthropic API endpoint | `https://api.anthropic.com` |
| **Platform Type** | Select `claude` | - |

#### Account Credentials {#账号凭证-6}

**API Key only:**

- Enter `sk-ant-api03-xxxxxxxxxxxxxx` in the “API Token” field.

#### Feature Limitations {#功能限制-4}

| Feature | Support |
|------|----------|
| Fetch model list | ✅ Supported (built-in model catalog) |
| Proxy requests | ✅ Supported (automatic conversion between OpenAI ⇄ Claude formats) |
| Balance lookup | ❌ Not supported |
| Automatic check-in | ❌ Not applicable |
| Account token management | ❌ Not applicable |

**Protocol conversion:** Metapi automatically handles bidirectional conversion between the OpenAI format and the Claude Messages API format, allowing downstream clients to use the OpenAI SDK to call Claude models.

---

### Gemini (Google) {#gemini-google}

**Use case:** Connect directly to the Google Gemini API

#### Site Configuration {#站点配置-8}

| Field | Description | Example |
|------|------|------|
| **Site Name** | Custom name | `Gemini 官方` |
| **Site URL** | Gemini API endpoint | `https://generativelanguage.googleapis.com` |
| **Platform Type** | Select `gemini` | - |

#### Account Credentials {#账号凭证-7}

**API Key only:**

- Enter `AIzaSyxxxxxxxxxxxxxx` in the “API Token” field.

#### Feature Limitations {#功能限制-5}

| Feature | Support |
|------|----------|
| Fetch model list | ✅ Supported (`/v1beta/models`) |
| Proxy requests | ✅ Supported (automatic conversion between OpenAI ⇄ Gemini formats) |
| Balance lookup | ❌ Not supported |
| Automatic check-in | ❌ Not applicable |
| Account token management | ❌ Not applicable |

**Protocol conversion:** Metapi automatically handles bidirectional conversion between the OpenAI format and the Gemini `generateContent` API format.

---

## 🧩 Official Compatibility Presets (Recommended) {#🧩-官方兼容预设-推荐}

In addition to manually selecting the `openai` / `claude` platform, the site editor now includes a selection of **official presets**. These presets are better suited for:

- Connecting directly to official compatible endpoints
- Automatically filling in the officially recommended URL
- Initializing with an API Key first, then adding recommended models
- Preserving the integration semantics, making it easier to know what to configure next after creating the site

### Built-in Presets {#当前内置预设}

| Preset | Underlying Platform | Default Address | Recommendation |
|------|------|------|------|
| Alibaba Cloud CodingPlan / OpenAI | `openai` | `https://coding.dashscope.aliyuncs.com/v1` | Recommended: add an API Key first, then add coding models |
| Alibaba Cloud CodingPlan / Claude | `claude` | `https://coding.dashscope.aliyuncs.com/apps/anthropic` | Suitable for direct connections from tools such as Claude Code |
| Zhipu Coding Plan / OpenAI | `openai` | `https://open.bigmodel.cn/api/coding/paas/v4` | Recommended: add an API Key first, then add GLM coding models |
| Zhipu Coding Plan / Claude | `claude` | `https://open.bigmodel.cn/api/anthropic` | Currently better suited to selecting the preset manually |
| DeepSeek / OpenAI | `openai` | `https://api.deepseek.com/v1` | Suitable for connecting directly to the official DeepSeek-compatible endpoint |
| DeepSeek / Claude | `claude` | `https://api.deepseek.com/anthropic` | Suitable for Claude-compatible usage |
| Moonshot (Kimi) / OpenAI | `openai` | `https://api.moonshot.cn/v1` | Suitable for the official Kimi OpenAI-compatible endpoint |
| Moonshot (Kimi) / Claude | `claude` | `https://api.moonshot.cn/anthropic` | Suitable for Claude-compatible usage |
| MiniMax / OpenAI | `openai` | `https://api.minimaxi.com/v1` | Recommended: add an API Key first |
| MiniMax / Claude | `claude` | `https://api.minimaxi.com/anthropic` | Suitable for Claude Code-compatible endpoints |
| ModelScope / OpenAI | `openai` | `https://api-inference.modelscope.cn/v1` | Suitable for OpenAI-compatible integration of open-source coding models |
| ModelScope / Claude | `claude` | `https://api-inference.modelscope.cn` | Suitable for Claude-compatible integration |
| Doubao Coding Plan / OpenAI | `openai` | `https://ark.cn-beijing.volces.com/api/coding/v3` | Suitable for Volcengine Ark Coding Plan |
| Infinite Galaxy | `openai` | `https://infistar.cc/v1` | OpenAI-compatible endpoint; models are determined by the live model list for the current API Key |

#### Usage Recommendations {#使用建议}

1. After selecting a preset, keep the URL it fills in automatically whenever possible.
2. If you’re connecting only to a regular self-hosted gateway and don’t want to retain the preset semantics, manually switch back to the generic `openai` / `claude`.
3. For official presets, **don’t mechanically remove `/v1` or `/anthropic`**; use the preset’s default value.

---

## 🔐 OAuth Connection Integration {#🔐-oauth-连接接入}

Supported providers, credential selection, and authorization steps are described in [OAuth Management](./oauth.md).

---

## 🔧 Advanced Configuration {#🔧-高级配置}

### Site-Level Proxy {#站点级代理}

Each site can have its own proxy configured, which takes precedence over the global `SYSTEM_PROXY_URL`:

```
站点专用代理 > 全局系统代理 > 直连
```

**Configuration:**

1. Enter a value in the “Proxy URL” field on the site editing page
2. Format: `http://proxy-host:port` or `socks5://proxy-host:port`
3. HTTP / HTTPS / SOCKS5 proxies are supported

### Site Weight {#站点权重}

**Global weight (`global_weight`):** Affects the routing probability of all channels under this site.

- Default: `1.0`
- Range: `0.1` ~ `10.0`
- Examples:
  - Set to `2.0` — doubles the probability that this site's channels are selected
  - Set to `0.5` — halves the probability that this site's channels are selected

**Configuration location:** Site editing page → Advanced Settings → Global Weight

### External Check-In URL {#外部签到-url}

**Use cases:** Some sites use non-standard paths for their check-in endpoints, or require an external service to trigger check-ins.

**Configuration:**

1. Enter a value in the “External Check-In URL” field on the site editing page
2. Metapi sends a POST request to this URL to perform the check-in
3. Account credentials are automatically included in the request headers

### API Request URL Pool {#api-请求地址池}

Many sites no longer use a single URL for both the admin panel and `/v1/*` API requests.

Metapi now supports separating these two layers:

- **Primary site URL**: Used for login, check-ins, admin APIs, and system access token management
- **API request URL pool**: Used to actually forward model requests such as `/v1/*`, `/chat/completions`, and `/responses`

Use an API request URL pool when:

1. The console URL and API gateway URL are different
2. A site has multiple API hosts that need health-based switching
3. You want to keep the panel URL unchanged while routing model traffic through a dedicated gateway

In simple terms:

```text
主站点 URL = 控制面
API 请求地址池 = 数据面
```

---

## 🔍 Automatic Site Detection {#🔍-站点自动检测}

Metapi can automatically identify site types. The current detection priority is as follows:

### 1. Official Preset Detection {#_1-官方预设检测}

The following addresses are recognized first as official presets and return `initializationPresetId`:

| URL / Feature | Detection Result |
|------|------|
| `coding.dashscope.aliyuncs.com/v1` | `codingplan-openai` |
| `coding.dashscope.aliyuncs.com/apps/anthropic` | `codingplan-claude` |
| `open.bigmodel.cn/api/coding/paas/v4` | `zhipu-coding-plan-openai` |
| `api.deepseek.com/v1` | `deepseek-openai` |
| `api.deepseek.com/anthropic` | `deepseek-claude` |
| `api.moonshot.cn/v1` | `moonshot-openai` |
| `api.moonshot.cn/anthropic` | `moonshot-claude` |
| `api.minimaxi.com/v1` | `minimax-openai` |
| `api.minimaxi.com/anthropic` | `minimax-claude` |
| `api-inference.modelscope.cn/v1` | `modelscope-openai` |
| `api-inference.modelscope.cn` | `modelscope-claude` |
| `ark.cn-beijing.volces.com/api/coding/v3` | `doubao-coding-openai` |
| `infistar.cc` or `infistar.cc/v1` | `infistar-openai` |

> [!NOTE]
> The Claude-compatible endpoint for Zhipu Coding Plan is not currently forced to be detected automatically based on its URL. Manually selecting the preset is recommended.

### 2. URL Feature Detection {#_2-url-特征检测}

Automatically identifies platforms based on keywords in the URL:

| URL Feature | Detected As |
|----------|--------|
| `api.openai.com` | OpenAI |
| `api.anthropic.com` | Claude |
| `generativelanguage.googleapis.com` | Gemini |
| `chatgpt.com/backend-api/codex` | Codex |
| `127.0.0.1:8317` / `localhost:8317` / `cliproxy` | CLIProxyAPI / CPA |
| `anyrouter` | AnyRouter |
| `sub2api` | Sub2API |

### 3. Page Title Detection {#_3-页面标题检测}

Visits the site's homepage and identifies the platform type by parsing the `<title>` tag.

### 4. API Probing {#_4-api-探测}

Tries each platform's feature endpoints in order:

- New API: `/api/status` returns `system_name`
- OpenAI: `/v1/models` returns a model list
- CPA: `/v0/management/openai-compatibility` returns compatibility information or characteristic response headers

**Manual selection:** If automatic detection fails, you can manually select the platform type or choose an official preset directly when adding a site.

---

## 📊 Account Health Status {#📊-账号健康状态}

Metapi automatically tracks the health status of each account:

| Status | Description | Trigger condition |
|------|------|----------|
| `healthy` | Healthy | Recent requests succeeded and balance is sufficient |
| `degraded` | Degraded | Some models are unavailable, or the balance is insufficient |
| `unhealthy` | Unhealthy | Consecutive failures, or credentials have expired |
| `disabled` | Disabled | Disabled manually or by the site |

**Automatic recovery:** Accounts in the `unhealthy` state are retried periodically and automatically return to `healthy` after a successful retry.

---

## 📰 Site announcements {#📰-站点公告}

Metapi periodically fetches announcements from connected sites and, when an announcement is first discovered, adds it to in-app notifications and the “Site announcements” page.

Currently supported announcement sources:

- `new-api`: Retrieves site-wide announcements from `/api/notice`
- `sub2api`: Retrieves the announcement list from `/api/v1/announcements`

Behavior:

1. A Metapi notification is sent once when an announcement is first discovered.
2. When a previously saved announcement is synced again, only the local record is updated.
3. Announcement APIs such as `sub2api` that require an authenticated session preferentially use session tokens from enabled accounts on the site.
4. Clearing announcements on the “Site announcements” page only affects the local Metapi database.

---

## 🛠️ Troubleshooting {#🛠️-故障排查}

### Problem: Unable to retrieve the model list after adding a site {#问题-添加站点后无法获取模型列表}

**Possible causes:**

1. The site URL is incorrect.
   - For generic platforms, the root URL is commonly used; an unnecessary `/v1` may have been included by mistake.
   - For official presets, the opposite applies: **do not** manually remove the automatically added `/v1` / `/anthropic` / `/api/coding/...`.
2. Network connectivity issues (check proxy settings or firewall).
3. Invalid credentials (revalidate the account password, Session, or API Key).
4. The main site URL differs from the actual API request URL, but no API request URL pool has been configured.

**Solutions:**

- Click “Test connection” on the site details page.
- Check the error details in the “Event logs”.
- Review request details in the “Proxy logs”.

### Problem: New API account reports “New-API-User header required” {#问题-new-api-账号提示「需要-new-api-user-头」}

**Cause:** This site is a New API derivative that requires a User ID.

**Solutions:**

1. Metapi automatically detects the User ID, so manual configuration is usually unnecessary.
2. If automatic detection fails, enter it manually under “Additional configuration” on the account edit page:

   ```json
   {
     "platformUserId": 12345
   }
   ```

### Problem: Why doesn’t CPA have account login, check-in, or balance refresh? {#问题-cpa-为什么没有账号登录、签到、余额刷新}

**Cause:** `cliproxyapi` / CPA is handled in Metapi as a standard API provider, with a focus on model discovery and proxy calls, rather than as a traditional panel site.

**Solutions:**

- Use API Key mode directly.
- Don’t troubleshoot it as though it supported “username/password login + automatic check-in”.

### Problem: When should I stop using account management and switch to OAuth management? {#问题-什么时候不该再用账号管理-而应该去-oauth-管理}

Choose the appropriate entry point based on [credential types and use cases](./oauth.md#和普通站点-api-key-的区别).

### Problem: Check-in failed {#问题-签到失败}

**Possible causes:**

1. Credentials have expired (the Access Token has expired).
2. The site’s check-in API has changed.
3. You have already checked in (some sites allow only one check-in per day).

**Solutions:**

- Check the failure reason in “Check-in logs”.
- Try logging in again to obtain new credentials.
- Configure an “External check-in URL” to use an alternative check-in method.

### Problem: The displayed balance is inaccurate {#问题-余额显示不准确}

**Cause:** Balance units differ between platforms.

**Details:**

- New API uses the site-declared `quota_per_unit` to calculate balances and quota rewards. If it is missing or invalid, each unit is calculated as 500000 quota.
- OpenAI / Claude / Gemini / CPA: Official or compatible APIs usually have no balance query endpoint, so the balance is shown as `N/A`.

---

## Credential selection recommendations {#凭证选择建议}

| Scenario | Recommended credential type | Reason |
|------|-------------|------|
| Personal site requiring full functionality | Username and password / Access Token | Supports automatic check-in and account token management |
| Shared account with read-only access | Access Token | Avoids exposing the password |
| Model calls only | API Token | Principle of least privilege |
| Native provider account | [OAuth](./oauth.md) | The provider authorizes and refreshes the connection |

---

## 🔗 Related documentation {#🔗-相关文档}

- [Configuration](./configuration.md) — Environment variables and routing parameters
- [OAuth management](./oauth.md) — Account authorization and relinking
- [Client integration](./client-integration.md) — Downstream application configuration
- [FAQ](./faq.md) — Troubleshooting and optimization tips
