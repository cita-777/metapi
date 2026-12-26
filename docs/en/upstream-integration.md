# 🔌 Upstream Integration Guide {#🔌-上游接入指南}

This document explains in detail how to connect different types of AI relay stations, official compatible endpoints, and OAuth connections to Metapi.

---

## Overview {#概述}

Metapi currently supports three types of upstream integration:

1. **Relay aggregation platforms** — New API / AnyRouter / Sub2API / CPA, etc.
2. **Official API endpoints** — OpenAI / Claude (Anthropic) / Gemini (Google) direct connections
3. **Official presets and OAuth connections** — Compatible endpoints such as Coding Plan, DeepSeek, Moonshot, MiniMax, ModelScope, and InfiniStar, plus provider account authorization

Among these:

- **Platform type** determines protocol adaptation and management capabilities
- **Official presets** still run on platforms such as `openai` / `claude`, but automatically populate the official address and recommended models

Each integration method is slightly different; this document explains them by type.

---

## 🎯 Quick Integration Workflow {#🎯-快速接入流程}

### General Steps {#通用步骤}

1. **Log in to the admin console** — Visit `http://your-metapi-host:4000` and log in with `AUTH_TOKEN`
2. **Go to Sites and connections** — Click "Sites and connections" in the left sidebar
3. **Add a site** — Click the "Add Site" button
4. **Fill in site information** — Fill in the corresponding fields based on the site type; if it is an official endpoint, you can also select a preset directly
5. **Add a connection** — Continue by adding an account or API Key according to your scenario, or go to "OAuth Management" to authorize
6. **Verify the connection** — The system automatically verifies account availability and retrieves the model list

### Decide Which Path to Take at a Glance {#一句话判断该走哪条路}

| What you have | Recommended entry point | Recommended method |
|------|------|------|
| An aggregation site with an admin panel | Sites and connections | Add a site first, then add an account / Session |
| A compatible endpoint with only Base URL + API Key | Sites and connections | Add a site first, then add an API Key |
| An official Coding / API compatible endpoint | Sites and connections | Select an official preset directly |
| Provider account | [OAuth management](./oauth.md) | Browser authorization |

---

## 📦 Relay Aggregation Platform Integration {#📦-中转聚合平台接入}

### New API {#new-api}

**Applicable platforms:** New API and its derivatives (AnyRouter, VO-API, Super-API, RIX-API, Neo-API, etc.)

#### Site Configuration {#站点配置}

| Field | Description | Example |
|------|------|------|
| **Site Name** | Custom name for easy identification | `我的 New API` |
| **Site URL** | New API deployment address (**without** the `/v1` suffix) | `https://api.example.com` |
| **Platform Type** | Select `new-api` | - |
| **Proxy URL** | (Optional) Dedicated proxy address for this site | `http://proxy.example.com:7890` |
| **Use System Proxy** | Whether to use the global `SYSTEM_PROXY_URL` | Off by default |

#### Account credential types {#账号凭证类型}

For ongoing management, choose **Site access token** and use a personal access token issued by the site. New API tokens starting with `nap_` do not require a separate user ID. Permissions control which operations are available.

| Permission | Purpose |
|---|---|
| `profile:read` | Read the user profile, balance, models, and groups |
| `api_key:read`, `api_key:reveal` | List API keys and retrieve complete values |
| `api_key:write` | Create or delete API keys |
| `wallet:write` | Check in when enabled by the site |

Password sign-in depends on the site's settings. If encrypted login or additional verification is required, complete sign-in on the site and use a site access token. Some compatible panels also accept session cookies. For model calls only, choose **API Key** and enter a model key.

Metapi reads key lists across pages. If the list is incomplete or a masked value cannot be verified, it keeps the local entry until the upstream deletion can be confirmed.

---

### Sub2API {#sub2api}

**Applicable platform:** Sub2API subscription-based relay platform

#### Site Configuration {#站点配置-5}

| Field | Description | Example |
|------|------|------|
| **Site Name** | Custom name | `Sub2API 订阅站` |
| **Site URL** | Sub2API deployment address | `https://sub2api.example.com` |
| **Platform Type** | Select `sub2api` | - |

#### Account Credentials {#账号凭证-4}

If the site allows email/password sign-in, select password sign-in in Sites and connections and enter the email address and password for that site. Metapi can renew the session when the upstream returns a `refresh_token`. If sign-in requires a TOTP code, bind an existing browser session.

To use a session, first find the site's session fields in your browser's developer tools:

![Sub2API authentication field example](./screenshots/sub2api-auth-f12.png)

Then return to the Metapi account addition screen:

![Sub2API Session configuration](./screenshots/sub2api-session-config.png)

Select Session mode, paste `auth_token`, and verify it. Optionally add `refresh_token` for automatic renewal and `token_expires_at` for the expiry timestamp in milliseconds. No user ID is required.

Sub2API has no standard check-in endpoint. Some sites support check-in presets. Expired and quota-exhausted keys are excluded from default selection. For proxy access alone, use API Key mode. If `GET /v1/models` is empty, check that the account has a usable user API key. Metapi can use it for model discovery.

---

### CLIProxyAPI / CPA {#cliproxyapi-cpa}

**Applicable platform:** Standard API providers such as CLIProxyAPI / CPA

#### Site Configuration {#站点配置-6}

| Field | Description | Example |
|------|------|------|
| **Site Name** | Custom name | `本地 CPA` |
| **Site URL** | Base URL exposed by CPA | `http://127.0.0.1:8317` |
| **Platform Type** | Select `cliproxyapi` | - |

#### Account Credentials {#账号凭证-5}

For sites like CPA, it is recommended to use **API Key** directly:

- Enter the key provided by CPA in the "API Token" field
- It is not recommended to treat it as a traditional panel site with check-in, balance query, and account login capabilities

#### Special Notes {#特殊说明-1}

- The local default address is commonly `http://127.0.0.1:8317`
- Remote instances may also be automatically recognized via URLs or response headers in the style of `cliproxy` / `cpa`
- Currently, the main supported features are **model discovery** and **proxy calls**
- Does not support username/password login, automatic check-in, or scraping of site balance / user information

---

## 🌐 Official API Endpoint Integration {#🌐-官方-api-端点接入}

### OpenAI {#openai}

**Applicable scenario:** Direct connection to the official OpenAI API or OpenAI-compatible endpoints

#### Site Configuration {#站点配置-7}

| Field | Description | Example |
|------|------|------|
| **Site Name** | Custom name | `OpenAI 官方` |
| **Site URL** | OpenAI API endpoint (**excluding** the `/v1` suffix) | `https://api.openai.com` |
| **Platform Type** | Select `openai` | - |
| **Proxy URL** | (Recommended) Configure a proxy to access OpenAI | `http://proxy.example.com:7890` |

#### Account Credentials {#账号凭证-6}

**Only API Key is supported:**

- Enter the following in the "API Token" field: `sk-proj-xxxxxxxxxxxxxx`
- Username/password login is not supported (OpenAI does not provide this interface)

#### Feature Limitations {#功能限制}

| Feature | Supported |
|------|----------|
| Model list retrieval | ✅ Supported (`/v1/models`) |
| Proxy calls | ✅ Supported |
| Balance query | ❌ Not supported (OpenAI has no public interface) |
| Automatic check-in | ❌ Not applicable |
| Account token management | ❌ Not applicable |

---

### OrcaRouter {#orcarouter}

**Applicable platform:** [OrcaRouter](https://www.orcarouter.ai) official OpenAI-compatible gateway

#### Site Configuration {#站点配置-8}

| Field | Description | Example |
|------|------|------|
| **Site Name** | Custom name | `OrcaRouter 网关` |
| **Site URL** | OrcaRouter API endpoint (**excluding** the `/v1` suffix) | `https://api.orcarouter.ai` |
| **Platform Type** | Select `orcarouter` | - |

#### Account Credentials {#账号凭证-7}

**API Key only:**

- Enter the following in the "API Token" field: `sk-orca-xxxxxxxxxxxxxx`
- Username/password login is not supported (OrcaRouter does not provide this interface).

#### Feature Limitations {#功能限制-1}

| Feature | Support |
|------|----------|
| Model list retrieval | ✅ Supported (`/v1/models`) |
| Proxy calls | ✅ Supported |
| Balance query | ❌ Not supported (OrcaRouter has no public API) |
| Automatic check-in | ❌ Not applicable |
| Account token management | ❌ Not applicable |

---

### Cheaper Inference {#cheaper-inference}

**Applicable platform:** [Cheaper Inference](https://cheaperinference.com) official OpenAI-compatible gateway

#### Site Configuration {#站点配置-9}

| Field | Description | Example |
|------|------|------|
| **Site Name** | Custom name | `Cheaper Inference 网关` |
| **Site URL** | Cheaper Inference API endpoint (**excluding** the `/v1` suffix) | `https://api.cheaperinference.com` |
| **Platform Type** | Select `cheaperinference` | - |

#### Account Credentials {#账号凭证-8}

**API Key only:**

- Enter the following in the "API Token" field: `ci_live_xxxxxxxxxxxxxx`
- Username/password login is not supported (Cheaper Inference does not provide this interface).

#### Feature Limitations {#功能限制-2}

| Feature | Support |
|------|----------|
| Model list retrieval | ✅ Supported (`/v1/models`) |
| Proxy calls | ✅ Supported |
| Balance query | ❌ Not supported (Cheaper Inference has no public API) |
| Automatic check-in | ❌ Not applicable |
| Account token management | ❌ Not applicable |

---

### Nodecode {#nodecode}

**Applicable platform:** [Nodecode](https://nodecode.ai/abliterated) official OpenAI-compatible gateway

#### Site Configuration {#nodecode-site-configuration}

| Field | Description | Example |
|------|------|------|
| **Site Name** | Custom name | `Nodecode Gateway` |
| **Site URL** | Nodecode API endpoint (**excluding** the `/v1` suffix) | `https://api.nodecode.ai` |
| **Platform Type** | Select `nodecode` | - |

#### Account Credentials {#nodecode-account-credentials}

**API Key only:**

- Enter the following in the "API Token" field: `sk-nc-xxxxxxxxxxxxxx`
- Username/password login is not supported (Nodecode does not provide this interface).

#### Feature Limitations {#nodecode-feature-limitations}

| Feature | Support |
|------|----------|
| Model list retrieval | ✅ Supported (`/v1/models`) |
| Proxy calls | ✅ Supported |
| Balance query | ❌ Not supported (Nodecode has no public API) |
| Automatic check-in | ❌ Not applicable |
| Account token management | ❌ Not applicable |

---

### Claude (Anthropic) {#claude-anthropic}

**Use case:** Direct connection to the Anthropic Claude API

#### Site Configuration {#站点配置-10}

| Field | Description | Example |
|------|------|------|
| **Site Name** | Custom name | `Claude 官方` |
| **Site URL** | Anthropic API endpoint | `https://api.anthropic.com` |
| **Platform Type** | Select `claude` | - |

#### Account Credentials {#账号凭证-9}

**API Key only:**

- Enter the following in the "API Token" field: `sk-ant-api03-xxxxxxxxxxxxxx`

#### Feature Limitations {#功能限制-3}

| Feature | Support |
|------|----------|
| Model list retrieval | ✅ Supported (built-in model catalog) |
| Proxy calls | ✅ Supported (automatic conversion between OpenAI ⇄ Claude formats) |
| Balance query | ❌ Not supported |
| Automatic check-in | ❌ Not applicable |
| Account token management | ❌ Not applicable |

**Protocol conversion:** Metapi automatically handles bidirectional conversion between OpenAI format and Claude Messages API format; downstream clients can use the OpenAI SDK to call Claude models.

---

### Gemini (Google) {#gemini-google}

**Use case:** Direct connection to the Google Gemini API

#### Site Configuration {#站点配置-11}

| Field | Description | Example |
|------|------|------|
| **Site Name** | Custom name | `Gemini 官方` |
| **Site URL** | Gemini API endpoint | `https://generativelanguage.googleapis.com` |
| **Platform Type** | Select `gemini` | - |

#### Account Credentials {#账号凭证-10}

**API Key only:**

- Enter the following in the "API Token" field: `AIzaSyxxxxxxxxxxxxxx`

#### Feature Limitations {#功能限制-4}

| Feature | Support |
|------|----------|
| Model list retrieval | ✅ Supported (`/v1beta/models`) |
| Proxy calls | ✅ Supported (automatic conversion between OpenAI ⇄ Gemini formats) |
| Balance query | ❌ Not supported |
| Automatic check-in | ❌ Not applicable |
| Account token management | ❌ Not applicable |

**Protocol conversion:** Metapi automatically handles bidirectional conversion between OpenAI format and Gemini `generateContent` API format.

---

## 🧩 Official Compatibility Presets (Recommended) {#🧩-官方兼容预设-推荐}

In addition to manually selecting the `openai` / `claude` platforms, the site editor now includes a set of **official presets**. These presets are better suited for:

- Connecting directly to official compatibility endpoints
- Automatically filling in the officially recommended URL
- Initializing with an API Key first, then adding recommended models
- Preserving the integration semantics so it is easier to know how to configure the next step after creating the site

### Currently Built-in Presets {#当前内置预设}

| Preset | Underlying Platform | Default URL | Recommendation |
|------|------|------|------|
| Alibaba Cloud CodingPlan / OpenAI | `openai` | `https://coding.dashscope.aliyuncs.com/v1` | Add the API Key first, then add the coding model |
| Alibaba Cloud CodingPlan / Claude | `claude` | `https://coding.dashscope.aliyuncs.com/apps/anthropic` | Suitable for direct connections from tools such as Claude Code |
| Zhipu Coding Plan / OpenAI | `openai` | `https://open.bigmodel.cn/api/coding/paas/v4` | Add the API Key first, then add the GLM coding model |
| Zhipu Coding Plan / Claude | `claude` | `https://open.bigmodel.cn/api/anthropic` | Currently, manually selecting the preset is more suitable |
| DeepSeek / OpenAI | `openai` | `https://api.deepseek.com/v1` | Suitable for directly connecting to DeepSeek's official compatible endpoint |
| DeepSeek / Claude | `claude` | `https://api.deepseek.com/anthropic` | Suitable for Claude-compatible usage |
| Moonshot(Kimi) / OpenAI | `openai` | `https://api.moonshot.cn/v1` | Suitable for Kimi's official OpenAI-compatible endpoint |
| Moonshot(Kimi) / Claude | `claude` | `https://api.moonshot.cn/anthropic` | Suitable for Claude-compatible usage |
| MiniMax / OpenAI | `openai` | `https://api.minimaxi.com/v1` | Add the API Key first |
| MiniMax / Claude | `claude` | `https://api.minimaxi.com/anthropic` | Suitable for Claude Code-compatible endpoints |
| ModelScope / OpenAI | `openai` | `https://api-inference.modelscope.cn/v1` | Suitable for compatible access to open-source coding models |
| ModelScope / Claude | `claude` | `https://api-inference.modelscope.cn` | Suitable for Claude-compatible access |
| Doubao Coding Plan / OpenAI | `openai` | `https://ark.cn-beijing.volces.com/api/coding/v3` | Suitable for the Volcengine Ark Coding Plan |
| Infinite Galaxy | `openai` | `https://infistar.cc/v1` | OpenAI-compatible endpoint; available models are determined by the current API Key's live model list |

#### Usage Tips {#使用建议}

1. After selecting a preset, keep the URL it auto-fills wherever possible
2. If you are only connecting a standard self-hosted gateway and do not want to retain the preset semantics, manually change it back to the generic `openai` / `claude`
3. For official presets, **do not mechanically remove `/v1` or `/anthropic`**; use the preset default values as the standard

---

## 🔐 OAuth Connection Setup {#🔐-oauth-连接接入}

For supported providers, credential selection, and authorization steps, see [OAuth management](./oauth.md).

---

## 🔧 Advanced Configuration {#🔧-高级配置}

### Site-Level Proxy {#站点级代理}

Each site can be configured with its own proxy, which takes precedence over the global `SYSTEM_PROXY_URL`:

```
站点专用代理 > 全局系统代理 > 直连
```

**How to Configure:**

1. On the site edit page, fill in the "Proxy URL" field
2. Format: `http://proxy-host:port` or `socks5://proxy-host:port`
3. Supports HTTP / HTTPS / SOCKS5 proxies

### Site Weight {#站点权重}

**Global Weight (`global_weight`):** Affects the routing probability of all channels under the site.

- Default: `1.0`
- Range: `0.1` ~ `10.0`
- Examples:
  - Set to `2.0` — the probability of this site channel being selected is doubled
  - Set to `0.5` — the probability of this site channel being selected is halved

**Configuration location:** Site edit page → Advanced settings → Global weight

### External check-in URL {#外部签到-url}

**Use case:** Some sites use a non-standard path for their check-in endpoint, or check-in needs to be triggered through an external service.

**How to configure:**

1. On the site edit page, fill in the "External check-in URL"
2. Metapi sends a POST request to that URL to perform the check-in
3. Account credentials are automatically included in the request headers

### API request address pool {#api-请求地址池}

Many sites today no longer use "a single URL for both the admin panel and `/v1/*` API requests."

Metapi currently supports separating these two layers:

- **Main site URL**: used for login, check-in, admin APIs, and system access token management
- **API request address pool**: used for actually forwarding model requests such as `/v1/*`, `/chat/completions`, `/responses`, etc.

Scenarios where filling in an API request address pool is appropriate:

1. The console address and the API gateway address are different
2. The same site has multiple API hosts and needs health-based failover
3. You want to keep the panel address unchanged and route only model traffic to a dedicated gateway

In simple terms:

```text
主站点 URL = 控制面
API 请求地址池 = 数据面
```

---

## 🔍 Automatic site detection {#🔍-站点自动检测}

Metapi supports automatic site type detection. The current detection priority is as follows:

### 1. Official preset detection {#_1-官方预设检测}

The following addresses are prioritized for recognition as official presets and return `initializationPresetId`:

| URL / Feature | Detection result |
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
> The Claude-compatible endpoint of Zhipu Coding Plan is currently not force-detected by URL; it is better suited for manually selecting a preset.

### 2. URL feature detection {#_2-url-特征检测}

Automatically detected based on keywords in the URL:

| URL feature | Detected as |
|----------|--------|
| `api.openai.com` | OpenAI |
| `api.anthropic.com` | Claude |
| `generativelanguage.googleapis.com` | Gemini |
| `chatgpt.com/backend-api/codex` | Codex |
| `127.0.0.1:8317` / `localhost:8317` / `cliproxy` | CLIProxyAPI / CPA |
| `anyrouter` | AnyRouter |
| `sub2api` | Sub2API |

### 3. Page title detection {#_3-页面标题检测}

Visit the site homepage and parse the `<title>` tag to identify the platform type.

### 4. API probing {#_4-api-探测}

Try each platform's characteristic endpoint in sequence:

- New API: `/api/status` returns `system_name`
- OpenAI: `/v1/models` returns a model list
- CPA: `/v0/management/openai-compatibility` returns compatibility information or a characteristic response header

**Manual specification:** If automatic detection fails, you can manually select the platform type when adding a site, or directly select an official preset.

---

## 📊 Account health status {#📊-账号健康状态}

Metapi automatically tracks the health status of each account:

| Status | Description | Trigger condition |
|------|------|----------|
| `healthy` | Healthy | Recent requests succeeded and balance is sufficient |
| `degraded` | Degraded | Some models are unavailable, or balance is insufficient |
| `unhealthy` | Unhealthy | Consecutive failures, or credentials expired |
| `disabled` | Disabled | Manually disabled or site disabled |

**Automatic recovery:** Accounts in the `unhealthy` status are retried periodically and automatically recover to `healthy` after success.

---

## 📰 Site Announcements {#📰-站点公告}

Metapi periodically fetches announcements from connected sites and, upon first discovery, writes them to in-app notifications and the "Site Announcements" page.

Currently supported announcement sources:

- `new-api`: Reads site-wide announcements from `/api/notice`
- `sub2api`: Reads the announcement list from `/api/v1/announcements`

Behavior conventions:

1. An announcement discovered for the first time triggers one Metapi notification.
2. Already saved announcements are only updated locally when synced again.
3. Announcement APIs that require login state, such as `sub2api`, preferentially use the session token of an enabled account under the site.
4. Clearing the "Site Announcements" page only affects the Metapi local database.

---

## 🛠️ Troubleshooting {#🛠️-故障排查}

### Problem: Cannot retrieve the model list after adding a site {#问题-添加站点后无法获取模型列表}

**Possible causes:**

1. Incorrect site URL
   - General platforms usually require the root address; the `/v1` that should not be included is mistakenly appended.
   - Official presets are the opposite: **do not** manually remove the `/v1` / `/anthropic` / `/api/coding/...` automatically included by the preset.
2. Network unreachable (check proxy configuration or firewall)
3. Invalid credentials (revalidate username/password, Session, or API Key)
4. The main site URL differs from the actual API request address, but the API request address pool has not been configured.

**Solution:**

- Click "Test Connection" on the site details page.
- Check the error message in "Event Logs".
- Check request details in "Proxy Logs".

### Problem: New API account prompts "New-API-User header required" {#问题-new-api-账号提示「需要-new-api-user-头」}

**Cause:** This site is a New API derivative and requires a User ID.

**Solution:**

1. Metapi automatically detects the User ID; manual configuration is usually unnecessary.
2. If automatic detection fails, manually fill it in under "Extra Config" on the account edit page:

   ```json
   {
     "platformUserId": 12345
   }
   ```

### Problem: Why does CPA have no account login, check-in, or balance refresh? {#问题-cpa-为什么没有账号登录、签到、余额刷新}

**Cause:** `cliproxyapi` / CPA is treated as a standard API provider in Metapi, focusing on model discovery and proxy calls, not as a traditional panel site.

**Solution:**

- Use API Key mode directly.
- Do not troubleshoot using the "username/password login + automatic check-in" approach.

### When should I use OAuth instead of Account Management? {#问题-什么时候不该再用账号管理-而应该去-oauth-管理}

Choose the entry point using the [credential and use-case comparison](./oauth.md#和普通站点-api-key-的区别).

### Problem: Check-in failed {#问题-签到失败}

**Possible causes:**

1. Credentials expired (the Access Token has expired)
2. The site's check-in endpoint has changed
3. Already checked in (some sites limit check-in to once per day)

**Solution:**

- Check the failure reason in "Check-in Records".
- Try logging in again to obtain new credentials.
- Configure an "External Check-in URL" to use an alternate check-in method.

### Problem: Balance display is inaccurate {#问题-余额显示不准确}

**Cause:** Different platforms use different balance units.

**Notes:**

- New API balances and quota rewards use the site’s `quota_per_unit`, with 500000 as the fallback for missing or invalid values.
- OpenAI / Claude / Gemini / CPA: Official or compatible APIs usually have no balance query endpoint and are displayed as `N/A`

---

## Choosing credentials {#凭证选择建议}

| Scenario | Recommended credential type | Reason |
|------|-------------|------|
| Personal site, needs full functionality | Username/password / Access Token | Supports automatic check-in and account token management |
| Shared account, read-only permission | Access Token | Avoid password leakage |
| Only for model calls | API Token | Principle of least privilege |
| Native provider account | [OAuth](./oauth.md) | The provider authorizes and refreshes the connection |

---

## 🔗 Related Documentation {#🔗-相关文档}

- [Configuration](./configuration.md) — Environment variables and route parameters
- [OAuth management](./oauth.md) — Account authorization and reauthorization
- [Client Integration](./client-integration.md) — Downstream application configuration
- [FAQ](./faq.md) — Troubleshooting and optimization suggestions
