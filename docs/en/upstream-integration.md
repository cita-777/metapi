# 🔌 Upstream Integration Guide {#🔌-上游接入指南}

This document explains in detail how to connect different types of AI relay stations, official compatible endpoints, and OAuth connections to Metapi.

[Back to Documentation Center](./README.md)

---

## Overview {#概述}

Metapi currently supports three types of upstream integration:

1. **Relay aggregation platforms** — New API / One API / OneHub / DoneHub / Veloera / AnyRouter / Sub2API / CPA, etc.
2. **Official API endpoints** — OpenAI / Claude (Anthropic) / Gemini (Google) direct connections
3. **Official presets and OAuth connections** — official compatible endpoints such as Coding Plan / DeepSeek / Moonshot / MiniMax / ModelScope / Infinite Galaxy, as well as browser authorization login for Codex / Claude / Gemini CLI / Antigravity

Among these:

- **Platform type** determines protocol adaptation and management capabilities
- **Official presets** still run on platforms such as `openai` / `claude`, but automatically populate the official address and recommended models
- **OAuth connections** are not created by manually entering an account and password in "Site Management"; instead, they are authorized separately in "OAuth Management"

Each integration method is slightly different; this document explains them by type.

---

## 🎯 Quick Integration Workflow {#🎯-快速接入流程}

### General Steps {#通用步骤}

1. **Log in to the admin console** — Visit `http://your-metapi-host:4000` and log in with `AUTH_TOKEN`
2. **Go to Site Management** — Click "Site Management" in the left sidebar
3. **Add a site** — Click the "Add Site" button
4. **Fill in site information** — Fill in the corresponding fields based on the site type; if it is an official endpoint, you can also select a preset directly
5. **Add a connection** — Continue by adding an account or API Key according to your scenario, or go to "OAuth Management" to authorize
6. **Verify the connection** — The system automatically verifies account availability and retrieves the model list

### Decide Which Path to Take at a Glance {#一句话判断该走哪条路}

| What you have | Recommended entry point | Recommended method |
|------|------|------|
| An aggregation site with an admin panel | Site Management | Add a site first, then add an account / Session |
| A compatible endpoint with only Base URL + API Key | Site Management | Add a site first, then add an API Key |
| An official Coding / API compatible endpoint | Site Management | Select an official preset directly |
| A provider account for Codex / Claude / Gemini CLI / Antigravity | OAuth Management | Authorize directly in the browser |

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

#### Account Credential Types {#账号凭证类型}

New API supports three credential types:

##### 1. Username and Password Login (Recommended for AnyRouter) {#_1-用户名密码登录-推荐-anyrouter-使用}

- **Applicable scenario:** Full account permissions are available, and automatic check-in, balance queries, and account token management are needed
- **How to fill in:**
  - Username: `your-username`
  - Password: `your-password`
- **Automatically retrieved:** The system automatically logs in and retrieves the Access Token and account token

##### 2. Access Token / Session Cookie {#_2-access-token-session-cookie}

- **Applicable scenario:** You already have login credentials and do not need a password
- **How to fill in:**
  - Enter either of the following formats in the "Access Token" field:
    - Session Cookie: **(Least recommended)**
    - Can be obtained via browser F12 ![Getting Session Cookie](./screenshots/session-cookie-f12.png)
    - It is generally in the following format: `session=MTczNjQxMjM0NXxEdi1CQUFFQ180SUFBUkFCRUFBQVB2LUNBQUVHYzNSeWFXNW5EQThBRFhObGMzTnBiMjVmZEdGaWJHVUdjM1J5YVc1bkRBSUFBQT09fGRlYWRiZWVmMTIzNDU2Nzg5MGFiY2RlZjEyMzQ1Njc4OTBhYmNkZWY=`
    - System access token and user ID **(Recommended for New API sites other than AnyRouter)**
    - ![](./screenshots/account-management.png)
- **Automatic parsing:** The system automatically identifies the credential type and extracts user information

##### 3. API Key (Proxy Only) {#_3-api-key-仅代理}

- **Applicable scenario:** Used only for model calls; features such as balance management and automatic check-in are not needed
- **How to fill in:**
  - Enter the following in the "API Token" field: `sk-xxxxxxxxxxxxxx`
- **Limitations:** Features such as check-in, balance refresh, and account token management are unavailable

#### Special Notes {#特殊说明}

**Automatic User ID Detection:** New API usually requires fields such as `New-API-User` / `Veloera-User` / `voapi-user` in request headers. Metapi automatically:

1. Decodes the User ID from the JWT Token
2. Extracts the User ID from the Session Cookie (supports Gob encoding parsing)
3. Verifies availability by probing common ID ranges

If the ID cannot be obtained by any of the above methods, the user must obtain it manually.

**Shield Bypass:** Automatically handles JS challenges from Alibaba Cloud Shield / Cloudflare (`acw_sc__v2` / `cdn_sec_tc`), with no manual configuration required.

---

### One API {#one-api}

**Applicable platforms:** Original One API and compatible branches

#### Site Configuration {#站点配置-1}

| Field | Description | Example |
|------|------|------|
| **Site Name** | Custom name | `One API 主站` |
| **Site URL** | One API deployment address | `https://oneapi.example.com` |
| **Platform Type** | Select `one-api` | - |

#### Account Credentials {#账号凭证}

One API supports the same three credential types as New API (username and password / Access Token / API Key), with the same configuration method.

---

### OneHub {#onehub}

**Applicable platforms:** OneHub (an enhanced branch of One API)

#### Site Configuration {#站点配置-2}

| Field | Description | Example |
|------|------|------|
| **Site Name** | Custom name | `OneHub 站点` |
| **Site URL** | OneHub deployment address | `https://onehub.example.com` |
| **Platform Type** | Select `one-hub` | - |

#### Account Credentials {#账号凭证-1}

OneHub inherits One API's credential system and supports three methods: username/password, Access Token, and API Key.

**Additional feature:** OneHub supports Token groups (`token_group`), and Metapi will automatically recognize and preserve the group information.

---

### DoneHub {#donehub}

**Applicable platform:** DoneHub (enhanced fork of OneHub)

#### Site Configuration {#站点配置-3}

| Field | Description | Example |
|------|------|------|
| **Site Name** | Custom name | `DoneHub 站点` |
| **Site URL** | DoneHub deployment address | `https://donehub.example.com` |
| **Platform Type** | Select `done-hub` | - |

#### Account Credentials {#账号凭证-2}

DoneHub is fully compatible with OneHub's credential system, and the configuration method is the same. The location for obtaining the DoneHub token is shown in the figure below:![DoneHub token location](./screenshots/donehub-token.png)

---

### Veloera {#veloera}

**Applicable platform:** Veloera API gateway

#### Site Configuration {#站点配置-4}

| Field | Description | Example |
|------|------|------|
| **Site Name** | Custom name | `Veloera 网关` |
| **Site URL** | Veloera deployment address | `https://veloera.example.com` |
| **Platform Type** | Select `veloera` | - |

#### Account Credentials {#账号凭证-3}

Veloera is based on the New API architecture and supports the same credential types. Special notes:

- Veloera requires the `Veloera-User` request header, which Metapi will add automatically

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

Sub2API commonly uses a short-lived JWT session mechanism, which differs considerably from traditional NewAPI sites. Add it by following the steps below:

First, go to the relay site, press F12, and open the following interface:

![Sub2API authentication field example](./screenshots/sub2api-auth-f12.png)

Then return to the Metapi account addition screen:

![Sub2API Session configuration](./screenshots/sub2api-session-config.png)

1. In "Credential Mode", select Session mode, and paste the `auth_token`, `refresh_token`, and `token_expires_at` fields from the F12 interface respectively for verification. No user ID configuration is required.
2. Do not use username/password login; Metapi does not support logging in on behalf of Sub2API.
3. Sub2API is typically used on a subscription basis and does not support check-in; if you only care about proxy calls, you can also switch directly to API Key mode.
4. If `GET /v1/models` is empty, first confirm that a usable user API Key already exists under this account; Metapi will then try to use it to discover models.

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

Some providers are better authorized directly in **OAuth Management** in the left sidebar rather than by manually entering credentials in "Site Management → Account Management".

### Providers Currently Recommended for OAuth {#当前推荐走-oauth-的-provider}

| Provider | Corresponding Platform | Automatically Created Site Name | Notes |
|------|------|------|------|
| Codex | `codex` | `ChatGPT Codex OAuth` | Authorize a Codex account directly |
| Claude | `claude` | `Anthropic Claude OAuth` | Authorize a Claude / Anthropic account directly |
| Gemini CLI | `gemini-cli` | `Google Gemini CLI OAuth` | Supports browser authorization; Project ID is optional |
| Antigravity | `antigravity` | `Google Antigravity OAuth` | Suitable for Antigravity provider login |

#### When to Use OAuth {#什么时候应该走-oauth}

- You are connecting to the provider's own account, not an ordinary panel site
- You do not want to manually enter a Cookie / Session / API Key
- You want subsequent refreshes and rebinding to continue through the provider's official authorization flow

#### Usage Tips {#使用建议-1}

1. Go to **OAuth Management** in the left sidebar
2. Select the corresponding provider to start authorization
3. For remote deployments, follow the page prompts to use an SSH tunnel or manually fill in the callback URL
4. After authorization succeeds, Metapi automatically creates or reuses the corresponding site and connection

For the complete flow, see [OAuth Management](./oauth.md).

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
| `donehub` / `done-hub` | DoneHub |
| `onehub` / `one-hub` | OneHub |
| `veloera` | Veloera |
| `sub2api` | Sub2API |

### 3. Page title detection {#_3-页面标题检测}

Visit the site homepage and parse the `<title>` tag to identify the platform type.

### 4. API probing {#_4-api-探测}

Try each platform's characteristic endpoint in sequence:

- New API: `/api/status` returns `system_name`
- One API: `/api/status` returns a specific structure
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
- `done-hub`: Reads site-wide announcements from `/api/notice`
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

### Problem: When should you stop using account management and go to OAuth management instead? {#问题-什么时候不该再用账号管理-而应该去-oauth-管理}

**Cause:** You are connecting not a regular panel site but the provider's own authorized account.

**Solution:**

- For connections such as Codex / Claude / Gemini CLI / Antigravity, go directly to **OAuth Management** on the left.
- Do not repeatedly try Cookie / Session / API Key fallback in account management.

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

- New API series: The balance unit is "USD"; internally stored as `quota / 500000`
- OpenAI / Claude / Gemini / CPA: Official or compatible APIs usually have no balance query endpoint and are displayed as `N/A`

---

## 📝 Best Practices {#📝-最佳实践}

### 1. Credential selection recommendations {#_1-凭证选择建议}

| Scenario | Recommended credential type | Reason |
|------|-------------|------|
| Personal site, needs full functionality | Username/password / Access Token | Supports automatic check-in and account token management |
| Shared account, read-only permission | Access Token | Avoid password leakage |
| Only for model calls | API Token | Principle of least privilege |
| Provider native account | OAuth | Better suited for subsequent refresh, rebinding, and unified management |

### 2. Site naming convention {#_2-站点命名规范}

Use clear naming rules for easier management:

```text
[平台类型] - [站点特征] - [用途]
```

Examples:

- `New API - 主站 - 生产环境`
- `OneHub - 备用 - 测试`
- `OpenAI - 官方 - 高优先级`
- `CPA - 本地 - 调试`

### 3. Proxy configuration strategy {#_3-代理配置策略}

- **Accessing OpenAI / Claude / Gemini / some OAuth providers from mainland China:** A proxy is usually required.
- **Domestic relay stations:** A proxy is usually not required.
- **Overseas relay stations:** Choose based on network conditions.
- **Remote OAuth deployment:** In addition to a proxy, also consider callback port connectivity.

### 4. Regular maintenance {#_4-定期维护}

- **Weekly checks:** Account health status and balance alerts.
- **Monthly cleanup:** Disable sites and accounts that have been unavailable for a long time.
- **Credential rotation:** Regularly update Access Tokens and API Keys.
- **Official preset sites:** When adding models, remember to update recommended models and the API request address pool.

---

## 🔗 Related Documentation {#🔗-相关文档}

- [Configuration](./configuration.md) — Environment variables and route parameters
- [OAuth Management](./oauth.md) — Codex / Claude / Gemini CLI / Antigravity authorization integration
- [Client Integration](./client-integration.md) — Downstream application configuration
- [FAQ](./faq.md) — Troubleshooting and optimization suggestions

---

## 💡 Tips {#💡-提示}

- After adding a site, the system automatically discovers available models and generates a routing table; no manual configuration is required.
- Supports connecting multiple sites of the same type at the same time (e.g., multiple New API instances).
- After a site is disabled, all associated accounts and routing channels are automatically disabled.
- Deleting a site cascades to all associated accounts, Tokens, and routing configurations; proceed with caution.
- If you see the "Official Preset" prompt after a site is created successfully, follow its suggested next step; it is usually easier.
