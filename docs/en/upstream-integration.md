# 🔌 Upstream Integration Guide {#🔌-上游接入指南}

This document explains in detail how to integrate different types of AI relay stations, officially compatible endpoints, and OAuth connections with Metapi.

---

## Overview {#概述}

Metapi currently supports three types of upstream integrations:

1. **Relay aggregation platforms** — New API / AnyRouter / Sub2API / CPA, etc.
2. **Official API endpoints** — Direct connections to OpenAI / Claude (Anthropic) / Gemini (Google)
3. **Official presets and OAuth connections** — Compatible endpoints such as Coding Plan / DeepSeek / Kimi / MiniMax / ModelScope / Infinity Galaxy, as well as account authorization permitted by providers

Of these:

- **Platform type** determines protocol adaptation and management capabilities.
- **Official presets** populate the site URL and platform type. When creating a connection, some presets retrieve the upstream model list, while others prepopulate recommended models.

Each integration method is slightly different. This document explains them by type.

---

## 🎯 Quick Integration Process {#🎯-快速接入流程}

### General Steps {#通用步骤}

1. **Log in to the admin panel** — Visit `http://your-metapi-host:4000` and log in using `AUTH_TOKEN`.
2. **Open the site list** — In 2.x, select “Sites and connections”; in 1.x, select “Site Management.”
3. **Add a site** — Click the “Add site” button.
4. **Enter site information** — Fill in the fields for the site type. For official endpoints, you can also select a preset directly.
5. **Add a connection** — In 2.x, select “Add connection” within the site. In 1.x, add a panel account under “Connections,” or select “Add Key” on an existing site. For subscription accounts, first check the [provider’s authorization scope](./oauth.md#当前支持的-provider).
6. **Verify the connection** — Check the discovered models, or verify the manually entered models if you skip model-list validation.

### A quick way to decide which path to take {#一句话判断该走哪条路}

| What you have | Recommended entry point | Recommended method |
|------|------|------|
| An aggregator site with an admin panel | Sites and connections (2.x) or Site Management (1.x) | Add the site first, then add an account / Session |
| Only a compatible endpoint’s Base URL + API Key | Sites and connections (2.x) or Site Management (1.x) | Add the site first, then add an API Key |
| An official Coding / API-compatible endpoint | Sites and connections (2.x) or Site Management (1.x) | First check the permitted usage scope, then select the [corresponding preset](#当前内置预设) |
| A Provider account | [OAuth management](./oauth.md) | Authorize only after confirming the usage is permitted |

---

## 📦 Integrating Relay Aggregation Platforms {#📦-中转聚合平台接入}

### New API {#new-api}

**Supported platforms:** New API and its derivatives (AnyRouter, VO-API, Super-API, RIX-API, Neo-API, etc.)

When integrating AnyRouter, select **New API**. Existing sites and connections do not need to be added again. When creating a new Payload rule, selecting `new-api` matches all New API sites. Previously saved `anyrouter` rules will continue to match only the original sites.

If you need to downgrade, restore the pre-upgrade database, `data`, and `runtime` backups together. Replacing only the program version will cause the old version to treat converted sites as regular New API sites, breaking existing `anyrouter` Payload rules, including filtering rules.

#### Site Configuration {#站点配置}

| Field | Description | Example |
|------|------|------|
| **Site name** | A custom name for easy identification | `我的 New API` |
| **Site URL** | New API deployment address (**without** the `/v1` suffix) | `https://api.example.com` |
| **Platform type** | Select `new-api` | - |
| **Proxy URL** | (Optional) A proxy address dedicated to this site | `http://proxy.example.com:7890` |
| **Use system proxy** | Whether to use the global `SYSTEM_PROXY_URL` | Off by default |

#### Account Credential Types {#账号凭证类型}

For long-term site management, we recommend selecting a **site-level access token** and creating a personal access token in the site’s security settings. Newer New API `nap_` tokens do not require a separate user ID. Select permissions according to the features you want to use.

| Permission | Purpose |
|---|---|
| `profile:read` | Verify the account and read the balance, models, and groups |
| `api_key:read`, `api_key:reveal` | Read the token list and full Keys |
| `api_key:write` | Create and delete API Keys on the site |
| `wallet:write` | Check in when check-ins are enabled on the site |

Email and password login depends on the site’s settings. If the site requires encrypted login or secondary confirmation, log in to the site first, then use a personal access token. Some compatible panels also accept session Cookies. If you only need model calls, select **API Key** and enter a model-access Key issued by the site.

Metapi reads tokens in batches. Once it finds the target, it submits a deletion request to the upstream service using the token’s index. If the target cannot be found after multiple pages, the list is incomplete, or the masked value cannot be verified, Metapi keeps the local record so you can check it and retry. A token can be confirmed as no longer existing only when a single response covers the complete list.

When the panel explicitly reports that a token has expired or its quota is exhausted, Metapi pauses use of that token. Tokens that were originally enabled are automatically re-enabled once a later sync confirms they are available again. Tokens manually disabled by the user, tokens that were unavailable on their first sync, and tokens whose status cannot be confirmed are not automatically re-enabled.

---

### Sub2API {#sub2api}

**Supported platform:** Sub2API subscription-based relay platform

#### Site Configuration {#站点配置-1}

| Field | Description | Example |
|------|------|------|
| **Site name** | A custom name | `Sub2API 订阅站` |
| **Site URL** | Sub2API deployment address | `https://sub2api.example.com` |
| **Platform type** | Select `sub2api` | - |

#### Account Credentials {#账号凭证}

If the site allows email and password login, select email and password when adding a connection, then enter the email address and password for that site. When the upstream service returns `refresh_token`, Metapi can automatically renew the session. If login requires a TOTP one-time code, bind an already logged-in browser session.

When using a Session, first check the session fields for the site in your browser’s developer tools:

![Sub2API authentication field example](./screenshots/sub2api-auth-f12.png)

Then return to the account-adding screen in Metapi:

![Sub2API Session configuration](./screenshots/sub2api-session-config.png)

Select Session credential mode, paste `auth_token`, then verify. Optionally fill in `refresh_token` to enable automatic renewal, and `token_expires_at` for an optional timestamp in milliseconds. You do not need to enter a user ID.

Sub2API does not have a unified native check-in endpoint. Some sites support check-in through presets. Expired or exhausted Keys will not be selected as the default token. If you only need proxy calls, you can use API Key mode directly. If `GET /v1/models` is empty, confirm that the account already has a usable user API Key. Metapi will try to use it to discover models.

---

### CLIProxyAPI / CPA {#cliproxyapi-cpa}

**Applicable platforms:** Standard API providers such as CLIProxyAPI / CPA

#### Site configuration {#站点配置-2}

| Field | Description | Example |
|------|------|------|
| **Site name** | Custom name | `本地 CPA` |
| **Site URL** | Base URL exposed by CPA | `http://127.0.0.1:8317` |
| **Platform type** | Select `cliproxyapi` | - |

#### Account credentials {#账号凭证-1}

For sites such as CPA, using an **API Key** directly is recommended:

- Enter the key provided by CPA in the “API Token” field.
- Do not treat it as a traditional panel site that supports check-ins, balance queries, or account login.

#### Special notes {#特殊说明}

- The common default local address is `http://127.0.0.1:8317`.
- Remote instances may also be detected automatically through URLs in the `cliproxy` / `cpa` style or through response headers.
- The current focus is on **model discovery** and **proxy calls**.
- Username and password login, automatic check-ins, and site balance / user information retrieval are not supported.

---

## 🌐 Connecting to Official API Endpoints {#🌐-官方-api-端点接入}

### OpenAI {#openai}

**Use case:** Connect directly to the official OpenAI API or an OpenAI-compatible endpoint

#### Site configuration {#站点配置-3}

| Field | Description | Example |
|------|------|------|
| **Site name** | Custom name | `OpenAI 官方` |
| **Site URL** | OpenAI API endpoint (**without** the `/v1` suffix) | `https://api.openai.com` |
| **Platform type** | Select `openai` | - |
| **Proxy URL** | (Recommended) Configure a proxy to access OpenAI | `http://proxy.example.com:7890` |

#### Account credentials {#账号凭证-2}

**API Key only:**

- Enter `sk-proj-xxxxxxxxxxxxxx` in the “API Token” field.
- Username and password login is not supported (OpenAI does not provide this endpoint).

#### Feature limitations {#功能限制}

| Feature | Support |
|------|----------|
| Fetch model list | ✅ Supported (`/v1/models`) |
| Proxy calls | ✅ Supported |
| Balance queries | Metapi does not yet support balance queries |
| Automatic check-in | ❌ Not applicable |
| Account token management | ❌ Not applicable |

---

### OpenRouter {#openrouter}

Select the **OpenRouter** preset. The platform identifier is `openrouter`. Entering `openrouter.ai`, `https://openrouter.ai/api`, or a complete address will use `https://openrouter.ai/api/v1`. Sites already added as OpenAI-compatible interfaces retain their existing configuration.

| Credential you have | How to add it | What you can do after saving |
|---|---|---|
| Regular API Key | Enter it in “API Key” | Discover available models, forward requests, and view account balance and cumulative spending if permitted |
| Management key | Enter it in “Management key” | Query balance and cumulative spending, and create or manage existing model keys |

The management key is for management only. **“Automatically create a model key” is checked by default. Saving will add a model key named `metapi` to your OpenRouter account.** You can enter a USD spending limit greater than zero; leave it blank for no limit. After unchecking the option, you can create a key at any time in “Account tokens”, or paste in your own complete model key.

- Automatically created model keys are enabled and set as the default. To restrict the available models, go to “Account tokens” in V2g after creation and configure the model scope. Alternatively, disable automatic creation, specify the scope directly on the V2g token page, and create a key there.
- When creating a model key through the management interface, both automatic creation of `POST /api/accounts` and creation of `POST /api/account-tokens` require a UUID-format `creationId`. Use a new UUID for each new operation and reuse the same value when retrying. It is not required when registering a management key or pasting an existing key.
- OpenRouter returns the complete key only once, upon successful creation. Metapi saves it before discovering models. If the creation result is unclear, first check the [OpenRouter Keys page](https://openrouter.ai/settings/keys) to avoid creating a duplicate. If model discovery fails, you can refresh the models directly.
- Regular sync skips OpenRouter. Enable/disable, remove, and bulk actions in the token list affect only local records.
- The balance is the account’s total credit minus cumulative spending, in USD, and may be negative. Restricted promotional credits are calculated separately and are not included in this balance. If an organization account reports that it lacks balance permissions, use a management key to query the balance. If a query fails, the last balance is retained; proxy status is unaffected.
- The dashboard sums balances by connection. To avoid counting the same wallet’s balance multiple times, add its multiple Keys under the same management connection.
- `GET /api/v1/models/user` reads the text chat models available to the current model Key, retaining their complete model names and context lengths. Proxying supports Chat, Messages, and Responses. Fixed input and output prices are shown per million tokens. Variable prices, prices that cannot be converted, and additional per-request charges are not quoted as fixed prices. If unit prices are unavailable, usage logs continue to use the gateway’s general usage estimate; actual charges are determined by OpenRouter.

#### Manage existing Keys {#管理已有-key}

In “Account tokens”, open “Manage upstream keys” and select an enabled OpenRouter management connection. The list includes disabled and expired Keys. You can search by name or masked key and review upstream status, USD limit, reset period, amount used, remaining balance, expiration time, and local status. Organization-level management keys show only the default workspace; workspace-level management keys show only their associated workspace. The list is read only when you open it, switch connections, or refresh it manually.

- **Use locally**. Select an available Key and paste the full saved value. The server validates its type and compares the [Key’s SHA-256 digest](https://openrouter.ai/docs/guides/overview/auth/oauth#deep-link-to-the-users-key). Keys pasted through other entry points are also matched exactly in the list. The full value cannot be recovered from the name or mask alone.
- **Change the limit**. Leave the field blank to submit nothing; enter `0` to set it to zero dollars, or click “No limit” to remove the limit. Any other amount must be at least $0.000001 and less than $1,000,000. Saving changes only the amount; the existing reset period and other settings remain unchanged.
- **Disable and enable**. When you disable or delete an upstream Key here, Metapi disables the associated local tokens and stops using them to forward requests. If you make changes separately in OpenRouter or the Key has expired, click “Refresh list” to sync the status. After restoring the upstream Key, you must enable the disabled local tokens separately in the token list.
- **Delete an upstream Key**. Verify the name before confirming. If the upstream name has changed, reopen the list and verify it before deleting. Deletion cannot be undone, and other programs using the Key will also stop working. The local record will remain and can be removed separately. The management Key used for the current connection is protected.
- Closing the management window does not cancel submitted operations. If you see “Result not confirmed” or “Upstream operation completed; local status not synced,” click “Refresh list” to verify, and continue only after the list loads successfully. In the latter case, only the local status needs syncing; do not resubmit the upstream change. Reopen the list after switching connection identities or when the list has expired.

If you see “Local status not synced” after disabling an upstream Key, **first refresh the list and confirm that the local token is disabled, then restore the Key in OpenRouter**. Refreshing only checks the current upstream status. If you restore the upstream Key before refreshing, the local token that was originally enabled will remain enabled, so you do not need to enable it again.

For interface fields, see the [OpenRouter OpenAPI](https://openrouter.ai/openapi.json).

---

### OrcaRouter {#orcarouter}

**Supported platform:** [OrcaRouter](https://docs.orcarouter.ai/integrations/overview) official OpenAI-compatible gateway

#### Site configuration {#站点配置-4}

| Field | Description | Example |
|------|------|------|
| **Site name** | Custom name | `OrcaRouter 网关` |
| **Site URL** | OrcaRouter API endpoint (you can also use the `/v1` address from the presets) | `https://api.orcarouter.ai` |
| **Platform type** | Select `orcarouter` | - |

#### Account credentials {#账号凭证-3}

**API Key only:**

- Enter `sk-orca-xxxxxxxxxxxxxx` in the “API Token” field.
- Username and password login is not supported (OrcaRouter does not provide this interface).

#### Feature limitations {#功能限制-1}

| Feature | Support |
|------|----------|
| Fetch model list | ✅ Supported (`/v1/models`) |
| Proxy requests | ✅ Supported |
| Balance lookup | Metapi does not yet support balance lookup |
| Automatic check-in | ❌ Not applicable |
| Account token management | ❌ Not applicable |

---

### Cheaper Inference {#cheaper-inference}

**Supported platform:** [Cheaper Inference](https://cheaperinference.com) official OpenAI-compatible gateway

#### Site configuration {#站点配置-5}

| Field | Description | Example |
|------|------|------|
| **Site name** | Custom name | `Cheaper Inference 网关` |
| **Site URL** | Cheaper Inference API endpoint (you can also use the `/v1` address from the presets) | `https://api.cheaperinference.com` |
| **Platform type** | Select `cheaperinference` | - |

#### Account credentials {#账号凭证-4}

**API Key only:**

- Enter `ci_live_xxxxxxxxxxxxxx` in the “API Token” field.
- Username and password login is not supported (Cheaper Inference does not provide this interface).

#### Feature limitations {#功能限制-2}

| Feature | Support |
|------|----------|
| Fetch model list | ✅ Supported (`/v1/models`) |
| Proxy requests | ✅ Supported |
| Balance lookup | Metapi does not yet support balance lookup |
| Automatic check-in | ❌ Not applicable |
| Account token management | ❌ Not applicable |

---

### Nodecode {#nodecode}

**Supported platform:** [Nodecode](https://nodecode.ai/docs/cyber-litellm) official OpenAI-compatible gateway

#### Site configuration {#站点配置-6}

| Field | Description | Example |
|------|------|------|
| **Site name** | Custom name | `Nodecode 网关` |
| **Site URL** | Nodecode API endpoint (you can also use the `/v1` address from the presets) | `https://api.nodecode.ai` |
| **Platform type** | Select `nodecode` | - |

#### Account credentials {#账号凭证-5}

**API Key only:**

- Enter `sk-nc-xxxxxxxxxxxxxx` in the “API Token” field.
- Username and password login is not supported (Nodecode does not provide this interface).

#### Feature limitations {#功能限制-3}

| Feature | Support |
|------|----------|
| Fetch model list | ✅ Supported (`/v1/models`) |
| Proxy requests | ✅ Supported |
| Balance lookup | Metapi does not yet support balance lookup |
| Automatic check-in | ❌ Not applicable |
| Account token management | ❌ Not applicable |

---

### Claude (Anthropic) {#claude-anthropic}

**Use case:** Direct connection to the Anthropic Claude API

#### Site configuration {#站点配置-7}

| Field | Description | Example |
|------|------|------|
| **Site name** | Custom name | `Claude 官方` |
| **Site URL** | Anthropic API endpoint | `https://api.anthropic.com` |
| **Platform type** | Select `claude` | - |

#### Account credentials {#账号凭证-6}

**API Key only:**

- Enter `sk-ant-api03-xxxxxxxxxxxxxx` in the “API Token” field.

#### Feature limitations {#功能限制-4}

| Feature | Support |
|------|----------|
| Fetch model list | ✅ Supported (`/v1/models`) |
| Proxy requests | ✅ Supported (automatically converts between OpenAI and Claude formats) |
| Balance lookup | ❌ Not supported |
| Automatic check-in | ❌ Not applicable |
| Account token management | ❌ Not applicable |

**Protocol conversion:** Metapi automatically handles bidirectional conversion between OpenAI format and the Claude Messages API format, allowing downstream clients to call Claude models using the OpenAI SDK.

---

### Gemini (Google) {#gemini-google}

**Use case:** Connect directly to the Google Gemini API

#### Site configuration {#站点配置-8}

| Field | Description | Example |
|------|------|------|
| **Site name** | Custom name | `Gemini 官方` |
| **Site URL** | Gemini API endpoint | `https://generativelanguage.googleapis.com` |
| **Platform type** | Select `gemini` | - |

#### Account credentials {#账号凭证-7}

**API Key only:**

- Enter this in the “API Token” field: `AIzaSyxxxxxxxxxxxxxx`

#### Feature limitations {#功能限制-5}

| Feature | Supported |
|------|----------|
| Fetch model list | ✅ Supported (`/v1beta/models`) |
| Proxy calls | ✅ Supported (automatically converts between OpenAI ⇄ Gemini formats) |
| Balance inquiry | ❌ Not supported |
| Automatic check-in | ❌ Not applicable |
| Account token management | ❌ Not applicable |

**Protocol conversion:** Metapi automatically handles bidirectional conversion between OpenAI format and the Gemini `generateContent` API format.

---

## 🧩 Official Compatibility Presets {#🧩-官方兼容预设}

In 2.x, select “Add site” → “Popular services” and verify the automatically populated URL and platform type. When adding a connection with an API Key, **Read list** queries the upstream provider for models, while **Pre-fill recommendations** skips list validation; you can edit the models in “Advanced settings”. The models and protocols that actually work depend on the authorization granted by the upstream provider. A model appearing in the catalog does not mean it is included in your current plan.

Coding plans have usage restrictions; adding a preset does not expand your authorization. For self-built applications, use API services permitted by the provider.

- [Alibaba Cloud Coding Plan](https://help.aliyun.com/zh/model-studio/coding-plan) is for interactive use by the subscriber only in supported coding tools. Sharing, automated scripts, and self-built application backends are prohibited. Verify the plan-specific Key and URL; using the general-purpose API by mistake may incur usage-based charges.
- [Zhipu GLM Coding Plan](https://docs.bigmodel.cn/cn/coding-plan/usage-notes) is for use by the subscriber only in designated tools. Sharing is prohibited. [Keys for the Personal, Team, and Standard API plans are not interchangeable](https://docs.bigmodel.cn/cn/coding-plan/quick-start).
- The plan quota for the [Volcano Ark Coding Plan Personal Edition](https://docs.volcengine.com/docs/ark/coding-plan-personal-faq?lang=zh) applies only in supported tools. The [terms of use](https://docs.volcengine.com/docs/ark/subscription-package-service-terms-conditions?lang=zh) restrict use to interactive use by the subscriber and prohibit sharing with or forwarding to unauthorized users. When using `ark-code-latest`, you can [select a model in the Ark console](https://docs.volcengine.com/docs/ark/coding-plan-personal-ai-other-tools?lang=zh).

### Built-in presets currently available {#当前内置预设}

| Preset | Underlying platform | Default URL | When creating a connection |
|------|------|------|------|
| Alibaba Cloud Coding Plan / OpenAI | `openai` | `https://coding.dashscope.aliyuncs.com/v1` | Pre-fill recommended value |
| Alibaba Cloud Coding Plan / Claude | `claude` | `https://coding.dashscope.aliyuncs.com/apps/anthropic` | Pre-fill recommended value |
| Zhipu Coding Plan / OpenAI | `openai` | `https://open.bigmodel.cn/api/coding/paas/v4` | Pre-fill recommended value |
| Zhipu Coding Plan / Claude | `claude` | `https://open.bigmodel.cn/api/anthropic` | Pre-fill recommended value |
| DeepSeek / OpenAI | `openai` | `https://api.deepseek.com/v1` | Pre-fill recommended value |
| DeepSeek / Claude | `claude` | `https://api.deepseek.com/anthropic` | Pre-fill recommended value |
| Kimi China / OpenAI | `openai` | `https://api.moonshot.cn/v1` | Load list |
| Kimi China / Claude | `claude` | `https://api.moonshot.cn/anthropic` | Pre-fill recommended value |
| Kimi International / OpenAI | `openai` | `https://api.moonshot.ai/v1` | Load list |
| Kimi International / Claude | `claude` | `https://api.moonshot.ai/anthropic` | Pre-fill recommended value |
| MiniMax / OpenAI | `openai` | `https://api.minimax.cn/v1` | Load list |
| MiniMax / Claude | `claude` | `https://api.minimax.cn/anthropic` | Load list |
| ModelScope / OpenAI | `openai` | `https://api-inference.modelscope.cn/v1` | Load list |
| ModelScope / Claude | `claude` | `https://api-inference.modelscope.cn` | Pre-fill recommended value |
| Doubao Coding Plan / OpenAI | `openai` | `https://ark.cn-beijing.volces.com/api/coding/v3` | Pre-fill recommended value |
| OpenRouter | `openrouter` | `https://openrouter.ai/api/v1` | Load list |
| OrcaRouter / OpenAI | `orcarouter` | `https://api.orcarouter.ai/v1` | Load list |
| Infinite Galaxy | `openai` | `https://infistar.cc/v1` | Load list |
| Cheaper Inference / OpenAI | `cheaperinference` | `https://api.cheaperinference.com/v1` | Load list |
| Nodecode / OpenAI | `nodecode` | `https://api.nodecode.ai/v1` | Load list |

New MiniMax sites use `api.minimax.cn` by default. Existing `api.minimaxi.com` URLs are still recognized and will not be rewritten. [OrcaRouter](https://docs.orcarouter.ai/integrations/overview) can use `orcarouter/auto` to select a model automatically. The static candidates for [ModelScope](https://github.com/modelscope/hermes-modelscope-api) are for reference only. Before using a Claude-compatible endpoint, confirm that the model supports the protocol.

#### DeepSeek and Kimi balances {#deepseek-与-kimi-余额}

After adding an API Key on an official HTTPS site, the connection automatically checks the balance. For existing connections, click “Refresh balance” or wait for a scheduled task. Kimi China and Kimi International Keys are not interchangeable; choose a preset based on the region where the Key was activated. Self-hosted compatible sites do not query these providers for balances.

The available balance for Kimi China and the RMB balance for DeepSeek are converted to USD using the configured exchange rate. You can view the amount in the original currency and the conversion details next to the connection. If DeepSeek returns both RMB and USD balances, the USD portion is added directly to the total. For example, at the default exchange rate, 14 RMB plus 3 USD is displayed as 5 USD.

Both generations of the admin console provide “CNY per USD” under “System settings → Scheduled tasks”. The default is 7; decimals from 1 to 100 are allowed. Changes take effect the next time the balance refresh succeeds.

Total balances and low-balance alerts are both in USD. Totals are calculated per connection, so adding multiple Keys from the same account as separate connections will count them more than once. Neither provider’s API reports cumulative spending. If a query fails, the last successfully retrieved balance is retained, and the connection continues forwarding requests in its original state.

The backend checks the balance when adding a connection, even if model validation is skipped. If you see “Connection saved, but balance refresh failed”, check the balance-query permissions or refresh the balance separately later. Discovered models and existing routes are retained; you do not need to add the connection again.

When adding multiple Keys at once, the interface summarizes the number of connections whose balance refresh failed and lists the names and reasons for up to three connections. After the connections are saved, you can close the add-connection window; the backend will continue querying. View the full results in the program log by connection ID.

#### Recommendations {#使用建议}

1. After selecting a preset, keep the URL it fills in automatically whenever possible.
2. If you are connecting to a regular self-hosted gateway and do not want to retain the preset semantics, manually change it back to the generic `openai` / `claude`.
3. For official presets, **do not mechanically remove `/v1` or `/anthropic`**; use the preset’s default value.

---

## 🔐 OAuth connection setup {#🔐-oauth-连接接入}

See [OAuth management](./oauth.md) for each provider’s authorization scopes, credential selection, and operation steps.

---

## 🔧 Advanced configuration {#🔧-高级配置}

### Preserve original content when using the same protocol {#同协议时保留原始内容}

If the upstream can directly handle client extension fields, tools, or thinking signatures, expand “Proxy and headers” in the V2g site editor and enable “Preserve original content for matching protocols”. The toggle is off by default. The 1.x editor does not display this toggle, and saving a site preserves its existing setting.

Applies only to same-protocol HTTP calls using a regular API Key. Supports Chat, Responses, Messages, and public Gemini, as well as Responses compact and count requests for Messages and Gemini. Login-based connections and WebSocket are still handled as usual.

**Requests and responses are each evaluated separately to determine whether to preserve the original content.** Even if a request is rewritten or resent in a compatible form, the response can still be returned as-is.

- **Request body** preserves whitespace and extension fields in the decompressed JSON. Model mapping changes only the model name; Gemini prioritizes changing the path. Standard handling is used if the original fields do not meet the site platform’s fixed requirements, trigger a rewrite or service tier rule, or the service tier is normalized (for example, `fast` is changed to `priority`). The same applies when files need to be parsed, a session needs to be resumed, the protocol needs to be converted, or the streaming format needs to be changed.
- **Request headers** preserve the client-provided `User-Agent`, `Accept`, `Accept-Language`, and client identifiers allowed by the protocol, except for headers that the platform requires to be fixed. Fields specified by the client `Connection` are not forwarded. If the site has “Override matching request headers” enabled, the site’s custom values take precedence. Upstream authentication uses the site credentials.
  - Chat retains session, turn, and beta fields. Messages preserves Anthropic, Claude, and SDK identifiers.
  - Responses (including compact) preserves OpenAI, ChatGPT, SDK, and Codex identifiers. OpenAI organization and project headers are forwarded only with these requests.
  - Public Gemini preserves `x-goog-api-client` and does not forward the client’s billing project header `x-goog-user-project`.
- **Response** handling is based on the last successful call. If the protocol, action, and return format all match, the decompressed body is returned as-is, preserving tool arguments and thinking content. The upstream model name visible to the client may differ from the name in the request.
  - The upstream `Content-Type` must match the return format. JSON (including Gemini streaming arrays) uses `application/json` or `application/*+json` with the `+json` suffix; SSE uses `text/event-stream`. If it is missing or does not match, Metapi falls back to standard handling.

If the upstream rejects the original content, Metapi can resend the processed request according to compatibility rules. In usage log details, each body-processing method is shown in send order; retry reasons are deduplicated and displayed together.

Once an as-is forwarded streaming response starts returning, it will not be resent through another channel or supplemented with a missing ending marker. If the upstream errors or disconnects early, the client may receive only partial content. If a single event is too large, its content is still forwarded, but the log may show an unknown end reason.

As-is forwarding does not fill in usage parameters. For Chat streaming usage, have the client explicitly send `"stream_options":{"include_usage":true}`. If the upstream does not report usage and it cannot be retrieved afterward, usage and costs will be left blank in the log.

### Site-Level Proxy {#站点级代理}

Each site can be configured with its own proxy, which takes precedence over the global `SYSTEM_PROXY_URL`:

```
站点专用代理 > 全局系统代理 > 直连
```

**Configuration:**

1. Enter a value in the “Proxy URL” field on the site edit page.
2. Format: `http://proxy-host:port` or `socks5://proxy-host:port`
3. Supports HTTP / HTTPS / SOCKS5 proxies.

### Site Weight {#站点权重}

**Global weight (`global_weight`):** Affects the routing probability of all channels under the site.

- Default value: `1.0`
- Range: `0.1` ~ `10.0`
- Examples:
  - Set to `2.0` — doubles the probability of selecting a channel on this site
  - Set to `0.5` — halves the probability of selecting a channel on this site

**Configuration location:** Site edit page → Advanced settings → Global weight

### External Check-In URL {#外部签到-url}

**Use cases:** Some sites use a non-standard path for their check-in endpoint, or require an external service to trigger check-in.

**Configuration:**

1. Enter a value in the “External Check-In URL” field on the site edit page.
2. Metapi sends a POST request to that URL to perform the check-in.
3. Account credentials are automatically included in the request headers.

### API Request URL Pool {#api-请求地址池}

Many sites no longer use “one URL for both the admin panel and `/v1/*` API requests.”

Metapi now supports separating these two layers:

- **Main site URL**: Used for login, check-in, admin APIs, and system access token management
- **API request URL pool**: Used to forward model requests such as `/v1/*`, `/chat/completions`, and `/responses`

Use an API request URL pool when:

1. The console URL and API gateway URL are different.
2. A site has multiple API hosts that need health-based switching.
3. You want to keep the panel URL unchanged and direct model traffic to a dedicated gateway.

In short:

```text
主站点 URL = 控制面
API 请求地址池 = 数据面
```

---

## 🔍 Automatic Site Detection {#🔍-站点自动检测}

Metapi can automatically identify site types. The current detection priority is as follows:

### 1. Official Preset Detection {#_1-官方预设检测}

The following addresses are prioritized as official presets and return `initializationPresetId`:

| URL / Feature | Detection Result |
|------|------|
| `coding.dashscope.aliyuncs.com/v1` | `codingplan-openai` |
| `coding.dashscope.aliyuncs.com/apps/anthropic` | `codingplan-claude` |
| `open.bigmodel.cn/api/coding/paas/v4` | `zhipu-coding-plan-openai` |
| `api.deepseek.com` or `api.deepseek.com/v1` | `deepseek-openai` |
| `api.deepseek.com/anthropic` | `deepseek-claude` |
| `api.moonshot.cn` or `api.moonshot.cn/v1` | `moonshot-openai` |
| `api.moonshot.cn/anthropic` | `moonshot-claude` |
| `api.moonshot.ai` or `api.moonshot.ai/v1` | `moonshot-intl-openai` |
| `api.moonshot.ai/anthropic` | `moonshot-intl-claude` |
| `api.minimax.cn` or `api.minimax.cn/v1`; the old addresses `api.minimaxi.com` and `api.minimaxi.com/v1` are also recognized | `minimax-openai` |
| `api.minimax.cn/anthropic` or `api.minimaxi.com/anthropic` | `minimax-claude` |
| `api-inference.modelscope.cn/v1` | `modelscope-openai` |
| `api-inference.modelscope.cn` | `modelscope-claude` |
| `ark.cn-beijing.volces.com/api/coding/v3` | `doubao-coding-openai` |
| `openrouter.ai` | `openrouter` |
| `api.orcarouter.ai` or `api.orcarouter.ai/v1` | `orcarouter-openai` |
| `infistar.cc` or `infistar.cc/v1` | `infistar-openai` |
| `api.cheaperinference.com` or `api.cheaperinference.com/v1` | `cheaperinference-openai` |
| `api.nodecode.ai` or `api.nodecode.ai/v1` | `nodecode-openai` |

> [!NOTE]
> The official presets for DeepSeek and Kimi require HTTPS. Zhipu's `open.bigmodel.cn/api/anthropic` is also used for the standard API, so the API URL alone does not identify it as a coding plan. After manually selecting the `claude` platform, this URL can match the `zhipu-coding-plan-claude` preset.

### 2. URL Feature Detection {#_2-url-特征检测}

Automatically identify the platform based on keywords in the URL:

| URL Feature | Identified As |
|----------|--------|
| `api.openai.com` | OpenAI |
| `api.anthropic.com` | Claude |
| `generativelanguage.googleapis.com` | Gemini |
| `chatgpt.com/backend-api/codex` | Codex |
| `127.0.0.1:8317` / `localhost:8317` / `cliproxy` | CLIProxyAPI / CPA |
| `anyrouter` | New API |
| `sub2api` | Sub2API |

### 3. Page Title Detection {#_3-页面标题检测}

Visit the site's home page and parse the `<title>` tag to identify the platform type.

### 4. API Probing {#_4-api-探测}

Try each platform's characteristic endpoint in sequence:

- New API: `/api/status` returns `system_name`
- OpenAI: `/v1/models` returns a model list
- CPA: `/v0/management/openai-compatibility` returns compatibility information or characteristic response headers

**Manual selection:** If automatic detection fails, you can manually select a platform type or choose an official preset directly when adding a site.

---

## 📊 Account Health Status {#📊-账号健康状态}

Metapi automatically tracks the health status of each account:

| Status | Description | Trigger Condition |
|------|----------|----------|
| `healthy` | Healthy | Recent requests succeeded and the balance is sufficient |
| `degraded` | Degraded | Some models are unavailable, or the balance is insufficient |
| `unhealthy` | Unhealthy | Consecutive failures or expired credentials |
| `disabled` | Disabled | Manually disabled or the site is disabled |

A failed balance query on the first attempt for a session connection is also recorded in the health status. If the site explicitly rejects the session credentials, the connection is marked as expired. Please log in again or bind valid credentials. Balance query permissions for official DeepSeek and Kimi API keys are independent of model forwarding; a failed balance query will not cause the connection to expire.

**Automatic recovery:** Accounts in the `unhealthy` state are retried periodically and automatically recover to `healthy` upon success.

---

## 📰 Site announcements {#📰-站点公告}

Metapi periodically fetches announcements from connected sites and, when it discovers one for the first time, adds it to in-app notifications and the “Site announcements” page.

Currently supported announcement sources:

- `new-api`: Reads site-wide announcements from `/api/notice`
- `sub2api`: Reads the announcement list from `/api/v1/announcements`

Behavior:

1. Announcements discovered for the first time trigger one Metapi notification.
2. When previously saved announcements are synced again, only the local records are updated.
3. For announcement APIs such as `sub2api` that require an authenticated session, Metapi prioritizes session tokens from enabled accounts on the site.
4. The clear operation on the “Site announcements” page only affects the Metapi local database.

---

## 🛠️ Troubleshooting {#🛠️-故障排查}

### Issue: Unable to retrieve the model list after adding a site {#问题-添加站点后无法获取模型列表}

**Possible causes:**

1. The site URL is incorrect.
   - For generic platforms, the root URL is commonly used; an unnecessary `/v1` may have been added by mistake.
   - For official presets, the opposite applies: **do not** manually remove the `/v1` / `/anthropic` / `/api/coding/...` automatically added by the preset.
2. The network is unreachable (check proxy settings or the firewall).
3. The credentials are invalid (revalidate the account password, Session, or API Key).
4. The main site URL differs from the actual API request URL, but no API request URL pool has been configured.

**Solutions:**

- Click “Test connection” on the site details page.
- Check the error information in “Event logs”.
- Check the request details in “Proxy logs”.

### Issue: New API account prompts “New-API-User header required” {#问题-new-api-账号提示「需要-new-api-user-头」}

**Cause:** This site is a New API derivative and requires a User ID.

**Solutions:**

1. Metapi detects the User ID automatically, so manual configuration is usually unnecessary.
2. If automatic detection fails, enter it manually under “Additional configuration” on the account edit page:

   ```json
   {
     "platformUserId": 12345
   }
   ```

### Issue: Why doesn’t CPA have account login, check-in, or balance refresh? {#问题-cpa-为什么没有账号登录、签到、余额刷新}

**Cause:** `cliproxyapi` / CPA is handled in Metapi as a standard API provider, with a focus on model discovery and proxy calls. It is not handled as a traditional panel site.

**Solutions:**

- Use API Key mode directly.
- Don’t troubleshoot it using the “username and password login + automatic check-in” approach.

### Issue: When should I stop using account management and switch to OAuth management? {#问题-什么时候不该再用账号管理-而应该去-oauth-管理}

Choose the appropriate entry point based on [credential types and use cases](./oauth.md#和普通站点-api-key-的区别).

### Issue: Check-in failed {#问题-签到失败}

**Possible causes:**

1. The credentials have expired (the Access Token has reached its expiration time).
2. The site’s check-in API has changed.
3. You have already checked in (some sites limit check-ins to once per day).

**Solutions:**

- Check the failure reason in “Check-in logs”.
- Try logging in again to obtain new credentials.
- Configure an “External check-in URL” to use an alternative check-in method.

### Issue: The displayed balance is inaccurate {#问题-余额显示不准确}

**Cause:** Balance units differ between platforms.

**Details:**

- New API uses the site-declared `quota_per_unit` to calculate balances and quota rewards. If it is missing or invalid, each unit is calculated as 500,000 quota.
- OpenAI / Claude / Gemini / CPA: Official or compatible APIs usually don’t provide a balance lookup API, so the balance is displayed as `N/A`.

---

## Credential selection recommendations {#凭证选择建议}

| Scenario | Recommended credential type | Reason |
|------|-------------|------|
| Personal site, full functionality required | Username and password / Access Token | Supports automatic check-in and account token management |
| Shared account, read-only access | Access Token | Avoids password exposure |
| Model calls only | API Token | Principle of least privilege |
| Provider-native account | [OAuth](./oauth.md) | The provider authorizes and refreshes the connection |

---

## 🔗 Related documentation {#🔗-相关文档}

- [Configuration](./configuration.md) — Environment variables and routing parameters
- [OAuth management](./oauth.md) — Account authorization and relinking
- [Client integration](./client-integration.md) — Downstream application configuration
- [FAQ](./faq.md) — Troubleshooting and optimization tips
