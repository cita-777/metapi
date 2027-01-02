# 🔌 Upstream Integration Guide {#🔌-上游接入指南}

This document explains in detail how to integrate different types of AI relay stations, official compatible endpoints, and OAuth connections with Metapi.

---

## Overview {#概述}

Metapi currently supports three types of upstream integration:

1. **Relay aggregation platforms** — New API / AnyRouter / Sub2API / CPA, etc.
2. **Official API endpoints** — Direct connections to OpenAI / Claude (Anthropic) / Gemini (Google)
3. **Official presets and OAuth connections** — Compatible endpoints such as Coding Plan / DeepSeek / Kimi / MiniMax / ModelScope / Wuxian Xinghe, as well as account authorization permitted by providers

Among these:

- **Platform type** determines protocol adaptation and management capabilities
- **Official presets** populate the site address and platform type. When creating a connection, some presets read the upstream model list, while others prefill recommended models

Each integration method is slightly different. This document explains them by type.

---

## 🎯 Quick Integration Workflow {#🎯-快速接入流程}

### General steps {#通用步骤}

1. **Log in to the admin console** — Visit `http://your-metapi-host:4000` and log in with `AUTH_TOKEN`
2. **Open the site list** — In 2.x, select “Sites and connections”; in 1.x, select “Site Management”
3. **Add a site** — Click the “Add site” button
4. **Enter site information** — Fill in the relevant fields for the site type. For official endpoints, you can also select a preset directly
5. **Add a connection** — In 2.x, select “Add connection” within the site. In 1.x, add a panel account under “Connections,” or select “Add Key” on an existing site. For subscription accounts, first check the [provider’s authorization scope](./oauth.md#当前支持的-provider)
6. **Verify the connection** — Check the discovered models, or verify the models entered manually when skipping model-list verification

### A quick way to decide which path to take {#一句话判断该走哪条路}

| What you have | Recommended entry point | Recommended method |
|------|------|------|
| An aggregation site with an admin panel | Sites and connections (2.x) or Site Management (1.x) | Add the site first, then add an account / Session |
| Only a compatible endpoint with a Base URL + API Key | Sites and connections (2.x) or Site Management (1.x) | Add the site first, then add an API Key |
| An official Coding / API-compatible endpoint | Sites and connections (2.x) or Site Management (1.x) | Check the permitted usage scope first, then select the [corresponding preset](#当前内置预设) |
| A Provider account | [OAuth Management](./oauth.md) | Authorize only after confirming that the usage method is permitted |

---

## 📦 Relay Aggregation Platform Integration {#📦-中转聚合平台接入}

### New API {#new-api}

**Supported platforms:** New API and its derivatives (AnyRouter, VO-API, Super-API, RIX-API, Neo-API, etc.)

When integrating AnyRouter, select **New API**. Existing sites and connections do not need to be added again. When creating a new Payload rule, selecting `new-api` will match all New API sites; saved `anyrouter` rules will still match only the original sites.

If you need to downgrade, also restore the pre-upgrade database, `data`, and `runtime` backups. Replacing only the program version will cause the older version to treat converted sites as ordinary New API sites, invalidating existing `anyrouter` Payload rules, including filter rules.

#### Site configuration {#站点配置}

| Field | Description | Example |
|------|------|------|
| **Site name** | Custom name for easy identification | `我的 New API` |
| **Site URL** | New API deployment address (**excluding** the `/v1` suffix) | `https://api.example.com` |
| **Platform type** | Select `new-api` | - |
| **Proxy URL** | (Optional) Proxy address dedicated to this site | `http://proxy.example.com:7890` |
| **Use system proxy** | Whether to use the global `SYSTEM_PROXY_URL` | Off by default |

#### Account credential types {#账号凭证类型}

For long-term site management, we recommend selecting a **site-level access token** and creating a personal access token in the site’s security settings. Newer New API `nap_` tokens do not require a separate user ID. Select permissions according to the features you want to use.

| Permission | Purpose |
|---|---|
| `profile:read` | Verify the account and read the balance, models, and groups |
| `api_key:read`, `api_key:reveal` | Read the token list and full Keys |
| `api_key:write` | Create and delete API Keys on the site |
| `wallet:write` | Perform check-ins when check-ins are enabled on the site |

Login with an account password depends on the site’s settings. If the site requires encrypted login or a second confirmation, log in to the site first and then use a personal access token. Some compatible panels also accept session Cookies. If you only need to make model calls, select **API Key** and enter a model-call Key issued by the site.

Metapi reads tokens in batches. Once it finds the target, it submits a deletion request to the upstream service using the token’s number. If it cannot find the target after multiple pages, the list is incomplete, or the masked value cannot be verified, Metapi retains the local record so you can check it and retry. A token can be confirmed as no longer present only when a single response contains the complete list.

When the panel explicitly reports that a token has expired or exhausted its quota, Metapi pauses use of that token. Tokens that were originally enabled will be enabled automatically once a subsequent sync confirms they are usable again. Tokens manually disabled by the user, tokens that are unusable on their first sync, and tokens whose status cannot be confirmed will not be enabled automatically.

---

### Sub2API {#sub2api}

**Supported platform:** Sub2API subscription-based relay platform

#### Site configuration {#站点配置-1}

| Field | Description | Example |
|------|------|------|
| **Site name** | Custom name | `Sub2API 订阅站` |
| **Site URL** | Sub2API deployment address | `https://sub2api.example.com` |
| **Platform type** | Select `sub2api` | - |

#### Account credentials {#账号凭证}

If the site allows login with an email and password, select account-password authentication when adding a connection, then enter the email and password for that site. When the upstream service returns `refresh_token`, Metapi can renew it automatically. If login requires a TOTP one-time code, bind an already logged-in browser session.

When using a Session, first check the session fields for the site in your browser’s developer tools:

![Sub2API authentication field example](./screenshots/sub2api-auth-f12.png)

Then return to the account-adding page in Metapi:

![Sub2API Session configuration](./screenshots/sub2api-session-config.png)

Select Session credential mode, paste `auth_token`, then verify. Optionally fill in `refresh_token` to enable automatic renewal; `token_expires_at` is an optional millisecond timestamp. No user ID is required.

Sub2API does not have a unified native check-in interface. Some sites support check-in through presets. Expired or depleted Keys will not be selected as the default token. If you only need proxy calls, you can use API Key mode directly. If `GET /v1/models` is empty, confirm that a usable user API Key already exists for the account. Metapi will try to use it to discover models.

---

### CLIProxyAPI / CPA {#cliproxyapi-cpa}

**Supported platforms:** Standard API providers such as CLIProxyAPI / CPA

#### Site configuration {#站点配置-2}

| Field | Description | Example |
|------|------|------|
| **Site name** | Custom name | `本地 CPA` |
| **Site URL** | Base URL exposed by CPA | `http://127.0.0.1:8317` |
| **Platform type** | Select `cliproxyapi` | - |

#### Account credentials {#账号凭证-1}

For sites such as CPA, using an **API Key** directly is recommended:

- Enter the key provided by CPA in the “API Token” field
- It is not recommended to treat it as a traditional panel site that supports check-ins, balance queries, and account login

#### Special notes {#特殊说明}

- The common default local address is `http://127.0.0.1:8317`
- Remote instances may also be detected automatically through URLs in the style of `cliproxy` / `cpa` or through response headers
- Current support focuses on **model discovery** and **proxy calls**
- Username/password login, automatic check-ins, and site balance / user information retrieval are not supported

---

## 🌐 Connecting to Official API Endpoints {#🌐-官方-api-端点接入}

### OpenAI {#openai}

**Use cases:** Connecting directly to the official OpenAI API or to an OpenAI-compatible endpoint

#### Site configuration {#站点配置-3}

| Field | Description | Example |
|------|------|------|
| **Site name** | Custom name | `OpenAI 官方` |
| **Site URL** | OpenAI API endpoint (**excluding** the `/v1` suffix) | `https://api.openai.com` |
| **Platform type** | Select `openai` | - |
| **Proxy URL** | (Recommended) Configure a proxy to access OpenAI | `http://proxy.example.com:7890` |

#### Account credentials {#账号凭证-2}

**API Key only:**

- Enter `sk-proj-xxxxxxxxxxxxxx` in the “API Token” field
- Username/password login is not supported (OpenAI does not provide this interface)

#### Feature limitations {#功能限制}

| Feature | Support |
|------|----------|
| Retrieve model list | ✅ Supported (`/v1/models`) |
| Proxy calls | ✅ Supported |
| Balance query | Metapi does not yet support balance queries |
| Automatic check-in | ❌ Not applicable |
| Account token management | ❌ Not applicable |

---

### OpenRouter {#openrouter}

Select the **OpenRouter** preset. Its platform identifier is `openrouter`. Entering `openrouter.ai`, `https://openrouter.ai/api`, or a complete address will use `https://openrouter.ai/api/v1`. Sites already added as OpenAI-compatible interfaces will retain their existing configuration.

| Credential you have | How to add it | What you can do after saving |
|---|---|---|
| Regular API Key | Enter it under “API Key” | Discover available models, forward requests, and view account balance and total spending if permitted |
| Management key | Enter it under “Management key” | Query balance and total spending, and create or manage existing model Keys |

A management key is only for management. **“Automatically create a model key” is selected by default. Saving will add a model Key named `metapi` to your OpenRouter account.** You can enter a USD spending limit greater than zero; leave it blank for no limit. If you clear the checkbox, you can create a Key at any time under “Account tokens”, or paste a complete model Key you have saved.

- Automatically created model Keys are enabled and set as the default. To restrict the available models, go to “Account tokens” in V2g after creation and set the model scope. Alternatively, turn off automatic creation, specify the scope on the V2g token page, and create a Key there.
- When creating a model Key, the management side assigns an ID to the operation. If the upstream provider explicitly rejects it, you can retry from the original form, and the management side will reuse that ID.
- OpenRouter returns the complete Key only once, upon successful creation. Metapi saves it before discovering models. If the creation result is unclear, first check the [OpenRouter Keys page](https://openrouter.ai/settings/keys) to avoid creating a duplicate. If model discovery fails, you can refresh the models directly.
- Regular sync skips OpenRouter. Enabling, disabling, removing, and bulk operations in the token list affect only local records.
- The balance is the account’s total credit minus total spending, in USD, and may be negative. Restricted promotional credits are calculated separately and are not included in this balance. If an organization account reports that you lack balance access, try querying with a management key. If a query fails, the last balance is retained; proxy status is unaffected.
- The dashboard totals balances by connection. It is recommended to place multiple Keys from the same wallet under one management connection; adding them as separate connections will count the balance multiple times.
- `GET /api/v1/models/user` reads the text conversation models available to the current model Key, preserving full model names and context lengths. Proxying supports Chat, Messages, and Responses. Fixed input and output prices are shown per million tokens. Variable prices, prices that cannot be converted, and additional per-request charges are not shown as fixed rates. If unit pricing is unavailable, usage logs continue to use the gateway’s general usage estimate; actual charges are determined by OpenRouter.

#### Manage existing Keys {#管理已有-key}

Under “Account tokens”, open “Manage upstream keys” and select an enabled OpenRouter management connection. The list includes disabled and expired Keys. You can search by name or masked Key and check upstream status, USD limit, reset period, amount used, remaining amount, expiration time, and local status. Organization-level management keys show only the default workspace; workspace-level management keys show only their associated workspace. The list is retrieved only when you open it, switch connections, or refresh it manually.

- **Local use**. Select an available Key and paste in the complete saved value. The server validates the type and compares the [Key’s SHA-256 digest](https://openrouter.ai/docs/guides/overview/auth/oauth#deep-link-to-the-users-key). Keys pasted through other entry points are also matched exactly in the list. The complete value cannot be recovered from the name or masked value alone.
- **Change the limit**. Leave the field blank to make no changes; enter `0` to set the limit to zero dollars. Click “No limit” to remove the limit. Other amounts must be at least $0.000001 and less than $1,000,000. Saving changes only the amount; the existing reset period and other settings remain unchanged.
- **Disable and enable**. If you disable or delete an upstream Key here, Metapi will disable the associated local tokens and stop using them to forward requests. If you make changes directly in OpenRouter or the Key has expired, click “Refresh list” to sync the status. After restoring the upstream Key, you must still enable any disabled local tokens separately in the token list.
- **Delete an upstream Key**. Check the name before confirming. If the upstream name has changed, reopen the list and verify it before deleting. Deletion cannot be undone, and other programs using the Key will also stop working. The local record will be retained and can be removed separately. The management Key used for the current connection is protected.
- Closing the management window does not cancel submitted operations. If you see “Result not confirmed” or “Upstream operation completed; local state not synced,” click “Refresh list” to verify the status. Continue only after the read succeeds. In the latter case, you only need to sync the local state; do not resubmit the upstream change. Reopen the list after switching connection identities or when the list expires.

If you see “Local state not synced” after disabling an upstream Key, **first refresh the list and confirm that the local token is disabled, then restore the Key in OpenRouter**. Refreshing only checks the current upstream status. If you restore the upstream Key before refreshing, the local token that was originally enabled will remain enabled, so you do not need to enable it again.

See the [OpenRouter OpenAPI](https://openrouter.ai/openapi.json) for interface fields.

---

### OrcaRouter {#orcarouter}

**Supported platform:** [OrcaRouter](https://docs.orcarouter.ai/integrations/overview) official OpenAI-compatible gateway

#### Site configuration {#站点配置-4}

| Field | Description | Example |
|------|------|------|
| **Site name** | Custom name | `OrcaRouter 网关` |
| **Site URL** | OrcaRouter API endpoint (you can also use the `/v1` address in the presets) | `https://api.orcarouter.ai` |
| **Platform type** | Select `orcarouter` | - |

#### Account credentials {#账号凭证-3}

**API Key only:**

- Enter `sk-orca-xxxxxxxxxxxxxx` in the “API Token” field.
- Username and password login are not supported (OrcaRouter does not provide this interface).

#### Feature limitations {#功能限制-1}

| Feature | Support |
|------|----------|
| Fetch model list | ✅ Supported (`/v1/models`) |
| Proxy requests | ✅ Supported |
| Balance inquiry | Metapi does not yet support balance inquiries |
| Automatic check-in | ❌ Not applicable |
| Account token management | ❌ Not applicable |

---

### Cheaper Inference {#cheaper-inference}

**Supported platform:** [Cheaper Inference](https://cheaperinference.com) official OpenAI-compatible gateway

#### Site configuration {#站点配置-5}

| Field | Description | Example |
|------|------|------|
| **Site name** | Custom name | `Cheaper Inference 网关` |
| **Site URL** | Cheaper Inference API endpoint (you can also use the `/v1` address in the presets) | `https://api.cheaperinference.com` |
| **Platform type** | Select `cheaperinference` | - |

#### Account credentials {#账号凭证-4}

**API Key only:**

- Enter `ci_live_xxxxxxxxxxxxxx` in the “API Token” field.
- Username and password login are not supported (Cheaper Inference does not provide this interface).

#### Feature limitations {#功能限制-2}

| Feature | Support |
|------|----------|
| Fetch model list | ✅ Supported (`/v1/models`) |
| Proxy requests | ✅ Supported |
| Balance inquiry | Metapi does not yet support balance inquiries |
| Automatic check-in | ❌ Not applicable |
| Account token management | ❌ Not applicable |

---

### Nodecode {#nodecode}

**Supported platform:** [Nodecode](https://nodecode.ai/docs/cyber-litellm) official OpenAI-compatible gateway

#### Site configuration {#站点配置-6}

| Field | Description | Example |
|------|------|------|
| **Site name** | Custom name | `Nodecode 网关` |
| **Site URL** | Nodecode API endpoint (you can also use the `/v1` address in the presets) | `https://api.nodecode.ai` |
| **Platform type** | Select `nodecode` | - |

#### Account credentials {#账号凭证-5}

**API Key only:**

- Enter `sk-nc-xxxxxxxxxxxxxx` in the “API Token” field.
- Username and password login are not supported (Nodecode does not provide this interface).

#### Feature limitations {#功能限制-3}

| Feature | Support |
|------|----------|
| Fetch model list | ✅ Supported (`/v1/models`) |
| Proxy requests | ✅ Supported |
| Balance inquiry | Metapi does not yet support balance inquiries |
| Automatic check-in | ❌ Not applicable |
| Account token management | ❌ Not applicable |

---

### Claude (Anthropic) {#claude-anthropic}

**Use case:** Connect directly to the Anthropic Claude API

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
| Balance inquiry | ❌ Not supported |
| Automatic check-in | ❌ Not applicable |
| Account token management | ❌ Not applicable |

**Protocol conversion:** Metapi automatically handles bidirectional conversion between the OpenAI format and the Claude Messages API format, allowing downstream clients to call Claude models using the OpenAI SDK.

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

- Enter the following in the “API Token” field: `AIzaSyxxxxxxxxxxxxxx`

#### Feature limitations {#功能限制-5}

| Feature | Support |
|------|----------|
| Fetch model list | ✅ Supported (`/v1beta/models`) |
| Proxy calls | ✅ Supported (automatic conversion between OpenAI ⇄ Gemini formats) |
| Balance lookup | ❌ Not supported |
| Automatic check-in | ❌ Not applicable |
| Account token management | ❌ Not applicable |

**Protocol conversion:** Metapi automatically handles bidirectional conversion between the OpenAI format and the Gemini `generateContent` API format.

---

## 🧩 Official compatible presets {#🧩-官方兼容预设}

In version 2.x, select “Add site” and then “Popular services,” and verify the automatically populated URL and platform type. When adding a connection with an API Key, **Fetch list** queries the upstream provider for models, while **Pre-fill recommendations** skips list validation; you can change the models in “Advanced settings.” The models and protocols actually available depend on the upstream authorization. A model appearing in the catalog does not mean it is included in your current plan.

Coding plans have usage restrictions. Adding a preset does not expand your authorization. For self-built applications, use API services permitted by the provider.

- [Alibaba Cloud Coding Plan](https://help.aliyun.com/zh/model-studio/coding-plan) is for the subscriber’s personal interactive use in supported coding tools only. Sharing, automated scripts, and self-built application backends are prohibited. Verify the plan-specific Key and URL; using the general-purpose API by mistake may incur pay-as-you-go charges.
- [Zhipu GLM Coding Plan](https://docs.bigmodel.cn/cn/coding-plan/usage-notes) is for the subscriber’s personal use in designated tools only. Sharing is prohibited. [Keys for the Personal, Team, and Standard API plans are not interchangeable](https://docs.bigmodel.cn/cn/coding-plan/quick-start).
- The quota for the [Volcengine Ark Coding Plan Personal Edition](https://docs.volcengine.com/docs/ark/coding-plan-personal-faq?lang=zh) applies only in supported tools. The [terms of use](https://docs.volcengine.com/docs/ark/subscription-package-service-terms-conditions?lang=zh) restrict usage to the subscriber’s personal interactive use and prohibit sharing or forwarding access to unauthorized users. When using `ark-code-latest`, you can [select a model in the Ark console](https://docs.volcengine.com/docs/ark/coding-plan-personal-ai-other-tools?lang=zh).

### Currently built-in presets {#当前内置预设}

| Preset | Underlying platform | Default address | When creating a connection |
|------|------|------|------|
| Alibaba Cloud Coding Plan / OpenAI | `openai` | `https://coding.dashscope.aliyuncs.com/v1` | Prefill recommended values |
| Alibaba Cloud Coding Plan / Claude | `claude` | `https://coding.dashscope.aliyuncs.com/apps/anthropic` | Prefill recommended values |
| Zhipu Coding Plan / OpenAI | `openai` | `https://open.bigmodel.cn/api/coding/paas/v4` | Prefill recommended values |
| Zhipu Coding Plan / Claude | `claude` | `https://open.bigmodel.cn/api/anthropic` | Prefill recommended values |
| DeepSeek / OpenAI | `openai` | `https://api.deepseek.com/v1` | Prefill recommended values |
| DeepSeek / Claude | `claude` | `https://api.deepseek.com/anthropic` | Prefill recommended values |
| Kimi China / OpenAI | `openai` | `https://api.moonshot.cn/v1` | Load list |
| Kimi China / Claude | `claude` | `https://api.moonshot.cn/anthropic` | Prefill recommended values |
| Kimi International / OpenAI | `openai` | `https://api.moonshot.ai/v1` | Load list |
| Kimi International / Claude | `claude` | `https://api.moonshot.ai/anthropic` | Prefill recommended values |
| MiniMax / OpenAI | `openai` | `https://api.minimax.cn/v1` | Load list |
| MiniMax / Claude | `claude` | `https://api.minimax.cn/anthropic` | Load list |
| ModelScope / OpenAI | `openai` | `https://api-inference.modelscope.cn/v1` | Load list |
| ModelScope / Claude | `claude` | `https://api-inference.modelscope.cn` | Prefill recommended values |
| Doubao Coding Plan / OpenAI | `openai` | `https://ark.cn-beijing.volces.com/api/coding/v3` | Prefill recommended values |
| OpenRouter | `openrouter` | `https://openrouter.ai/api/v1` | Load list |
| OrcaRouter / OpenAI | `orcarouter` | `https://api.orcarouter.ai/v1` | Load list |
| Wuxian Xinghe | `openai` | `https://infistar.cc/v1` | Load list |
| Cheaper Inference / OpenAI | `cheaperinference` | `https://api.cheaperinference.com/v1` | Load list |
| Nodecode / OpenAI | `nodecode` | `https://api.nodecode.ai/v1` | Load list |

The new MiniMax site uses `api.minimax.cn` by default. The existing `api.minimaxi.com` address is still recognized and will not be rewritten. [OrcaRouter](https://docs.orcarouter.ai/integrations/overview) can use `orcarouter/auto` to select a model automatically. The static candidates for [ModelScope](https://github.com/modelscope/hermes-modelscope-api) are for reference only. Before using a Claude-compatible endpoint, confirm that the model supports this protocol.

#### DeepSeek and Kimi Balances {#deepseek-与-kimi-余额}

After you add an API key on an official HTTPS site, the connection automatically checks the balance. For existing connections, click “Refresh balance” or wait for the scheduled task. Kimi China and Kimi International keys are not interchangeable; select a preset for the region where the key was issued. Self-hosted compatible sites do not query these providers for balances.

The available balance for Kimi China and the RMB balance for DeepSeek are converted to USD using the configured exchange rate. You can view the original currency amount and conversion details next to the connection. If DeepSeek returns balances in both RMB and USD, the USD amount is added directly to the total. For example, at the default exchange rate, RMB 14 and USD 3 are displayed as a total of USD 5.

Both generations of the admin console provide “CNY per USD” under “System settings → Scheduled tasks”. The default is 7. Decimal values from 1 to 100 are allowed. Changes take effect the next time a balance refresh succeeds.

The total balance and low-balance alerts are both in USD. Totals are calculated per connection, so multiple keys belonging to the same account are counted separately if added as separate connections. Neither provider’s API reports cumulative spending. If a query fails, the last successfully retrieved balance is retained, and the connection continues forwarding requests in its existing state.

A balance query runs in the background when you add a connection, even if you skip model validation. If you see “Connection saved, balance refresh failed”, check the balance-query permissions or refresh the balance separately later. Discovered models and existing routes are retained; you do not need to add the connection again.

When adding multiple keys at once, the interface summarizes the number of connections whose balance refresh failed and lists the names and reasons for up to three connections. Once the connections have been saved, you can close the add window; the background queries will continue. You can view the complete results in the program log by connection ID.

#### Recommendations {#使用建议}

1. After selecting a preset, keep the URL it fills in automatically whenever possible.
2. If you are connecting a regular self-hosted gateway and do not want to retain the preset semantics, manually switch back to the generic `openai` / `claude`.
3. For official presets, **do not mechanically remove `/v1` or `/anthropic`**; use the preset’s default value.

---

## 🔐 OAuth Connection Setup {#🔐-oauth-连接接入}

For each provider’s authorization scopes, credential selection, and steps, see [OAuth Management](./oauth.md).

---

## 🔧 Advanced Configuration {#🔧-高级配置}

### Preserve Original Content When Using the Same Protocol {#同协议时保留原始内容}

If the upstream can directly handle client extension fields, tools, or reasoning signatures, expand “Proxy and headers” in the V2g site editor and enable “Preserve original content for matching protocols”. The toggle is off by default. The 1.x editor does not display this toggle; saving a site preserves its existing setting.

This toggle applies to same-protocol calls using regular API Keys. It supports Chat, Responses, Messages, and public Gemini, as well as Responses compact and count requests for Messages and Gemini. Login-based connections continue to be handled as usual.

When a client calls `/v1/responses` over WebSocket, enable “Use WebSocket for upstream Responses” under “Settings → Routing and requests → Advanced settings”. The upstream must also support WebSocket. Metapi connects to the upstream separately for each client, preserving eligible `response.create` messages and upstream events. When history must be rebuilt, the request is regenerated. If the account disables WebSocket, an outbound proxy is configured, or the upstream rejects the upgrade, Metapi can still forward the request over HTTP. Requests that have already been sent and whose outcome is unclear are not automatically resent.

**Whether to preserve the original content is determined separately for requests and responses.** Even if a request is rewritten or resent in a compatible form, the response can still be returned unchanged.

When a Sub2API site uses a regular API Key to forward `/v1/responses` unchanged, both HTTP and WebSocket preserve the client’s `store` choice. If omitted, the upstream decides whether to save the response. To prevent the upstream from saving the response, explicitly set `store: false` in the request. Non-streaming requests are also sent unchanged. Codex subscriptions still use `store: false`.

- **Request body:** Preserve the whitespace and extension fields of the decompressed JSON. Model mapping changes only the model name; for Gemini, it preferentially changes the path. Normal processing is used if the original fields do not meet fixed requirements of the site platform, match rewrite or service-tier rules, or if the service tier is normalized (for example, `fast` is changed to `priority`). The same applies when files must be parsed, a session resumed, the protocol converted, or the streaming format changed.
- **Request headers:** Preserve client-provided `User-Agent`, `Accept`, `Accept-Language`, `Accept-Encoding` when decompression is supported, and client identifiers allowed by the protocol, except for headers that the platform requires to be fixed. Fields specified by the client `Connection` are not forwarded. If the site has “Override matching request headers” enabled, the site’s custom values take precedence. Upstream authentication uses the site credentials.
  - Chat retains session, turn, beta, and SDK fields. Messages preserves Anthropic, Claude, and SDK identifiers, and also supports clients using `x-api-key` and Bearer.
  - Responses (including compact) preserves OpenAI, ChatGPT, SDK, and Codex identifiers. OpenAI organization and project headers are forwarded only with these requests.
  - Public Gemini preserves `x-goog-api-client` and does not forward the client’s billing project header `x-goog-user-project`.
- **HTTP connections:** When connecting directly to the upstream, Metapi does its best to preserve the order of the client’s request headers. HTTPS requests can negotiate HTTP/2 with the upstream if they do not include an explicit `Connection` header. If an outbound proxy is configured, the request still goes through that proxy. Unchanged requests do not automatically follow upstream redirects; configure the final endpoint URL. The two connections are established independently, so the egress IP, TLS handshake, and framing may differ.
- **Response:** The last successful call determines the response. If the protocol, action, and response format all match, the decompressed body is returned unchanged, preserving tool arguments and reasoning content. The upstream model name seen by the client may differ from the name in the request.
  - The upstream `Content-Type` must match the response format. JSON (including Gemini streaming arrays) uses `application/json` or `application/*+json` with the `+json` suffix; SSE uses `text/event-stream`. If it is missing or does not match, Metapi falls back to normal processing.

With original-content forwarding enabled for regular API Keys on New API and Sub2API, public Gemini `v1beta` requests can be sent directly to the upstream. For generation requests, if the endpoint is missing, Metapi tries a compatible endpoint only if conversion is allowed, no usage has been returned, and the required output format is compatible. Count requests use the upstream’s `countTokens`; some gateway versions report that it is unsupported.

If the upstream rejects the unchanged request, Metapi can resend a processed request according to compatibility rules. Usage log details show how each request body was processed, in send order; retry reasons are deduplicated and displayed as a summary.

Once an unchanged streaming response begins, it is not resent through another channel, and missing end markers are not added. If the upstream errors midstream or disconnects early, the client may receive only partial content. If a single event is too large, its content is still forwarded, but the log may show an unknown end reason.

Unchanged forwarding does not fill in usage parameters. If Chat streaming usage is needed, have the client explicitly send `"stream_options":{"include_usage":true}`. If the upstream does not report usage and it cannot be retrieved afterward, usage and costs in the log are left blank.

### Site-level proxy {#站点级代理}

Each site can have its own proxy configuration, which takes precedence over the global `SYSTEM_PROXY_URL`:

```
站点专用代理 > 全局系统代理 > 直连
```

**Configuration:**

1. Enter a value in the “Proxy URL” field on the site editing page.
2. Format: `http://proxy-host:port` or `socks5://proxy-host:port`
3. HTTP / HTTPS / SOCKS5 proxies are supported.

### Site weight {#站点权重}

**Global weight (`global_weight`):** Affects the routing probability of all channels under the site.

- Default value: `1.0`
- Range: `0.1` ~ `10.0`
- Examples:
  - Set to `2.0` — doubles the probability that a channel under this site is selected.
  - Set to `0.5` — halves the probability that a channel under this site is selected.

**Configuration location:** Site editing page → Advanced settings → Global weight

### External check-in URL {#外部签到-url}

**Use case:** Some sites have non-standard check-in endpoint paths or require an external service to trigger check-in.

**Configuration:**

1. Enter a value in the “External check-in URL” field on the site editing page.
2. Metapi sends a POST request to this URL to perform check-in.
3. The request headers automatically include the account credentials.

### API request URL pool {#api-请求地址池}

Many sites no longer use “one URL for both the admin panel and `/v1/*` API requests”.

Metapi now supports separating these two layers:

- **Main Site URL**: Used for login, check-ins, backend APIs, and system access token management
- **API Request Address Pool**: Used to actually forward model requests such as `/v1/*`, `/chat/completions`, and `/responses`

Suitable scenarios for entering an API request address pool:

1. The console address and API gateway address are different
2. The same site has multiple API hosts and needs health-based failover
3. You want to keep the panel address unchanged and route model traffic only to a dedicated gateway

In simple terms:

```text
主站点 URL = 控制面
API 请求地址池 = 数据面
```

---

## 🔍 Automatic Site Detection {#🔍-站点自动检测}

Metapi supports automatic site type detection. The current detection priority is as follows:

### 1. Official Preset Detection {#_1-官方预设检测}

The following addresses are recognized as official presets first, and return `initializationPresetId`:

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
> Official DeepSeek and Kimi presets require HTTPS. Zhipu's `open.bigmodel.cn/api/anthropic` is also used for the standard API; the address alone cannot identify it as a coding plan. After manually selecting the `claude` platform, this address can match the `zhipu-coding-plan-claude` preset.

### 2. URL Feature Detection {#_2-url-特征检测}

Automatically identify based on keywords in the URL:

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

Visit the site homepage and parse the `<title>` tag to identify the platform type.

### 4. API Probing {#_4-api-探测}

Try each platform's feature-specific endpoint in order:

- New API: `/api/status` returns `system_name`
- OpenAI: `/v1/models` returns a model list
- CPA: `/v0/management/openai-compatibility` returns compatibility information or characteristic response headers

**Manual selection:** If automatic detection fails, you can manually select the platform type or directly choose an official preset when adding a site.

---

## 📊 Account Health Status {#📊-账号健康状态}

Metapi automatically tracks the health status of each account:

| Status | Description | Trigger conditions |
|------|------|----------|
| `healthy` | Healthy | Recent requests succeeded; sufficient balance |
| `degraded` | Degraded | Some models are unavailable, or balance is insufficient |
| `unhealthy` | Unhealthy | Repeated failures, or credentials have expired |
| `disabled` | Disabled | Manually disabled or disabled by the site |

A failed balance query during the initial session connection is also recorded as a health status. If the site explicitly rejects the session credentials, the connection is marked as expired. Please sign in again or bind valid credentials. Balance query permissions for official DeepSeek and Kimi API keys are independent of model forwarding, so a failed balance query will not cause the connection to expire.

**Automatic recovery:** Accounts in the `unhealthy` status are retried periodically and automatically return to `healthy` after a successful retry.

---

## 📰 Site announcements {#📰-站点公告}

Metapi periodically fetches announcements from connected sites and adds them to in-app notifications and the “Site announcements” page when first discovered.

Currently supported announcement sources:

- `new-api`: Retrieves site-wide announcements from `/api/notice`
- `sub2api`: Retrieves the announcement list from `/api/v1/announcements`

Behavior:

1. An announcement triggers a Metapi notification the first time it is discovered.
2. When a previously saved announcement is synced again, only the local record is updated.
3. For announcement APIs such as `sub2api` that require an authenticated session, the session token of an enabled account under the site is used first.
4. Clearing the “Site announcements” page only affects the local Metapi database.

---

## 🛠️ Troubleshooting {#🛠️-故障排查}

### Issue: Unable to retrieve the model list after adding a site {#问题-添加站点后无法获取模型列表}

**Possible causes:**

1. Incorrect site URL
   - For generic platforms, the root address is commonly used; an unwanted `/v1` may have been appended by mistake.
   - The opposite applies to official presets: **do not** manually remove the `/v1` / `/anthropic` / `/api/coding/...` automatically included by the preset.
2. Network connectivity issue (check proxy settings or firewall)
3. Invalid credentials (re-verify the account password, Session, or API Key)
4. The main site URL differs from the actual API request URL, but no API request URL pool has been configured yet

**Solutions:**

- Click “Test connection” on the site details page.
- Check the error details in “Event logs”.
- Review request details in “Proxy logs”.

### Issue: New API account reports “New-API-User header required” {#问题-new-api-账号提示「需要-new-api-user-头」}

**Cause:** This site is a New API derivative and requires a User ID.

**Solutions:**

1. Metapi automatically detects the User ID; manual configuration is usually unnecessary.
2. If automatic detection fails, enter it manually under “Additional configuration” on the account edit page:

   ```json
   {
     "platformUserId": 12345
   }
   ```

### Issue: Why doesn’t CPA have account login, check-in, or balance refresh? {#问题-cpa-为什么没有账号登录、签到、余额刷新}

**Cause:** `cliproxyapi` / CPA is handled in Metapi as a standard API provider, with a focus on model discovery and proxy calls rather than traditional panel-site features.

**Solutions:**

- Use API Key mode directly.
- Don’t troubleshoot it as “username and password login + automatic check-in”.

### Issue: When should I stop using account management and switch to OAuth management? {#问题-什么时候不该再用账号管理-而应该去-oauth-管理}

Choose the appropriate entry point based on [Credential types and use cases](./oauth.md#和普通站点-api-key-的区别).

### Issue: Check-in failed {#问题-签到失败}

**Possible causes:**

1. Credentials have expired (the Access Token has reached its expiration date).
2. The site’s check-in API has changed.
3. You have already checked in (some sites allow only one check-in per day).

**Solutions:**

- Check the failure reason in “Check-in logs”.
- Try signing in again to obtain new credentials.
- Configure “External check-in URL” to use a backup check-in method.

### Issue: Balance is displayed inaccurately {#问题-余额显示不准确}

**Cause:** Balance units vary between platforms.

**Details:**

- New API uses the `quota_per_unit` declared by the site to convert balances and quota rewards. If it is missing or invalid, the conversion uses 500,000 quota units per unit.
- OpenAI / Claude / Gemini / CPA: Official or compatible APIs generally do not provide a balance query endpoint, so the balance is displayed as `N/A`.

---

## Credential selection recommendations {#凭证选择建议}

| Scenario | Recommended credential type | Reason |
|------|-------------|------|
| Personal site requiring full functionality | Username and password / Access Token | Supports automatic check-ins and account token management |
| Shared account with read-only access | Access Token | Avoids exposing the password |
| Model calls only | API Token | Principle of least privilege |
| Native provider account | [OAuth](./oauth.md) | Provider authorizes and refreshes the connection |

---

## 🔗 Related documentation {#🔗-相关文档}

- [Configuration](./configuration.md) — Environment variables and routing parameters
- [OAuth management](./oauth.md) — Account authorization and rebinding
- [Client integration](./client-integration.md) — Downstream application configuration
- [FAQ](./faq.md) — Troubleshooting and optimization recommendations
