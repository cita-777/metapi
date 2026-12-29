# 🔐 OAuth accounts {#🔐-oauth-管理}

This document introduces the “OAuth accounts” page in Metapi. It’s intended for scenarios where you need to authorize provider accounts directly.

After you authorize a provider account in your browser, Metapi saves the connection for later refreshes and relinking. For credential selection, see [How this differs from regular sites / API Keys](#和普通站点-api-key-的区别).

---

## Where to find it {#入口在哪里}

In 2.x, open “OAuth accounts” under “Connections”. In 1.x, open “OAuth accounts” under “Console”.

---

## Currently supported providers {#当前支持的-provider}

| Provider | Corresponding platform | Automatically created site name | Usage notes |
|------|------|------|------|
| Codex | `codex` | `ChatGPT Codex OAuth` | Authorize directly with a Codex account |
| Claude | `claude` | `Anthropic Claude OAuth` | For third-party applications, use an API Key or a supported cloud service |
| Antigravity | `antigravity` | `Google Antigravity OAuth` | Credential use is subject to additional Google terms |

The page lists the connection types available in Metapi. Before using them, check the provider’s authorization scope for accounts and use cases.

- **Claude**　[Anthropic’s OAuth usage rules](https://code.claude.com/docs/en/legal-and-compliance) do not allow third-party products to offer Claude.ai sign-in, forward requests on users’ behalf using personal subscription credentials, or collect, store, or relay Claude.ai credentials or session tokens. To connect to models, use an API Key issued by Claude Console or a cloud service supported by Anthropic.
- **Antigravity**　[Section 6 of the Google Antigravity Additional Terms](https://antigravity.google/terms/) prohibits directly using Antigravity benefits or credentials in third-party software outside the official runtime. It also prohibits repurposing its runtime as a model proxy for external agents or inference backends, or sharing, pooling, or reselling individual benefits among multiple people. When using Gemini for business or Google Cloud Platform, check the applicable terms accepted or signed by the administrator.

## Before you authorize {#授权前的准备}

### 1. Make sure Metapi can access the provider’s OAuth endpoints {#_1-确保-metapi-能访问-provider-的-oauth-端点}

If your deployment environment has restricted access to the public internet, you can:

- Configure a global `SYSTEM_PROXY_URL` first
- Or use a one-time proxy parameter when starting or relinking OAuth

For related environment variables, see the “OAuth and Provider Login” section in [Configuration](/configuration).

### 2. Plan the callback method in advance for remote deployments {#_2-远程部署要提前考虑回调方式}

By default, OAuth uses a loopback callback address on the machine running Metapi, such as the local `127.0.0.1` port.

If Metapi runs on a remote server while your browser runs on a local computer, there are two common options:

1. **SSH tunnel**: Forward the callback port to the remote host using the command shown on the page
2. **Manually submit the callback URL**: If the browser has completed authorization but the automatic callback didn’t go through, paste the final callback address back into the management page

---

## Standard flow {#标准流程}

### Step 1: Open OAuth accounts {#步骤-1-打开-oauth-管理}

Go to “OAuth accounts” in the left-hand menu and wait for the provider list and existing connections to load.

### Step 2: Click the provider you want to connect {#步骤-2-点击要连接的-provider}

Start authorization, then open the link shown in the connection editor. Remote installations also offer an SSH tunnel command.

### Step 3: Complete authorization on the provider’s page {#步骤-3-在-provider-页面完成授权}

Keep the editor open. The admin UI receives authenticated updates and checks session status if the connection drops. The browser callback page only shows the outcome. Confirm any pending identity change in the editor.

### Step 4: Manually submit the callback URL if needed {#步骤-4-必要时手动回填-callback-url}

If the popup shows a callback URL such as `...?code=...&state=...`, the automatic callback did not reach Metapi, and Metapi is still waiting for this authorization, follow these steps.

1. Copy the final callback URL from the browser
2. Return to “OAuth accounts”
3. Paste it into the manual submission area and submit

### Step 5: Confirm the subscription account {#步骤-5-确认订阅账号}

After authorization, save the connection, then confirm the account, status, and model in “OAuth accounts”. The connection form for a regular site only displays credentials available to that site. After signing in to a relay site’s admin panel with a third-party account, you still need credentials issued by that relay site.

---

## How this differs from regular sites / API Keys {#和普通站点-api-key-的区别}

| Method | Where to find it | Best suited for | Typical examples |
|------|------|------|------|
| Regular site + Session | Sites and Connections (2.x) or Connection Management (1.x) | Sites with an admin panel that need check-ins, balance tracking, and account token management | New API (including AnyRouter), Sub2API |
| Regular site + API Key | Sites and Connections (2.x) or “Add Key” under Site Management (1.x) | Users who only need proxy calls and a model list | OpenAI-compatible, Claude-compatible, CPA |
| OAuth connection | OAuth accounts | Authorizing, refreshing, and relinking within the scope allowed by the provider | See [Provider-specific usage notes](#当前支持的-provider) |

For setup steps for panels and compatible interfaces, see [Upstream Integration](/upstream-integration).

---

## What are automatically generated sites for? {#自动生成的站点有什么用}

Metapi creates or reuses a host site based on the platform and address registered for the provider. It’s used for routing, refreshing, and relinking. V2g displays subscription accounts in “OAuth accounts”. The official Claude site can also have a regular API Key added; the two connection types are managed on their respective pages. On shared sites, the regular page only allows managing a single connection to prevent site-wide operations from affecting subscription accounts.

If an authorization site was previously disabled, you can re-enable it in “OAuth accounts”, even if it currently has no subscription accounts. This makes the site’s previously enabled connections available again, including regular connections on shared sites. Disabled accounts remain disabled; enable them individually if needed.

---

## Automating with the Management API {#管理-api-里怎么自动化}

To handle OAuth with scripts, use these endpoints:

| Endpoint | Purpose |
|------|------|
| `GET /api/oauth/providers` | List providers |
| `POST /api/oauth/providers/{provider}/sessions` | Start authorization |
| `GET /api/oauth/sessions/{sessionId}` | Check the result using the non-secret session ID |
| `POST /api/oauth/sessions/{sessionId}/callbacks` | Submit the full callback URL |
| `GET /api/oauth/connections` | Check account identity, status and revision |
| `POST /api/oauth/connections/{accountId}/sessions` | Reauthorize the same identity with its expected revision |
| `DELETE /api/oauth/connections/{accountId}` | Delete the verified identity at its expected revision |

See the [Management API](/management-api) for examples. If refreshed credentials were saved after an incomplete authorization, verify the identity and status in the connections list. Review the existing connection before starting another authorization.

---

## Frequently asked questions {#常见问题}

### The provider shows “Currently unavailable” {#provider-显示-当前不可用}

This usually means the callback listener is unavailable or the current provider’s startup requirements aren’t met. Check the following first:

1. Check whether the service has just started but failed to listen for callbacks
2. Check whether the port is in use
3. Check whether the current environment is missing required OAuth configuration

### Browser authorization succeeds, but the page remains stuck on “Waiting for authorization to complete” {#浏览器授权成功了-但页面一直停在-等待授权完成}

First suspect a broken callback path:

1. If you’re using a remote server, first set up an SSH tunnel as prompted on the page
2. If setting up a tunnel isn’t convenient, use manual callback entry instead
3. If the provider page doesn’t end up with the `code` / `state` parameters, authorization itself hasn’t succeeded

### How do I continue after Codex authorization fails or Metapi restarts? {#codex-授权失败或服务重启后-如何继续}

In 2.x, authorization sessions and recovery information are temporary. Restarting Metapi invalidates the old callback URL. Saved connections remain in “OAuth accounts”. The browser callback page omits connection details, so return to the admin UI to check the result.

1. Refresh “OAuth accounts” and verify the provider, account, and workspace. A connection number can now refer to a different identity. If you cannot verify the identity, leave the connection unchanged.
2. If the connection you just added is still under “Disabled”, open the editor. Turn on “Enable connection” and save only if you intend to use it. You can leave a deliberately disabled connection off.
3. Check the models after saving. If the list is empty, click “Reload” under “Models”. If the credentials have expired, reauthorize the existing connection. You do not need to add it again.

Scripts can read the current connections with `GET /api/oauth/connections`. If the session returned `recovery`, compare `accountId` and `identityRevision` and verify the actual account and workspace. Use the editor in the admin UI to enable the connection. On HTTP 409, refresh the list and verify the identity and status again. Never retry automatically.

### Does an OAuth connection require a system proxy? {#oauth-连接需要系统代理吗}

It might, especially when:

- A server in China accesses OpenAI / Anthropic / Google OAuth endpoints
- The server cannot connect directly to the provider

Preferred options:

1. Global `SYSTEM_PROXY_URL`
2. Specify a one-time proxy when starting / rebinding OAuth

---

## Related documentation {#相关文档}

- [Upstream Integration](/upstream-integration)
- [Management API](/management-api)
- [Configuration](/configuration)
- [FAQ](/faq)
