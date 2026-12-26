# 🔐 OAuth accounts {#🔐-oauth-管理}

This document introduces the “OAuth accounts” page in Metapi. It is intended for scenarios where you need to authorize provider accounts directly.

After you authorize a provider account in your browser, Metapi saves the connection for future refreshes and rebinds. For credential selection, see [How It Differs from Regular Sites / API Keys](#和普通站点-api-key-的区别).

---

## Where to Find It {#入口在哪里}

In 2.x, open “OAuth accounts” under “Connections”. In 1.x, open “OAuth accounts” under “Console”.

---

## Currently Supported Providers {#当前支持的-provider}

| Provider | Corresponding platform | Automatically created site name | Typical use |
|------|------|------|------|
| Codex | `codex` | `ChatGPT Codex OAuth` | Authorize directly with a Codex account |
| Claude | `claude` | `Anthropic Claude OAuth` | Authorize directly with a Claude / Anthropic account |
| Antigravity | `antigravity` | `Google Antigravity OAuth` | Reuse an Antigravity account for authorization |

---

Availability depends on the provider’s requirements for account types and usage. Before using a third-party application, confirm that the provider allows this scenario. If you only need standard model calls, use the official API Key whenever possible.

## Before Authorization {#授权前的准备}

### 1. Make sure Metapi can reach the provider’s OAuth endpoints {#_1-确保-metapi-能访问-provider-的-oauth-端点}

If your deployment environment has restricted external network access, you can:

- Configure the global `SYSTEM_PROXY_URL` first
- Or use a one-time proxy parameter when starting or rebinding OAuth

For related environment variables, see the “OAuth and Provider Login” section in [Configuration](/configuration).

### 2. Plan the callback method in advance for remote deployments {#_2-远程部署要提前考虑回调方式}

OAuth uses a loopback callback address on the machine running Metapi by default, for example, the local `127.0.0.1` port.

If Metapi is running on a remote server while your browser is on a local computer, there are two common approaches:

1. **SSH tunnel**: Use the command shown on the page to forward the callback port to the remote server
2. **Manually submit the callback URL**: If the browser has completed authorization but the automatic callback did not go through, paste the final callback address back into the management page

---

## Standard Workflow {#标准流程}

### Step 1: Open OAuth accounts {#步骤-1-打开-oauth-管理}

Open “OAuth accounts” from the left-hand menu and wait for the provider list and existing connections to load.

### Step 2: Click the provider you want to connect {#步骤-2-点击要连接的-provider}

The page starts an OAuth session for the provider and opens an authorization window.

Metapi also displays:

- Authorization link
- Local callback port
- Wait time for manual submission
- An SSH tunnel command template if you are accessing Metapi remotely

### Step 3: Complete authorization on the provider’s page {#步骤-3-在-provider-页面完成授权}

After authorization, Metapi polls the current session status:

- `pending`: Waiting for callback
- `success`: Authorization successful
- `error`: Authorization failed; check the browser callback or network and try again

### Step 4: Manually submit the callback URL if needed {#步骤-4-必要时手动回填-callback-url}

If the popup shows a callback address like `...?code=...&state=...`, but the Metapi page has not reported success:

1. Copy the final callback URL from the browser
2. Return to “OAuth accounts”
3. Paste it into the manual submission area and submit

### Step 5: Confirm the subscribed account {#步骤-5-确认订阅账号}

After authorization, the connection is saved. Confirm the account, status, and model in “OAuth accounts”. The connection form for regular sites only shows credentials available to that site. Signing in to a relay site’s backend with a third-party account still requires credentials issued by that relay site.

---

## How It Differs from Regular Sites / API Keys {#和普通站点-api-key-的区别}

| Method | Where to find it | Best for | Typical examples |
|------|------|------|------|
| Regular site + Session | Sites and Connections (2.x) or Connection Management (1.x) | Sites with an admin panel that require check-ins, balance management, or account token management | New API, AnyRouter, Sub2API |
| Regular site + API Key | Sites and Connections (2.x) or “Add Key” under Site Management (1.x) | Users who only care about proxy calls and the model list | OpenAI-compatible, Claude-compatible, CPA |
| OAuth connection | OAuth accounts | Direct provider authorization, refreshes, and rebinds | Codex, Claude, Antigravity |

For configuration steps for panels and compatible interfaces, see [Upstream Integration](/upstream-integration).

---

## What Are Automatically Generated Sites For? {#自动生成的站点有什么用}

Metapi creates or reuses host sites based on the platform and address registered for each provider. These sites are used for routing, refreshing, and rebinding. V2g displays subscribed accounts in “OAuth accounts”. The official Claude site can also be configured with a regular API Key; each type of connection is managed on its corresponding page. On shared sites, the regular page only allows management of individual connections, to prevent site-wide operations from affecting subscribed accounts.

If an authorized site was previously disabled, you can re-enable it in “OAuth accounts”, even if it currently has no subscribed accounts. This makes the site’s previously enabled connections available again, including regular connections on shared sites. Disabled accounts remain disabled; enable them individually when needed.

---

## Automating with the Management API {#管理-api-里怎么自动化}

To handle OAuth with scripts, use these endpoints:

| Endpoint | Purpose |
|------|------|
| `GET /api/oauth/providers` | Get the list of currently available providers |
| `POST /api/oauth/providers/:provider/start` | Start the OAuth flow |
| `GET /api/oauth/sessions/:state` | Poll the session status |
| `POST /api/oauth/sessions/:state/manual-callback` | Manually submit a callback URL |
| `GET /api/oauth/connections` | List existing connections |
| `POST /api/oauth/connections/:accountId/rebind` | Rebind an existing OAuth connection |
| `DELETE /api/oauth/connections/:accountId` | Delete an OAuth connection |

For script examples, see the [Management API](/management-api).

---

## Frequently Asked Questions {#常见问题}

### A provider shows “Currently unavailable” {#provider-显示-当前不可用}

This usually means the callback listener is unavailable or the provider’s startup requirements are not met. Check the following first:

1. Whether the service just started but the callback listener failed
2. Whether the port is already in use
3. Whether the current environment is missing required OAuth configuration

### Browser authorization succeeded, but the page stays on “Waiting for authorization to complete” {#浏览器授权成功了-但页面一直停在-等待授权完成}

The callback path may not be working:

1. If you are using a remote server, set up an SSH tunnel as instructed on the page
2. If setting up a tunnel is inconvenient, manually submit the callback URL instead
3. If the provider page’s final URL does not contain the `code` / `state` parameters, authorization itself has not succeeded

### Does an OAuth connection need a system proxy? {#oauth-连接需要系统代理吗}

It might, especially when:

- A server in China needs to reach OpenAI / Anthropic / Google OAuth endpoints
- The server cannot connect directly to the provider

Use the following options first:

1. Global `SYSTEM_PROXY_URL`
2. Specify a one-time proxy when starting or rebinding OAuth

---

## Related Documentation {#相关文档}

- [Upstream Integration](/upstream-integration)
- [Management API](/management-api)
- [Configuration](/configuration)
- [FAQ](/faq)
