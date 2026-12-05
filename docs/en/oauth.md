# 🔐 OAuth Management {#🔐-oauth-管理}

This document describes the "OAuth Management" page in Metapi. It is intended for scenarios where you need to authorize provider accounts directly.

[Back to Documentation Center](/)

---

## What problem does this page solve? {#这页解决什么问题}

Not all upstreams are suitable for manually entering an API Key, Access Token, or Cookie.

For the following types of provider accounts, using OAuth directly is recommended:

- Codex
- Claude
- Gemini CLI
- Antigravity

This type of connection has these characteristics:

- Uses browser authorization instead of manually entering a username and password
- After successful authorization, Metapi automatically creates or reuses the site for the corresponding provider
- The account is saved as an OAuth connection, and subsequent refreshes and rebinding use the same flow

If you are connecting ordinary sites or gateways such as New API, One API, Sub2API, CPA, OpenAI-compatible, or Claude-compatible, see [Upstream Integration](/upstream-integration).

---

## Where is the entry point? {#入口在哪里}

The admin console's left-hand menu already has a separate entry:

```text
OAuth 管理
```

This is not a hidden option inside the site editor; it is a page alongside "Site Management" and "Account Management".

---

## Currently supported providers {#当前支持的-provider}

| Provider | Corresponding platform | Automatically created site name | Typical use |
|------|------|------|------|
| Codex | `codex` | `ChatGPT Codex OAuth` | Authorize directly with a Codex account |
| Claude | `claude` | `Anthropic Claude OAuth` | Authorize directly with a Claude / Anthropic account |
| Gemini CLI | `gemini-cli` | `Google Gemini CLI OAuth` | Reuse Gemini CLI / Google Cloud account authorization, with optional Project ID input |
| Antigravity | `antigravity` | `Google Antigravity OAuth` | Reuse Antigravity account authorization |

After authorization is complete, these sites will appear in "Site Management", but **manually creating them is generally not recommended**.

---

## Preparation before authorization {#授权前的准备}

### 1. Make sure Metapi can access the provider's OAuth endpoints {#_1-确保-metapi-能访问-provider-的-oauth-端点}

If your deployment environment has restricted external network access, you can:

- First configure the global `SYSTEM_PROXY_URL`
- Or use a one-time proxy parameter when starting OAuth or rebinding

For the relevant environment variables, see the "OAuth and Provider Login" section in [Configuration](/configuration).

### 2. For remote deployments, consider the callback method in advance {#_2-远程部署要提前考虑回调方式}

OAuth by default uses a loopback callback address on the Metapi host, for example local port `127.0.0.1`.

If your Metapi runs on a remote server while the browser runs on your local computer, there are two common approaches:

1. **SSH tunnel**: Use the command shown on the page to forward the callback port to the remote host
2. **Manually fill in the callback URL**: If the browser has completed authorization but the automatic callback cannot get through, you can paste the final callback address back into the admin page manually

### 3. Understand the boundary between this and ordinary site integration {#_3-了解它和普通站点接入的边界}

OAuth connections are better suited for "native provider account authorization", not for:

- Panel site username/password login
- New API / One API backend management
- Ordinary API Key hosting for CPA / OpenAI-compatible

---

## Standard flow {#标准流程}

### Step 1: Open OAuth Management {#步骤-1-打开-oauth-管理}

Go to "OAuth Management" in the left-hand menu and wait for the page to load the provider list and existing connections.

### Step 2: Click the provider you want to connect {#步骤-2-点击要连接的-provider}

The page starts an OAuth session for the provider and opens an authorization window.

Metapi will also provide:

- Authorization link
- Local callback port
- Manual fill-in wait time
- If you are accessing remotely, it will also provide an SSH tunnel command template

### Step 3: Complete authorization on the provider page {#步骤-3-在-provider-页面完成授权}

After authorization is complete, Metapi polls the current session status:

- `pending`: Waiting for callback
- `success`: Authorization successful
- `error`: Authorization failed; check the browser callback or network again

### Step 4: Manually fill in the callback URL if necessary {#步骤-4-必要时手动回填-callback-url}

If you can already see a callback address such as `...?code=...&state=...` in the pop-up, but the Metapi page has not succeeded yet:

1. Copy the final callback URL from the browser
2. Return to "OAuth Management"
3. Paste it into the manual fill-in area and submit

### Step 5: Confirm that both the site and connection have appeared {#步骤-5-确认站点与连接都已出现}

After success, you will usually see two results:

- A new connection record appears on the "OAuth Management" page
- A site row for the corresponding provider appears on the "Site Management" page

---

## Differences from ordinary sites / API Keys {#和普通站点-api-key-的区别}

| Method | Entry point | Suitable for | Typical examples |
|------|------|------|------|
| Ordinary site + Session | Site Management / Account Management | Has a backend panel and requires check-in, balance, and account token management | New API, One API, DoneHub, AnyRouter, Sub2API |
| Ordinary site + API Key | Site Management / API Key Management | Only concerned with proxy calls and model lists | OpenAI-compatible, Claude-compatible, CPA |
| OAuth connection | OAuth Management | Requires official provider authorization, refresh, and rebinding | Codex, Claude, Gemini CLI, Antigravity |

Simple rule:

- If what you have is a **site backend address**, see [Upstream Integration](/upstream-integration) first
- If what you have is **provider login authorization**, see this page first

---

## What is the purpose of automatically generated sites? {#自动生成的站点有什么用}

After OAuth succeeds, Metapi ensures that a site exists for the corresponding provider. This is done so that OAuth connections can also integrate with the existing:

- Site list
- Routing channels
- Account ownership
- Proxy and rebinding logic

However, these sites are still different from ordinary panel sites:

- They are generally not meant for manual login
- Do not think of it as "another panel site I can check in to"
- More precisely, it is the host site for the OAuth account in Metapi

---

## How to automate with the management API {#管理-api-里怎么自动化}

If you want to handle OAuth via scripts, you can use these interfaces:

| Endpoint | Purpose |
|------|------|
| `GET /api/oauth/providers` | Get the list of currently available providers |
| `POST /api/oauth/providers/:provider/start` | Start the OAuth flow |
| `GET /api/oauth/sessions/:state` | Poll session status |
| `POST /api/oauth/sessions/:state/manual-callback` | Manually fill in the callback URL |
| `GET /api/oauth/connections` | List existing connections |
| `POST /api/oauth/connections/:accountId/rebind` | Rebind an existing OAuth connection |
| `DELETE /api/oauth/connections/:accountId` | Delete an OAuth connection |

For script examples, see [Management API](/management-api).

---

## FAQ {#常见问题}

### Provider displays “Currently unavailable” {#provider-显示-当前不可用}

This usually means the callback listener is unavailable, or the startup conditions for the current provider are not met. Check the following first:

1. Whether the service has just started but the callback listener failed
2. Whether the port is already in use
3. Whether the current environment is missing required OAuth configuration

### Browser authorization succeeded, but the page remains stuck on “Waiting for authorization to complete” {#浏览器授权成功了-但页面一直停在-等待授权完成}

Suspect that the callback path is not working first:

1. If this is a remote server, first set up an SSH tunnel as prompted on the page
2. If setting up a tunnel is inconvenient, manually fill in the callback instead
3. If the provider page ultimately does not contain the `code` / `state` parameters, authorization itself has not yet succeeded

### Does the OAuth connection require a system proxy? {#oauth-连接需要系统代理吗}

It may, especially for:

- Servers in mainland China accessing OpenAI / Anthropic / Google OAuth endpoints
- Servers that cannot connect directly to the provider

Prefer:

1. The global `SYSTEM_PROXY_URL`
2. A one-time proxy specified when starting or rebinding OAuth

### Why do I still see a site row in Site Management after OAuth succeeds? {#oauth-成功后为什么还会在站点管理看到一行站点}

This is expected behavior. Metapi needs an explicit site record to represent:

- The platform the account belongs to
- Routing and channel assignment
- Subsequent rebind / refresh logic

It does not mean that you have added another regular dashboard site.

---

## Related Documentation {#相关文档}

- [Upstream Integration](/upstream-integration)
- [Management API](/management-api)
- [Configuration](/configuration)
- [FAQ](/faq)
