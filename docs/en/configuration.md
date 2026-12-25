# ⚙️ Configuration Guide {#⚙️-配置说明}

## Overview {#概述}

Environment variables provide startup defaults and deployment parameters. Settings saved in the admin panel are stored in the active database and generally override the defaults provided by environment variables. Changes to the active database type, connection string, and SSL settings take effect after the backend restarts.

| What to configure | Where to configure it |
|----------|----------|
| Admin token, global downstream token, scheduled tasks, system proxy, routing policies, batch health check toggle, security allowlist, active database, and update center | System → Settings |
| Notification channels and alert cooldown period | System → Notification Settings |
| Project-level downstream keys, quotas, and model permissions | Console → Downstream Keys |
| Initial tokens, port, data directory, time zone, credential encryption key, and update runtime directory | `.env` or container environment variables |
| Advanced parameters such as OAuth client credentials, routing cache, log retention, and probe intervals | `.env` or container environment variables |

---

## Where to Configure Settings {#配置入口总览}

### 1. Admin Panel — Settings {#_1-管理后台「设置」}

Sidebar navigation: **System → Settings**

You can currently configure the following options directly on this page:

| UI Item | What It Controls | When Changes Take Effect |
|------|----------|----------|
| Admin Login Token | Subsequent changes to `AUTH_TOKEN` | Immediately after saving |
| Scheduled Tasks | `CHECKIN_CRON`, `BALANCE_REFRESH_CRON`, and the log cleanup schedule | Immediately after saving |
| System Proxy | `SYSTEM_PROXY_URL` | Immediately after saving |
| Proxy Failure Detection | Failure keywords and whether to treat empty content as a failure | Immediately after saving |
| Codex Upstream Transport and Session Concurrency | WebSocket toggle, concurrency settings, and queue parameters | Immediately after saving |
| Batch Health Checks | Whether to run background model availability checks | Immediately after saving |
| Downstream Access Token | `PROXY_TOKEN` | Immediately after saving |
| Routing Policy | Cost, balance, and utilization weights, default unit price, first-token timeout, protocol fallback, and maximum cooldown after a failure | Immediately after saving |
| Global Brand Blocklist | Global brand blocklist | Immediately after saving, triggering a route rebuild |
| Global Model Allowlist | Global model allowlist | Immediately after saving, triggering a route rebuild |
| Database Migration / Active Database | `DB_TYPE`, `DB_URL`, `DB_SSL` | On the next backend restart after saving |
| Update Center | Official releases, local version, and upgrade policy | Immediately after saving |
| Sessions and Security | `ADMIN_IP_ALLOWLIST` | Immediately after saving |

### 2. Admin Panel — Notification Settings {#_2-管理后台「通知设置」}

Webhook, Bark, and Telegram API URLs, as well as site base URLs entered in the admin panel, are limited to 8,192 characters each. Backup imports validate these fields before writing them to the database. For ALL-API-Hub, site URLs and API credential URLs are validated before domain extraction. If a URL exceeds the limit, shorten it and try again. The system does not automatically truncate URLs.

Sidebar navigation: **System → Notification Settings**

A dedicated page is available for configuring the following options directly:

| UI Item | Description | When Changes Take Effect |
|------|------|----------|
| Webhook | WeCom / Feishu / Generic Webhook | Immediately after saving |
| Bark | Bark push notification URL and enable/disable toggle | Immediately after saving |
| ServerChan | SendKey and enable/disable toggle | Immediately after saving |
| Telegram | API Base URL, Chat ID, Topic ID, Bot Token, and whether to use the system proxy | Immediately after saving |
| SMTP | SMTP host, port, username, password, sender address, and recipient address | Immediately after saving |
| Alert Cooldown Period | `NOTIFY_COOLDOWN_SEC` | Immediately after saving |

The Notification Settings page supports the following:

- Save settings directly
- Send test notifications directly
- Mask saved sensitive values when displaying them

You can configure notifications entirely on this page without having to know the environment variable names in advance.

### 3. Admin Panel — Downstream Keys {#_3-管理后台「下游密钥」}

Sidebar navigation: **Console → Downstream Keys**

The Downstream Keys page manages project-level downstream API keys, not the global `PROXY_TOKEN`.

Use this page to configure and manage the following:

- Key name
- Expiration time
- Spending / request limits
- Model allowlist
- Route allowlist
- Site weight multipliers
- Enable or disable keys, reset usage, and view trends and statistics

You can manage all of these directly on the page without additional environment variables.

---

## Minimum Recommended Environment Variables for First Startup {#首次启动时-至少准备这些环境变量}

When **starting the service for the first time**, we recommend setting the following environment variables:

| Variable Name | Description | Default Value |
|--------|------|--------|
| `AUTH_TOKEN` | Initial admin login token | `change-me-admin-token` |
| `PROXY_TOKEN` | Initial downstream access token | `change-me-proxy-sk-token` |
| `PORT` | Service listening port | `4000` |
| `DATA_DIR` | Data directory (the default location for the SQLite database) | `./data` |
| `TZ` | Time zone | `Asia/Shanghai` |

---

## Environment Variable Configuration {#环境变量配置}

### 1. Startup and Deployment Settings {#_1-启动与部署级}

These settings are either process startup parameters or deployment options that currently have no UI controls:

| Variable | Description | Default |
|--------|------|--------|
| `PORT` | Port the service listens on | `4000` |
| `DATA_DIR` | Data directory (where the SQLite database is stored) | `./data` |
| `UPDATE_CENTER_RUNTIME_DIR` | Runtime directory for in-app upgrades | `./runtime` |
| `UPDATE_CENTER_RUNTIME_PERSISTENT` | Marks the runtime as persistent and enables upgrades | `false` |
| `TZ` | Time zone | `Asia/Shanghai` |
| `ACCOUNT_CREDENTIAL_SECRET` | Account credential encryption key (used to encrypt stored upstream account passwords) | Defaults to `AUTH_TOKEN` |
| `TRUSTED_PROXIES` | Trusted reverse proxy addresses (comma-separated IP addresses or CIDR ranges). Only connections from these addresses use `X-Forwarded-For`. Required when running behind a reverse proxy and relying on `ADMIN_IP_ALLOWLIST` or IP-based rate limiting | Empty (no forwarding headers are trusted) |

#### Rate Limiting for Authentication Failures {#鉴权失败限流}

The admin API and proxy API track failures separately. Each 60-second window starts with the first failure that counts toward the limit.

- Admin API: 60 failures per minute. A request counts only if it includes a non-empty token that does not match `AUTH_TOKEN`. Requests rejected by the admin IP allowlist do not count.
- Proxy API: 120 failures per minute. Only unknown tokens (`invalid`) count. Known keys that are disabled, have expired, have exceeded their spending limit, or have exhausted their request quota (`disabled`, `expired`, `over_cost`, `over_requests`) do not count.

For both APIs, missing credentials, successful authentication, and database errors neither count toward the limit nor clear existing records. In-flight requests do not reserve quota. Once the limit is reached, new token validation requests from the same source receive `429` and `Retry-After` (in seconds) before authentication. Even requests with valid tokens must wait until the window ends. Token validations already in progress continue to completion.

Responses WebSocket handshakes and token revalidation on each turn within a connection share the same quota as the HTTP proxy. A rate-limited handshake returns HTTP `429`. Clients that are already connected receive a `status: 429` error frame, with `error.retry_after` indicating the recommended wait time in seconds.

IPv4 requests are counted by address and IPv6 requests by `/64` prefix. IPv4-mapped addresses are counted under their corresponding IPv4 addresses. The loopback addresses `::1` and `127.0.0.1` share a counter. These rules do not affect the IP allowlist. When deploying behind a reverse proxy, configure `TRUSTED_PROXIES` correctly. Otherwise, requests behind the same proxy may share the quota for the proxy's address.

Counters are local to a single Metapi process, reset on restart, and are not shared across instances. The counter table shared by authentication and application endpoints holds up to 50,000 records. When the table reaches capacity, expired records are removed first. If the table is still full, the oldest window is evicted. Rate limits for application endpoints and cumulative quotas for downstream keys continue to apply independently.

### 2. OAuth and Provider Sign-In {#_2-oauth-与-provider-登录}

You only need to read this section if you want to override the default OAuth client configuration.

| Variable | Description | Default |
|--------|------|--------|
| `CODEX_CLIENT_ID` | Overrides the built-in Codex OAuth Client ID | Built-in default |
| `CLAUDE_CLIENT_ID` | Overrides the built-in Claude OAuth Client ID | Built-in default |
| `CLAUDE_CLIENT_SECRET` | Reserved Claude OAuth Client Secret (empty by default) | Empty |
| `GEMINI_CLI_CLIENT_ID` | Overrides the built-in Gemini CLI OAuth Client ID | Built-in default |
| `GEMINI_CLI_CLIENT_SECRET` | Overrides the built-in Gemini CLI OAuth Client Secret | Built-in default |

Notes:

- `Antigravity` currently requires no additional environment variables to enable.
- If your deployment environment has limited access to the provider, configure the **System Proxy** in the UI first.
- If the OAuth page is hosted on a remote server, you may also need to use an SSH tunnel or enter the callback manually. See [OAuth Management](./oauth.md) for details.

### 3. In-App Update Center {#_3-应用内更新中心}

Configure the following fields under **Settings → Update Center**:

| Field | Description | Default |
|------|------|--------|
| `enabled` | Whether to allow downloading and switching to official server releases | `false` |
| `channel` | Update channel: `stable` for stable releases, `development` for development releases and subsequent stable releases | `stable` |
| `autoCheck` | Whether to check for updates periodically and generate in-app notifications | `false` |

For supported platforms, runtime volume mounts, and permission requirements, see [Deployment Guide → One-Click In-App Upgrades](./deployment.md#应用内一键升级).

### 4. Advanced Deployment Settings Currently Unavailable in the UI {#_4-当前没有-ui-的高级部署级参数}

The following settings primarily apply at the deployment level. We still recommend managing them through environment variables:

| Variable | Description | Default |
|--------|------|--------|
| `TOKEN_ROUTER_CACHE_TTL_MS` | Token routing cache TTL (ms) | `1500` |
| `PROXY_STICKY_SESSION_ENABLED` | Prefer reusing a channel that previously succeeded within the same downstream session | `true` |
| `PROXY_STICKY_SESSION_TTL_MS` | Session stickiness duration (ms) | `1800000` |
| `PROXY_LOG_RETENTION_DAYS` | Proxy log retention period (days) | `30` |
| `PROXY_LOG_RETENTION_PRUNE_INTERVAL_MINUTES` | Proxy log cleanup interval (minutes) | `30` |
| `MODEL_AVAILABILITY_PROBE_INTERVAL_MS` | Batch health check interval (ms) | `1800000` |
| `MODEL_AVAILABILITY_PROBE_TIMEOUT_MS` | Per-probe timeout for batch health checks (ms) | `15000` |
| `MODEL_AVAILABILITY_PROBE_CONCURRENCY` | Number of concurrent probes for batch health checks | `1` |

Note:

- The **batch health check toggle** is already available in the UI.
- Only advanced settings such as the interval, timeout, and concurrency still lack UI controls.

Session stickiness applies to Session, OAuth, and API Key upstream connections and requires downstream requests to include a recognizable session ID. Requests within the same session that share the same model, request path, and downstream key preferentially reuse the same channel. If the channel becomes unavailable or no longer meets the routing criteria, a new channel is selected. Session stickiness does not enable the Session-only concurrency queue for standard API Key connections. To run routing selection for every request, set `PROXY_STICKY_SESSION_ENABLED` to `false` and restart.

---

## Notification Channel Details {#通知渠道详细说明}

### Webhook {#webhook}

| UI / Variable | Description | Default |
|--------|------|--------|
| `WEBHOOK_ENABLED` | Enable Webhook notifications | `true` |
| `WEBHOOK_URL` | Webhook URL | Empty |

### Bark (iOS Push Notifications) {#bark-ios-推送}

| UI / Variable | Description | Default |
|--------|------|--------|
| `BARK_ENABLED` | Enable Bark push notifications | `true` |
| `BARK_URL` | Bark push notification URL | Empty |

### ServerChan {#server酱}

| UI / Variable | Description | Default |
|--------|------|--------|
| `SERVERCHAN_ENABLED` | Enable ServerChan notifications | `true` |
| `SERVERCHAN_KEY` | ServerChan SendKey (supports Max `scx-...`, ServerChan³ `sctp...`, and Turbo `SCT...`) | Empty |

### Telegram Bot {#telegram-bot}

| UI / Variable | Description | Default |
|--------|------|--------|
| `TELEGRAM_ENABLED` | Enable Telegram notifications | `false` |
| `TELEGRAM_BOT_TOKEN` | Telegram Bot Token (in the format `123456:abc`) | Empty |
| `TELEGRAM_CHAT_ID` | Chat ID for receiving messages (e.g., `-100xxxx` or `@channel`) | Empty |

**Setup steps:**

1. **Create a bot**: Search for [@BotFather](https://t.me/BotFather) in Telegram, send `/newbot`, and follow the prompts to set a name and obtain the Bot Token.
2. **Get the Chat ID**:
   - Private chat: Send a message to the bot, then use `getUpdates` or @userinfobot / @getmyid_bot to look up `chat.id`.
   - Group: Add the bot to the group, send a message, then use `getUpdates` to look up the group's Chat ID.
   - Channel: You can use `@your_channel` directly (provided the bot is a channel administrator).
3. **Enter the settings**: The recommended place to enter these values is the **Notification Settings** page.
4. **Reverse proxy for servers in mainland China**: If your server cannot connect directly to Telegram, you can configure `Telegram API Base URL` in the UI.
5. **Test**: After saving, click “Send Test Notification”.

### SMTP Email {#smtp-邮件}

| UI / Variable | Description | Default |
|--------|------|--------|
| `SMTP_ENABLED` | Enable email notifications | `false` |
| `SMTP_HOST` | SMTP server address | Empty |
| `SMTP_PORT` | SMTP port | `587` |
| `SMTP_SECURE` | Use SSL/TLS | `false` |
| `SMTP_USER` | SMTP username | Empty |
| `SMTP_PASS` | SMTP password | Empty |
| `SMTP_FROM` | Sender address | Empty |
| `SMTP_TO` | Recipient address | Empty |

### Alert Controls {#告警控制}

| UI / Variable | Description | Default |
|--------|------|--------|
| `NOTIFY_COOLDOWN_SEC` | Cooldown period for identical alerts (in seconds) to prevent duplicate notifications for the same event | `300` |

---

## Site Announcements {#站点公告}

For announcement sources, sync notifications, and how to clear announcements, see [Upstream Integration → Site Announcements](./upstream-integration.md#📰-站点公告).

## Update Notifications {#更新提醒}

When both `enabled` and `autoCheck` are enabled in the Update Center, Metapi periodically checks for official releases on the selected channel and saves the results as local runtime state.

- When a new candidate version is first detected on the selected channel, Metapi creates an in-app notification and sends a one-time alert through the configured notification channels.
- Subsequent checks for the same candidate version only update the local runtime state without sending duplicate alerts.
- These notifications do not trigger automatic upgrades. They direct users to “Settings → Update Center” to manually confirm and perform the upgrade.

## Next Steps {#下一步}

- [Deployment Guide](./deployment.md) — Docker Compose and reverse proxies
- [Client Integration](./client-integration.md) — Connect downstream applications
- [Upstream Integration](./upstream-integration.md) — Add and manage upstream platforms
- [OAuth Management](./oauth.md) — Authorize Codex / Claude / Gemini CLI / Antigravity
- [Operations Manual](./operations.md) — Backups, logs, and health checks
