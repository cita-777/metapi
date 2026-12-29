# ⚙️ Configuration Guide {#⚙️-配置说明}

## Overview {#概述}

Environment variables provide startup defaults and deployment parameters. Settings saved in the admin console are written to the current runtime database and usually override defaults provided by environment variables; the runtime database type, connection string, and SSL settings take effect after the backend is restarted.

| What to change | Configuration entry |
|----------|----------|
| Admin token, global downstream token, scheduled tasks, system proxy, routing strategy, batch availability check toggle, security allowlist, runtime database, and update center | System → Settings |
| Notification channels and alert cooldown period | System → Notification settings |
| Project-level downstream Keys, limits, and model permissions | Console → Downstream keys |
| Initial tokens, port, data directory, time zone, credential encryption key, and update runtime directory | `.env` or container environment variables |
| Advanced parameters such as OAuth client credentials, routing cache, log retention, and probe interval | `.env` or container environment variables |

---

## Overview of Configuration Entries {#配置入口总览}

### 1. Admin Console “Settings” {#_1-管理后台「设置」}

Sidebar entry: **System → Settings**

The following items can currently be configured directly here:

| UI item | Corresponding capability | How it takes effect |
|------|----------|----------|
| Admin login token | Subsequent changes to `AUTH_TOKEN` | Takes effect immediately after saving |
| Scheduled tasks | `CHECKIN_CRON`, `BALANCE_REFRESH_CRON`, and log cleanup schedule | Takes effect immediately after saving |
| System proxy | `SYSTEM_PROXY_URL` | Takes effect immediately after saving |
| Proxy failure detection | Failure keywords, empty-content failure detection | Takes effect immediately after saving |
| Codex upstream transport and session concurrency | WebSocket toggle, concurrency and queue parameters | Takes effect immediately after saving |
| Batch availability check | Background model availability probe toggle | Takes effect immediately after saving |
| Downstream access token | `PROXY_TOKEN` | Takes effect immediately after saving |
| Routing strategy | Cost/balance/usage-rate weights, default unit price, first-token timeout, protocol fallback, failure cooldown limit | Takes effect immediately after saving |
| Global brand blocking | Global brand blocking | Takes effect immediately after saving and triggers a route rebuild |
| Global model allowlist | Global model allowlist | Takes effect immediately after saving and triggers a route rebuild |
| Database migration / runtime database | `DB_TYPE`, `DB_URL`, `DB_SSL` | Takes effect after the next backend restart |
| Update center | Official Releases, local version, and upgrade strategy | Takes effect immediately after saving |
| Sessions and security | `ADMIN_IP_ALLOWLIST` | Takes effect immediately after saving |

### 2. Admin Console “Notification settings” {#_2-管理后台「通知设置」}

Webhook, Bark, Telegram API, and site base URLs entered in the admin console can be up to 8,192 characters long. Backup imports validate these fields before writing them; for ALL-API-Hub, the site and API credential URLs are checked before domain extraction. If a URL is too long, shorten it and try again; the system will not truncate it automatically.

Sidebar entry: **System → Notification settings**

The following items can currently be configured directly on a dedicated page:

| UI item | Description | How it takes effect |
|------|------|----------|
| Webhook | WeCom / Lark / generic Webhook | Takes effect immediately after saving |
| Bark | Bark push URL and toggle | Takes effect immediately after saving |
| ServerChan | SendKey and toggle | Takes effect immediately after saving |
| Telegram | API Base URL, Chat ID, Topic ID, Bot Token, whether to use the system proxy | Takes effect immediately after saving |
| SMTP | SMTP host, port, account, password, sender/recipient addresses | Takes effect immediately after saving |
| Alert cooldown period | `NOTIFY_COOLDOWN_SEC` | Takes effect immediately after saving |

The Notification settings page supports:

- Saving directly
- Sending a test notification directly
- Hiding saved sensitive fields in responses

Notification settings can be configured directly on this page; there is no need to look up environment variable names first.

### 3. Admin Console “Downstream keys” {#_3-管理后台「下游密钥」}

Sidebar entry: **Console → Downstream keys**

The “Downstream keys” page manages project-level downstream API Keys, not the global `PROXY_TOKEN`.

Items suitable for configuration here:

- Key name
- Expiration time
- Cost/request limits
- Model allowlist
- Route allowlist
- Site weight multiplier
- Enable/disable, reset usage, trends, and statistics

These capabilities can be managed directly on the page without relying on additional environment variables.

---

## For the First Startup, Prepare at Least These Environment Variables {#首次启动时-至少准备这些环境变量}

When **starting the service for the first time**, it is recommended to prepare the following environment variables:

| Variable | Description | Default |
|--------|------|--------|
| `AUTH_TOKEN` | Initial admin login token | `change-me-admin-token` |
| `PROXY_TOKEN` | Initial downstream access token | `change-me-proxy-sk-token` |
| `PORT` | Service listening port | `4000` |
| `DATA_DIR` | Data directory (SQLite is stored here by default) | `./data` |
| `TZ` | Time zone | `Asia/Shanghai` |

---

## Environment Variable Configuration {#环境变量配置}

### 1. Startup and Deployment-Level {#_1-启动与部署级}

These settings either belong to process startup parameters or are deployment options that currently have no UI:

| Variable name | Description | Default value |
|--------|------|--------|
| `PORT` | Service listening port | `4000` |
| `DATA_DIR` | Data directory (SQLite database storage location) | `./data` |
| `DB_SSL_CA_PATH` | Path to the CA bundle in PEM format for MySQL or PostgreSQL. Read only when database SSL is enabled. | Empty |
| `UPDATE_CENTER_RUNTIME_DIR` | In-app upgrade runtime directory | `./runtime` |
| `UPDATE_CENTER_RUNTIME_PERSISTENT` | Mark the runtime as persistent and enable upgrade capabilities | `false` |
| `TZ` | Time zone | `Asia/Shanghai` |
| `ACCOUNT_CREDENTIAL_SECRET` | Account credential encryption key (used to encrypt stored upstream account passwords) | Defaults to `AUTH_TOKEN` |
| `TRUSTED_PROXIES` | Trusted reverse proxy addresses (comma-separated IPs / CIDRs). Only connections from these addresses will use `X-Forwarded-For`; this must be set when running behind a reverse proxy and relying on `ADMIN_IP_ALLOWLIST` or rate limiting by IP | Empty (no forwarded headers trusted) |

#### Database TLS {#数据库-tls}

Set `DB_SSL=true` or enable database SSL in the admin panel to verify the server certificate chain and hostname for MySQL and PostgreSQL. Connection tests, migrations, and the active database enforce the same checks. Connection string options cannot turn these checks off. With the setting off, the driver handles TLS according to the original connection string. SQLite is unaffected.

For a private CA, mount its PEM bundle read-only in the container, set `DB_SSL_CA_PATH` to the path inside the container, and restart the backend. This bundle takes precedence over the CA in the connection string and replaces the default trust list for database connections. Before upgrading, check that the hostname in `DB_URL` matches the certificate and the service can read the file. The connection will fail if either check fails.

#### Authentication Failure Rate Limiting {#鉴权失败限流}

The admin API and proxy API are tracked separately, with a 60-second window starting from the first counted failure:

- Admin: 60 requests per minute. Counted only when a request includes a non-empty token that does not match `AUTH_TOKEN`. Admin IP allowlist denials are not counted.
- Proxy: 120 requests per minute. Only unknown tokens (`invalid`) are counted. Known keys that are disabled, expired, over their spending limit, or out of uses (`disabled`, `expired`, `over_cost`, `over_requests`) are not counted.

Missing credentials at either endpoint, successful authentication, and database errors are not counted and do not clear existing records. In-flight requests do not reserve quota. Once the limit is reached, new token validations from the same source receive `429` and `Retry-After` (seconds) before authentication; valid tokens must also wait until the window ends. Validations that have already started continue to completion.

The Responses WebSocket handshake and each in-connection token revalidation share a quota with the HTTP proxy. If the handshake is rate-limited, it returns HTTP `429`; connected clients receive an error frame with `status: 429`, where `error.retry_after` indicates the suggested wait time in seconds.

IPv4 is counted by address, IPv6 by the `/64` prefix, and IPv4-mapped addresses are counted as their corresponding IPv4 addresses. The loopback addresses `::1` and `127.0.0.1` share a count. This rule does not change the IP allowlist. For reverse proxy deployments, set `TRUSTED_PROXIES` correctly; otherwise, requests behind the same proxy may share the proxy address's quota.

Counters apply only within a single Metapi process, reset on restart, and are not shared across instances. The counter table shared by authentication and business endpoints retains at most 50,000 records. When capacity is reached, expired records are cleaned up first; if the table is still full, the oldest-created window is evicted. Business endpoint rate limits and cumulative downstream key quotas remain in effect separately.

### 2. OAuth and Provider Login {#_2-oauth-与-provider-登录}

Read this section only if you need to override the default OAuth client configuration.

| Variable name | Description | Default value |
|--------|------|--------|
| `CODEX_CLIENT_ID` | Override the built-in Codex OAuth Client ID | Built-in default |
| `CLAUDE_CLIENT_ID` | Override the built-in Claude OAuth Client ID | Built-in default |
| `CLAUDE_CLIENT_SECRET` | Reserved Claude OAuth Client Secret (left blank by default) | Empty |

Notes:

- `Antigravity` can currently be enabled without any additional environment variables.
- If your deployment environment has restricted access to the provider, first configure the **system proxy** in the UI.
- If the OAuth page is running on a remote server, also consider an SSH tunnel or manually entering the callback. See [OAuth Management](./oauth.md).

### 3. In-App Update Center {#_3-应用内更新中心}

Configure the following fields under **Settings → Update Center**:

| Field | Description | Default value |
|------|------|--------|
| `enabled` | Whether to allow downloading and switching to official server Releases | `false` |
| `channel` | Update channel: `stable` stable releases, `development` development releases and subsequent stable releases | `stable` |
| `autoCheck` | Whether to check periodically and generate in-app notifications | `false` |

For supported platforms, runtime volume mounts, and permission requirements, see [Deployment Guide → One-Click In-App Upgrade](./deployment.md#应用内一键升级).

### 4. Advanced Deployment-Level Parameters Not Currently Available in the UI {#_4-当前没有-ui-的高级部署级参数}

The following parameters are currently more deployment-oriented and are still best maintained through environment variables:

| Variable Name | Description | Default |
|--------|------|--------|
| `TOKEN_ROUTER_CACHE_TTL_MS` | Token routing cache TTL (milliseconds) | `1500` |
| `PROXY_STICKY_SESSION_ENABLED` | Prefer reusing a channel that has previously succeeded for the same downstream session | `true` |
| `PROXY_STICKY_SESSION_TTL_MS` | Session stickiness duration (milliseconds) | `1800000` |
| `PROXY_LOG_RETENTION_DAYS` | Proxy log retention period (days) | `30` |
| `PROXY_LOG_RETENTION_PRUNE_INTERVAL_MINUTES` | Proxy log cleanup interval (minutes) | `30` |
| `MODEL_AVAILABILITY_PROBE_INTERVAL_MS` | Bulk health check interval (milliseconds) | `1800000` |
| `MODEL_AVAILABILITY_PROBE_TIMEOUT_MS` | Timeout for each bulk health check probe (milliseconds) | `15000` |
| `MODEL_AVAILABILITY_PROBE_CONCURRENCY` | Bulk health check concurrency | `1` |

Note:

- **The bulk health check toggle itself** is already available in the UI.
- Only the more advanced settings—interval, timeout, and concurrency—are not yet available in the UI.

Session stickiness applies to upstream connections using Session, OAuth, and API Key authentication, and requires downstream requests to include a recognizable session ID. Sessions with the same model, request path, and downstream key will preferentially reuse a channel; if a channel becomes unavailable or no longer meets the routing criteria, another channel will be selected. This does not enable the Session-specific concurrency queue for standard API Key connections. To have each request participate in routing selection again, set `PROXY_STICKY_SESSION_ENABLED` to `false` and restart.

---

## Notification Channel Details {#通知渠道详细说明}

Use the final delivery URL. Both test and automatic notifications stop at an HTTP redirect and report its status code. The first request may already have delivered the message. Check the delivery history before sending it again.

### Webhook {#webhook}

| UI / Variable | Description | Default |
|--------|------|--------|
| `WEBHOOK_ENABLED` | Enable Webhook notifications | `true` |
| `WEBHOOK_URL` | Webhook URL | Empty |

### Bark (iOS Push Notifications) {#bark-ios-推送}

| UI / Variable | Description | Default |
|--------|------|--------|
| `BARK_ENABLED` | Enable Bark notifications | `true` |
| `BARK_URL` | Bark notification URL | Empty |

### ServerChan {#server酱}

| UI / Variable | Description | Default |
|--------|------|--------|
| `SERVERCHAN_ENABLED` | Enable ServerChan notifications | `true` |
| `SERVERCHAN_KEY` | ServerChan SendKey (supports Max `scx-...`, ServerChan³ `sctp...`, and Turbo `SCT...`) | Empty |

### Telegram Bot {#telegram-bot}

| UI / Variable | Description | Default |
|--------|------|--------|
| `TELEGRAM_ENABLED` | Enable Telegram notifications | `false` |
| `TELEGRAM_BOT_TOKEN` | Telegram Bot Token (in the form `123456:abc`) | Empty |
| `TELEGRAM_CHAT_ID` | Chat ID to receive messages (such as `-100xxxx` or `@channel`) | Empty |

**Setup steps:**

1. **Create a bot**: Search for [@BotFather](https://t.me/BotFather) on Telegram, send `/newbot`, follow the prompts to set a name, and then obtain the Bot Token.
2. **Get the Chat ID**:
   - Personal chat: After messaging the bot, use `getUpdates` or @userinfobot / @getmyid_bot to view `chat.id`.
   - Group: Add the bot to the group and send a message, then use `getUpdates` to view the group Chat ID.
   - Channel: You can use `@your_channel` directly, provided the bot is a channel administrator.
3. **Where to enter the settings**: It is recommended to enter them on the **Notification Settings** page.
4. **Reverse proxy for servers in mainland China**: If the server cannot connect directly to Telegram, enter `Telegram API Base URL` in the UI.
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

| UI / Variable | Description | Default value |
|--------|------|--------|
| `NOTIFY_COOLDOWN_SEC` | Quiet period for identical alerts (seconds), to prevent repeated notifications for the same event | `300` |

---

## Site Announcements {#站点公告}

For announcement sources, synced notifications, and clearing announcements, see [Upstream Integration → Site Announcements](./upstream-integration.md#📰-站点公告).

## Update Notifications {#更新提醒}

When both `enabled` and `autoCheck` are enabled in the update center, the system periodically checks the official releases for the selected channel and saves the results as local runtime state.

- When a new candidate version is first found for the selected channel, an in-app notification is created and sent once through the existing notification channels
- Subsequent checks for the same candidate only update local runtime state; they do not send the same notification again
- These notifications do not trigger upgrades automatically. They only direct users to "Settings → Update center" to manually review and proceed

## Next Steps {#下一步}

- [Deployment Guide](./deployment.md) — Docker Compose and reverse proxy
- [Client Integration](./client-integration.md) — Connect downstream applications
- [Upstream Integration](./upstream-integration.md) — Add and manage upstream platforms
- [OAuth Management](./oauth.md) — Authorize Codex / Claude / Antigravity
- [Operations Manual](./operations.md) — Backups, logs, and health checks
