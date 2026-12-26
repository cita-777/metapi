# ⚙️ Configuration Guide {#⚙️-配置说明}

## Overview {#概述}

Environment variables supply startup defaults and deployment parameters. Settings saved in the admin panel are stored in the active database and generally override those defaults. Changes to the database type, connection string, or SSL settings take effect after the backend restarts.

| What to change | Where to configure it |
|----------|----------|
| Admin token, global downstream token, schedules, system proxy, routing, batch probe toggle, IP allowlist, active database, and update center | System → Settings |
| Notification channels and alert cooldown | System → Notification Settings |
| Project-level downstream keys, quotas, and model permissions | Console → Downstream Keys |
| Initial tokens, port, data directory, time zone, credential encryption key, and update runtime directory | `.env` or container environment variables |
| OAuth client credentials, routing cache, log retention, probe intervals, and other advanced parameters | `.env` or container environment variables |

---

## Configuration Entry Points Overview {#配置入口总览}

### 1. Admin panel "Settings" {#_1-管理后台「设置」}

Sidebar entry: **System → Settings**

What can currently be configured directly here includes:

| UI item | Corresponding capability | How it takes effect |
|------|----------|----------|
| Admin login token | Subsequent modifications to `AUTH_TOKEN` | Takes effect immediately after saving |
| Scheduled tasks | `CHECKIN_CRON`, `BALANCE_REFRESH_CRON`, log cleanup schedule | Takes effect immediately after saving |
| System proxy | `SYSTEM_PROXY_URL` | Takes effect immediately after saving |
| Proxy failure detection | Failure keywords, empty-content failure detection | Takes effect immediately after saving |
| Codex upstream transport and session concurrency | WebSocket toggle, concurrency and queue parameters | Takes effect immediately after saving |
| Batch health checks | Background model availability probe toggle | Takes effect immediately after saving |
| Downstream access token | `PROXY_TOKEN` | Takes effect immediately after saving |
| Routing strategy | Cost/balance/usage weight, default unit price, first-token timeout, protocol fallback, failure cooldown cap | Takes effect immediately after saving |
| Global brand blocking | Global brand blocking | Takes effect immediately after saving and triggers a route rebuild |
| Global model allowlist | Global model allowlist | Takes effect immediately after saving and triggers a route rebuild |
| Database migration / runtime database | `DB_TYPE`, `DB_URL`, `DB_SSL` | Takes effect after the next backend restart following save |
| Update center | Official Releases, local version, and upgrade strategy | Takes effect immediately after saving |
| Session and security | `ADMIN_IP_ALLOWLIST` | Takes effect immediately after saving |

### 2. Admin panel "Notification Settings" {#_2-管理后台「通知设置」}

Sidebar entry: **System → Notification Settings**

A dedicated page is now available for direct configuration:

| UI item | Notes | How it takes effect |
|------|------|----------|
| Webhook | WeCom / Feishu / generic Webhook | Takes effect immediately after saving |
| Bark | Bark push URL and toggle | Takes effect immediately after saving |
| ServerChan | SendKey and toggle | Takes effect immediately after saving |
| Telegram | API Base URL, Chat ID, Topic ID, Bot Token, whether to use the system proxy | Takes effect immediately after saving |
| SMTP | SMTP host, port, account, password, sender/recipient addresses | Takes effect immediately after saving |
| Alert cooldown | `NOTIFY_COOLDOWN_SEC` | Takes effect immediately after saving |

The Notification Settings page already supports:

- Saving directly
- Sending a test notification directly
- Masking saved sensitive fields from being echoed back

Notification configuration can be completed directly on this page, with no need to memorize environment variable names first.

### 3. Admin panel "Downstream Keys" {#_3-管理后台「下游密钥」}

Sidebar entry: **Console → Downstream Keys**

The "Downstream Keys" page is responsible for project-level downstream API Keys, not the global `PROXY_TOKEN`.

What is suited for configuration here:

- Key name
- Expiration time
- Cost / request limits
- Model allowlist
- Route allowlist
- Site weight multiplier
- Enable/disable, reset usage, trends, and statistics

These capabilities can be handled directly on the page without depending on environment variables.

---

## At First Startup, Prepare at Least These Environment Variables {#首次启动时-至少准备这些环境变量}

**When running the service for the first time**, it is recommended to prepare the following in environment variables first:

| Variable name | Notes | Default value |
|--------|------|--------|
| `AUTH_TOKEN` | Initial admin login token | `change-me-admin-token` |
| `PROXY_TOKEN` | Initial downstream access token | `change-me-proxy-sk-token` |
| `PORT` | Service listening port | `4000` |
| `DATA_DIR` | Data directory (SQLite lands here by default) | `./data` |
| `DB_SSL_CA_PATH` | Path to the CA bundle in PEM format for MySQL or PostgreSQL. Read only when database SSL is enabled. | Empty |
| `TZ` | Time zone | `Asia/Shanghai` |

---

## Environment Variable Configuration {#环境变量配置}

### 1. Startup and Deployment-Level {#_1-启动与部署级}

These configurations are either process startup parameters or deployment items that currently genuinely have no UI:

| Variable name | Description | Default value |
|--------|------|--------|
| `PORT` | Service listening port | `4000` |
| `DATA_DIR` | Data directory (SQLite database storage location) | `./data` |
| `UPDATE_CENTER_RUNTIME_DIR` | In-app upgrade runtime directory | `./runtime` |
| `UPDATE_CENTER_RUNTIME_PERSISTENT` | Mark runtime as persistent and enable upgrade capability | `false` |
| `TZ` | Time zone | `Asia/Shanghai` |
| `ACCOUNT_CREDENTIAL_SECRET` | Account credential encryption key (used to encrypt stored upstream account passwords) | Defaults to `AUTH_TOKEN` |
| `TRUSTED_PROXIES` | Trusted reverse proxy addresses (comma-separated IP / CIDR). Only connections from these addresses will use `X-Forwarded-For`; required when placed behind a reverse proxy and relying on `ADMIN_IP_ALLOWLIST` or IP-based rate limiting | Empty (does not trust any forwarding headers) |

#### Database TLS {#数据库-tls}

Set `DB_SSL=true` or enable database SSL in the admin panel to verify the server certificate chain and hostname for MySQL and PostgreSQL. Connection tests, migrations, and the active database enforce the same checks. Connection string options cannot turn these checks off. With the setting off, the driver handles TLS according to the original connection string. SQLite is unaffected.

For a private CA, mount its PEM bundle read-only in the container, set `DB_SSL_CA_PATH` to the path inside the container, and restart the backend. This bundle takes precedence over the CA in the connection string and replaces the default trust list for database connections. Before upgrading, check that the hostname in `DB_URL` matches the certificate and the service can read the file. The connection will fail if either check fails.

### 2. OAuth and Provider Login {#_2-oauth-与-provider-登录}

This section is only needed if you need to override the default OAuth client configuration.

| Variable name | Description | Default value |
|--------|------|--------|
| `CODEX_CLIENT_ID` | Override the built-in Codex OAuth Client ID | Built-in default |
| `CLAUDE_CLIENT_ID` | Override the built-in Claude OAuth Client ID | Built-in default |
| `CLAUDE_CLIENT_SECRET` | Reserved Claude OAuth Client Secret (empty by default) | Empty |
| `GEMINI_CLI_CLIENT_ID` | Override the built-in Gemini CLI OAuth Client ID | Built-in default |
| `GEMINI_CLI_CLIENT_SECRET` | Override the built-in Gemini CLI OAuth Client Secret | Built-in default |

Notes:

- `Antigravity` can currently be enabled without additional environment variables.
- If provider access is restricted in your deployment environment, first configure the **System Proxy** in the UI.
- If the OAuth page runs on a remote server, also consider an SSH tunnel or manually filling in the callback. See [OAuth Management](./oauth.md) for details.

### 3. In-App Update Center {#_3-应用内更新中心}

Configure these fields in **Settings → Update Center**:

| Field | Description | Default value |
|------|------|--------|
| `enabled` | Whether to allow downloading and switching to official server Releases | `false` |
| `channel` | Update channel: `stable` stable release, `development` development builds and subsequent stable releases | `stable` |
| `autoCheck` | Whether to periodically check and generate in-app reminders | `false` |

For supported platforms, runtime volume mounts, and permissions, see [Deployment → In-app upgrades](./deployment.md#应用内一键升级).

### 4. Advanced Deployment-Level Parameters That Currently Have No UI {#_4-当前没有-ui-的高级部署级参数}

The following parameters are currently more deployment-level, and it is still recommended to maintain them via environment variables:

| Variable name | Description | Default value |
|--------|------|--------|
| `TOKEN_ROUTER_CACHE_TTL_MS` | Token routing cache TTL (milliseconds) | `1500` |
| `PROXY_STICKY_SESSION_ENABLED` | Prefer reusing a channel that has already succeeded for the same downstream session | `true` |
| `PROXY_STICKY_SESSION_TTL_MS` | Session stickiness lifetime (milliseconds) | `1800000` |
| `PROXY_LOG_RETENTION_DAYS` | Proxy log retention days | `30` |
| `PROXY_LOG_RETENTION_PRUNE_INTERVAL_MINUTES` | Proxy log cleanup task execution interval (minutes) | `30` |
| `MODEL_AVAILABILITY_PROBE_INTERVAL_MS` | Batch health check interval (milliseconds) | `1800000` |
| `MODEL_AVAILABILITY_PROBE_TIMEOUT_MS` | Batch health check single-probe timeout (milliseconds) | `15000` |
| `MODEL_AVAILABILITY_PROBE_CONCURRENCY` | Batch health check concurrency | `1` |

Notes:

- **The batch health check switch itself** is already available in the UI.
- Only the more advanced details such as interval, timeout, and concurrency still have no UI here.

Session stickiness applies to Session, OAuth, and API Key upstream connections and requires downstream requests to carry a recognizable session ID. Sessions with the same model, request path, and downstream key prefer reusing the same channel; another channel is selected if the previous one fails or no longer meets the routing conditions. This does not enable the Session-specific concurrency queue for ordinary API Key connections. To make each request participate in routing selection again, set `PROXY_STICKY_SESSION_ENABLED` to `false` and restart.

---

## Notification Channel Details {#通知渠道详细说明}

### Webhook {#webhook}

| UI / Variable | Description | Default |
|--------|------|--------|
| `WEBHOOK_ENABLED` | Enable Webhook notifications | `true` |
| `WEBHOOK_URL` | Webhook delivery URL | Empty |

### Bark (iOS push) {#bark-ios-推送}

| UI / Variable | Description | Default |
|--------|------|--------|
| `BARK_ENABLED` | Enable Bark push | `true` |
| `BARK_URL` | Bark push URL | Empty |

### ServerChan {#server酱}

| UI / Variable | Description | Default |
|--------|------|--------|
| `SERVERCHAN_ENABLED` | Enable ServerChan notifications | `true` |
| `SERVERCHAN_KEY` | ServerChan SendKey | Empty |

### Telegram Bot {#telegram-bot}

| UI / Variable | Description | Default |
|--------|------|--------|
| `TELEGRAM_ENABLED` | Enable Telegram notifications | `false` |
| `TELEGRAM_BOT_TOKEN` | Telegram Bot Token (format: `123456:abc`) | Empty |
| `TELEGRAM_CHAT_ID` | Chat ID to receive messages (e.g., `-100xxxx` or `@channel`) | Empty |

**Configuration steps:**

1. **Create a bot**: In Telegram, search for [@BotFather](https://t.me/BotFather), send `/newbot`, and follow the prompts to set a name and obtain the Bot Token.
2. **Get the Chat ID**:
   - Private chat: After messaging the bot, use `getUpdates` or @userinfobot / @getmyid_bot to view `chat.id`.
   - Group: After adding the bot to the group and sending a message, use `getUpdates` to view the group Chat ID.
   - Channel: You can use `@your_channel` directly (provided the bot is a channel administrator).
3. **Where to enter it**: Preferably fill it in on the **Notification Settings** page.
4. **Reverse proxy for mainland servers**: If the server cannot connect directly to Telegram, you can enter `Telegram API Base URL` in the UI.
5. **Test**: After saving, click "Send Test Notification" directly.

### SMTP email {#smtp-邮件}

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

### Alert controls {#告警控制}

| UI / Variable | Description | Default |
|--------|------|--------|
| `NOTIFY_COOLDOWN_SEC` | Cooldown period for identical alerts (seconds) to prevent duplicate notifications for the same event | `300` |

---

## Site announcements {#站点公告}

For supported sources, sync notifications, and clearing announcements, see [Upstream integration → Site announcements](./upstream-integration.md#📰-站点公告).

## Update reminders {#更新提醒}

When both `enabled` and `autoCheck` are enabled in the Update Center, it periodically checks the official Release for the selected channel and saves the result as local runtime state.

- When a new candidate version for the selected channel is first discovered, it is written to in-app notifications and sent once through the existing notification channels.
- Subsequent repeated checks for the same candidate only update the local runtime state and do not resend the same reminder.
- These reminders do not automatically trigger an upgrade; they only take the user to "Settings → Update Center" to continue manual confirmation and execution.

## Next steps {#下一步}

- [Deployment guide](./deployment.md) — Docker Compose and reverse proxy
- [Client integration](./client-integration.md) — Connect downstream applications
- [Upstream integration](./upstream-integration.md) — Add and manage upstream platforms
- [OAuth management](./oauth.md) — Authorize Codex / Claude / Gemini CLI / Antigravity
- [Operations manual](./operations.md) — Backups, logs, and health checks
