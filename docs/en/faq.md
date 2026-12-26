# ❓ Frequently Asked Questions (FAQ) {#❓-常见问题-faq}

<a id="account-auth-guide"></a>

## Account Authentication Methods and Compatibility (Session / API Key / OAuth) {#账号认证方式与兼容性-session-api-key-oauth}

### Q: Which should I choose: Access Token, Cookie, API Key, or OAuth? {#q-access-token、cookie、api-key、oauth-应该选哪个}

**A:** The most reliable way to decide is not simply to check whether you have a “Token,” but first to identify the type of upstream you’re connecting to:

| Method | Features | Use cases |
|------|----------|----------|
| **Access Token (system access token)** | Stable, suitable for long-term use and multiple accounts | Standard New API and similar panel sites |
| **Cookie (browser login session)** | Broad compatibility, but more likely to expire | When an Access Token is unavailable, modified sites such as AnyRouter, or special fallback scenarios |
| **API Key** | Simplest option; suitable for proxy calls | OpenAI / Claude / Gemini-compatible endpoints, CPA, and various official presets |
| **OAuth** | Browser authorization | [Supported providers](./oauth.md#当前支持的-provider) |

In short:

1. For panel-based sites, prefer **Access Token**
2. Use **Cookie** only with panels that explicitly support browser sessions
3. For compatible APIs, CPA, and official presets, prefer **API Key**

### Q: How do I switch authentication methods in Metapi? {#q-在-metapi-里怎么切换认证方式}

**A:** Choose the appropriate entry point based on your interface version and credential type.

1. **2.x regular connections**. In “Sites and connections,” select “Add connection,” then enter a site access token, login credentials, or API Key, depending on what the site supports.
2. **1.x regular connections**. Add panel accounts under “Connection Management” in “Connections.” To use an API Key, select “Add Key” on an existing site under “Site Management.”
3. **Subscription authorization**. In both versions, select a provider under “OAuth accounts” and complete authorization.

If you’re not sure which page to use, start with [Upstream Integration](/upstream-integration).

### Q: Using NewAPI as an example, where do I generate an Access Token? {#q-以-newapi-为例-access-token-在哪里生成}

**A:** The usual path is: **Console → Personal Settings → Security Settings → System Access Token**.  
Access tokens for newer versions of New API start with `nap_`. When adding a connection, select “Site access token.” For details on which permissions to select, see [Upstream Integration](./upstream-integration.md#账号凭证类型).

Newer versions of New API use short-lived sessions for panel login. To manage a site long-term, use the personal access token issued by that site.

### Q: When should I use OAuth directly? {#q-什么情况下应该直接走-oauth}

**A:** See [OAuth Management → Differences from regular sites / API Keys](./oauth.md#和普通站点-api-key-的区别).

### Q: Why are modified sites such as AnyRouter more prone to errors? {#q-anyrouter-这类魔改站点为什么更容易报错}

**A:** Metapi treats AnyRouter as a NewAPI-compatible site, but many instances hide the Access Token entry or add an extra login shield. We recommend:

1. If the site’s backend can generate a system access token, select “Site access token”
2. If there’s no Access Token entry, or verification is blocked by a shield or authentication page, switch to importing a Cookie
3. If an HTML shield page error is returned, complete verification in your browser first, then bind the site again

### Q: How should I connect CPA / CLIProxyAPI? {#q-cpa-cliproxyapi-应该怎么接}

**A:** These sites now use the `cliproxyapi` platform type. We recommend adding an API Key directly rather than treating them as panel sites that support check-ins or login. For detailed steps, see [Upstream Integration](/upstream-integration).

### Q: How should I handle Sub2API sites? {#q-sub2api-站点怎么处理}

**A:** For details on email and password login, Session binding, and when to use an API Key, see [Upstream Integration → Sub2API](./upstream-integration.md#sub2api).

## Deployment {#部署相关}

### Q: I can’t access the admin dashboard after startup {#q-启动后无法访问管理后台}

**A:** Troubleshooting steps:

1. Confirm that the container is running normally: `docker compose ps`
2. Confirm that the port mapping is correct: `docker compose logs | grep listening`
3. Check that the port is allowed through the firewall (default: 4000)
4. If you’re using a reverse proxy, confirm that it’s configured correctly

### Q: Login failed with an invalid token message {#q-登录失败-提示令牌无效}

**A:** First, confirm that you entered the admin token, not the proxy token. The token used to log in to the admin dashboard is `AUTH_TOKEN`. Note:

- The initial admin token is the `AUTH_TOKEN` set at startup
- If you haven’t explicitly set `AUTH_TOKEN` in a non-Compose setup, its default value is `change-me-admin-token` (recommended for local debugging only)
- If you reuse an old SQLite `data/` directory, or the current instance has switched to MySQL / Postgres, the system will prioritize the `auth_token` setting in the currently running database (which may override the current environment variable)
- When using a `.env` file, confirm that the file path is correct and that the value does not need quotation marks

### Q: Docker Compose startup fails with `AUTH_TOKEN is required` {#q-docker-compose-启动报错-auth-token-is-required}

**A:** You’re using the `${AUTH_TOKEN:?}` syntax, so you need to set an environment variable first:

```bash
export AUTH_TOKEN=your-token
export PROXY_TOKEN=your-proxy-token
docker compose up -d
```

Or use a `.env` file.

### Q: After upgrading Docker from 1.3.x, it says migrate.js can’t be found or .locks-database-floor can’t be created {#q-docker-从-1-3-x-升级后提示找不到-migrate-js-或无法创建-locks-database-floor}

**A:** The former usually means the panel still has an outdated startup command; the latter means the old volume isn’t writable by the service user. Restore the image’s default entrypoint and command, then start once without `user:`. The entrypoint will do its best to repair ownership of Metapi files, ignoring unrelated directories and backups in the volume.  
An explicitly configured non-root user must be able to read and write the database, lock, and runtime directories, and read the state and current version.  
For specific permissions and manual commands, see [Upgrade Notes for 1.3.x](./deployment.md#docker-upgrade-13).

### Q: The desktop app fails to start {#q-桌面版启动失败}

**A:** Troubleshooting steps:

1. Confirm that you downloaded the desktop installer matching your operating system
2. If Windows displays an unknown publisher warning on first launch, first confirm that the installer came from the official Releases page
3. If the desktop app reports that the backend failed to start, first check the log directory in the tray menu
4. To deploy on a server, use Docker / Docker Compose instead of the desktop installer

---

## Proxy {#代理相关}

### Q: The downstream client reports 401 / 403 {#q-下游客户端提示-401-403}

**A:** Troubleshooting:

- Confirm that you’re using `PROXY_TOKEN` (the proxy token), not `AUTH_TOKEN` (the admin token)
- Confirm that the reverse proxy correctly forwards the `Authorization` request header
- Check whether `ADMIN_IP_ALLOWLIST` is set and restricting access

### Q: `GET /v1/models` returns an empty list {#q-get-v1-models-返回空列表}

**A:** Possible causes:

1. No sites or accounts have been added
2. The account is in the `unhealthy` state — check and refresh it on the Account Management page
3. No tokens have been synced — click “Sync” on the Token Management page
4. No models were found — manually trigger a model refresh. If you recently changed sites, accounts, or routes, go to “Settings → Clear cache and rebuild routes” or “TokenRoutes → Rebuild routes” and try again

### Q: Non-streaming works, but streaming output is abnormal (stuck, garbled, or truncated) {#q-非流式正常-但流式输出异常-卡住、乱码、截断}

**A:** This is almost always caused by reverse proxy configuration. Check that:

1. For Nginx: add `proxy_buffering off;`
2. `text/event-stream` Content-Type is not rewritten
3. No CDN or intermediate layer is caching SSE responses

See the [Deployment Guide](./deployment.md#nginx) for the full Nginx configuration.

### Q: A model is shown as available, but calls to it fail {#q-某模型显示可用-但实际调用失败}

**A:** Test the model directly in the “Model Tester” in the admin console to see the specific reason for the failure:

- **Upstream account status is abnormal**: The account credentials have expired or the account has been disabled
- **Channel is in cooldown**: Recent requests to this channel failed, so the system automatically placed it in cooldown (10 minutes by default)
- **Upstream model is offline**: The upstream site has removed this model
- **Insufficient balance**: The corresponding account has run out of balance

### Q: Request latency is very high {#q-请求延迟很高}

**A:** Things to check:

- Check the latency distribution in the proxy logs
- Check whether cooldown has caused requests to use a more distant or slower upstream
- Adjust route weights to lower the priority of `COST_WEIGHT` and raise the priority of channels with higher success rates

---

## Downstream API Keys {#下游-api-key-相关}

### Q: How can I limit usage for different projects or teams? {#q-如何限制不同项目-团队的用量}

**A:** In the admin console, go to **Console → Downstream Keys** and create a separate Key for each project. You can configure the following independently:

- Cost limit (MaxCost) and request limit (MaxRequests)
- Model allowlist (limits available models; supports wildcards and regular expressions)
- Route allowlist (limits which routing rules can be used)
- Site multipliers (controls upstream preferences for different projects)

### Q: What is the difference between a downstream Key and PROXY_TOKEN? {#q-下游-key-和-proxy-token-有什么区别}

**A:** `PROXY_TOKEN` is the global proxy token and has full permissions. A downstream Key provides fine-grained, project-level controls. You can set an expiration time, usage limits, and model restrictions, making it suitable for sharing across multiple teams.

---

## Check-ins {#签到相关}

### Q: Check-in keeps failing {#q-签到一直失败}

**A:** Possible causes:

- The upstream site does not support check-ins
- The account credentials have expired (the system will attempt to log in again automatically)
- The site API has changed — check whether Metapi is up to date

### Q: Check-in succeeds, but the reward is shown as 0 {#q-签到成功但奖励显示为-0}

**A:** Some sites’ check-in APIs do not return the reward amount. Metapi will try to estimate the reward from income logs, but there may be a delay.

---

## Data {#数据相关}

### Q: How do I migrate data? {#q-数据迁移怎么做}

**A:** There are two approaches:

1. **Import/export within the application** (recommended): Use the Import/Export page in the admin console. Suitable for migrations between SQLite, MySQL, Postgres, and Desktop.
2. **Directory migration**: Only applies to instances currently running on SQLite (including the local data directory for the desktop version).
3. **Native database migration**: If the current database is MySQL or Postgres, use the database’s own backup and restore tools rather than copying only `data/`

### Q: How do I clean up historical data? {#q-如何清理历史数据}

**A:** Proxy logs and check-in logs continue to grow. You can clear historical records from the corresponding pages in the admin console. To also reset route occupancy statistics to zero, go to “Settings → Clear occupancy and usage logs.”

### Q: How do I avoid leaking sensitive information when making the project open source? {#q-开源发布时如何避免泄露敏感信息}

**A:**

- Make sure `.gitignore` includes `.env`, `data/`, and `tmp/`
- Rotate secrets before publishing (upstream account passwords, notification SMTP credentials, and Webhook URLs)
- Use a new repository or clean the Git history before making it public
- Check whether backup JSON files contain credentials

---

## More Help {#更多帮助}

If the information above did not resolve your issue:

- [Search existing Issues](https://github.com/cita-777/metapi/issues?q=is%3Aissue) — See whether anyone has encountered the same issue
- [Submit a new Issue](https://github.com/cita-777/metapi/issues/new) — Report a bug or suggest a feature
- [Join the discussion](https://github.com/cita-777/metapi/discussions) — Ask questions and share experiences
