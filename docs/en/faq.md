# ❓ Frequently Asked Questions (FAQ) {#❓-常见问题-faq}

<a id="account-auth-guide"></a>

## Account Authentication Methods and Compatibility (Session / API Key / OAuth) {#账号认证方式与兼容性-session-api-key-oauth}

### Q: Which should I choose: Access Token, Cookie, API Key, or OAuth? {#q-access-token、cookie、api-key、oauth-应该选哪个}

**A:** The most reliable way to decide is not just to check whether you have a “Token,” but first to identify the type of upstream you’re connecting to:

| Method | Features | Use cases |
|------|------|----------|
| **Access Token (system access token)** | Stable, suitable for long-term use and multiple accounts | Standard New API and similar panel sites |
| **Cookie (browser login session)** | Strong compatibility, but more likely to expire | Sites that don’t provide an Access Token or require a browser login session |
| **API Key** | Simplest option; suitable for proxy calls | OpenAI / Claude / Gemini-compatible endpoints, CPA, and various official presets |
| **OAuth** | Browser authorization | [Supported providers](./oauth.md#当前支持的-provider) |

In short:

1. Prefer **Access Token** for panel-based sites.
2. Use **Cookie** only with panels that explicitly support browser sessions.
3. Prefer **API Key** for compatible endpoints, CPA, and official presets.

### Q: How do I switch authentication methods in Metapi? {#q-在-metapi-里怎么切换认证方式}

**A:** Choose the entry point based on your interface version and credential type.

1. **Standard connections in 2.x**. Go to “Sites and connections,” select “Add connection,” and enter a site access token, login details, or API Key, depending on what the site supports.
2. **Standard connections in 1.x**. Add panel accounts under “Connection Management” in “Connections.” To use an API Key, select “Add Key” on an existing site under “Site Management.”
3. **Subscription authorization**. In both versions, select a provider under “OAuth accounts” and complete authorization.

If you’re not sure which page to use, start with [Upstream integration](/upstream-integration).

### Q: Using New API as an example, where do I generate an Access Token? {#q-以-newapi-为例-access-token-在哪里生成}

**A:** The usual path is: **Console → Personal Settings → Security Settings → System Access Token**.  
Access tokens for newer versions of New API begin with `nap_`. When adding a connection, select “Site access token.” For details on which permissions to enable, see [Upstream integration](./upstream-integration.md#账号凭证类型).

Newer versions of the New API panel use short-lived sessions for login. To manage a site long term, use a personal access token issued by that site.

### Q: When should I use OAuth directly? {#q-什么情况下应该直接走-oauth}

**A:** See [OAuth accounts → Differences from regular sites / API Keys](./oauth.md#和普通站点-api-key-的区别).

### Q: Which platform should I choose when adding an AnyRouter site? {#q-添加-anyrouter-站点应该选什么平台}

**A:** Choose **New API** and, preferably, use a site access token generated in the site’s admin panel. Existing connections can continue to be used; there’s no need to bind them again. If the site doesn’t provide a token entry point, you can use a Cookie. If you see a browser verification prompt, complete the verification in your browser first.

### Q: How should I connect CPA / CLIProxyAPI? {#q-cpa-cliproxyapi-应该怎么接}

**A:** These sites now use the `cliproxyapi` platform type. We recommend adding an API Key directly rather than treating it as a panel site that supports check-ins and logins. For detailed steps, see [Upstream integration](/upstream-integration).

### Q: How should I configure a Sub2API site? {#q-sub2api-站点怎么处理}

**A:** For details on email and password login, Session binding, and when to use an API Key, see [Upstream integration → Sub2API](./upstream-integration.md#sub2api).

## Deployment {#部署相关}

### Q: I can’t access the admin panel after startup {#q-启动后无法访问管理后台}

**A:** Troubleshooting steps:

1. Confirm that the container is running normally: `docker compose ps`
2. Confirm that the port mapping is correct: `docker compose logs | grep listening`
3. Check that the firewall allows the port (default: 4000).
4. If you’re using a reverse proxy, confirm that its configuration is correct.

### Q: Login fails with an “invalid token” message {#q-登录失败-提示令牌无效}

**A:** First, make sure you’re entering the admin token, not the proxy token. The token used to log in to the admin panel is `AUTH_TOKEN`. Note:

- The initial admin token is the `AUTH_TOKEN` set at startup.
- If you haven’t explicitly set `AUTH_TOKEN` outside a Compose setup, its default value is `change-me-admin-token` (recommended only for local debugging).
- If you reuse an old SQLite `data/` directory, or the current instance has switched to MySQL / Postgres, the system will prioritize the `auth_token` setting in the currently running database (which may override the current environment variable).
- When using a `.env` file, confirm that the file path is correct and that the value does not need to be enclosed in quotation marks.

### Q: Docker Compose startup fails with `AUTH_TOKEN is required` {#q-docker-compose-启动报错-auth-token-is-required}

**A:** You’re using `${AUTH_TOKEN:?}` syntax, so you need to set the environment variable first:

```bash
export AUTH_TOKEN=your-token
export PROXY_TOKEN=your-proxy-token
docker compose up -d
```

Alternatively, use a `.env` file.

### Q: After upgrading Docker from 1.3.x, it says migrate.js can’t be found or fails to create .locks-database-floor {#q-docker-从-1-3-x-升级后提示找不到-migrate-js-或无法创建-locks-database-floor}

**A:** The first issue is usually caused by the panel retaining an old startup command; the second occurs when the service user can’t write to the old volume. Restore the image’s default entrypoint and command, then remove `user:` and start once with the defaults. The entrypoint will attempt to fix ownership of Metapi files, ignoring unrelated directories and backups in the volume.  
An explicitly configured non-root user must be able to read and write the database, lock, and runtime directories, and read the state and current version.  
For specific permissions and manual commands, see [Upgrade notes for 1.3.x](./deployment.md#docker-upgrade-13).

### Q: The desktop app fails to start {#q-桌面版启动失败}

**A:** Troubleshooting steps:

1. Confirm that you downloaded the desktop installer that matches your operating system.
2. If Windows displays an unknown publisher warning on first launch, first confirm that the installer came from the official Releases page.
3. If the desktop app reports that the backend failed to start, check the log directory from the tray menu first.
4. If you need to deploy to a server, use Docker / Docker Compose instead of the desktop installer.

---

## Proxy {#代理相关}

### Q: A downstream client reports 401 / 403 {#q-下游客户端提示-401-403}

**A:** Troubleshoot:

- Confirm that you’re using `PROXY_TOKEN` (the proxy token), not `AUTH_TOKEN` (the admin token).
- Confirm that the reverse proxy correctly forwards the `Authorization` request header.
- Check whether `ADMIN_IP_ALLOWLIST` is set and restricting access.

### Q: `GET /v1/models` returns an empty list {#q-get-v1-models-返回空列表}

**A:** Possible causes:

1. No sites or accounts have been added.
2. An account is in the `unhealthy` state — check and refresh it on the account management page.
3. Tokens haven’t been synced — click “Sync” on the Token management page.
4. No models have been discovered — manually trigger a model refresh. If you’ve recently changed sites, accounts, or routes, go to “Settings → Clear cache and rebuild routes” or “TokenRoutes → Rebuild routes,” then try again.

### Q: Non-streaming works normally, but streaming output is abnormal (stalls, garbled text, or truncates) {#q-非流式正常-但流式输出异常-卡住、乱码、截断}

**A:** First, check the request logs. When using `/v1/messages`, an HTTP 200 response means the stream has started, but it may still disconnect midway. If the logs show `stream closed before message_stop`, the upstream closed the connection before sending the message-end marker. Metapi retains the usage recorded so far and logs the failure; content already sent is not retried automatically.

Next, check your reverse proxy configuration.

1. Nginx: add `proxy_buffering off;`
2. Make sure `text/event-stream` Content-Type has not been rewritten
3. Make sure no CDN or intermediary layer is caching SSE responses

See the [deployment guide](./deployment.md#nginx) for the complete Nginx configuration.

### Q: A model appears available, but calls to it fail {#q-某模型显示可用-但实际调用失败}

**A:** Test the model directly in the “Model Tester” in the admin console to see the specific cause of the failure:

- **Upstream account status issue**: The account credentials have expired or the account has been disabled
- **Channel is cooling down**: Recent requests through this channel have failed, so the system has automatically put it into cooldown (10 minutes by default)
- **Upstream model is unavailable**: The upstream site has removed the model
- **Insufficient balance**: The balance in the corresponding account has been depleted

### Q: Request latency is very high {#q-请求延迟很高}

**A:** Things to check:

- Review the latency distribution in the proxy logs
- Check whether cooldowns have caused requests to use a more distant or slower upstream
- Adjust the routing weights: lower `COST_WEIGHT` and give higher priority to channels with higher success rates

---

## Downstream API Keys {#下游-api-key-相关}

### Q: How can I limit usage for different projects or teams? {#q-如何限制不同项目-团队的用量}

**A:** In the admin console, go to **Console → Downstream Keys** and create a separate Key for each project. You can configure each one independently:

- Cost limit (MaxCost) and request limit (MaxRequests)
- Model allowlist (restricts available models; supports wildcards and regular expressions)
- Route allowlist (restricts which routing rules can be used)
- Site multiplier (controls upstream preferences for different projects)

### Q: What is the difference between a downstream Key and PROXY_TOKEN? {#q-下游-key-和-proxy-token-有什么区别}

**A:** `PROXY_TOKEN` is a global proxy token with full permissions. A downstream Key provides granular, project-level controls. You can set an expiration time, usage limits, and model restrictions, making it suitable for sharing across multiple teams.

---

## Check-in {#签到相关}

### Q: Check-in keeps failing {#q-签到一直失败}

**A:** Possible causes:

- The upstream site does not support check-ins
- The account credentials have expired (the system will try to log in again automatically)
- The site's API has changed — check whether you are running the latest version of Metapi

### Q: Check-in succeeded, but the reward shows as 0 {#q-签到成功但奖励显示为-0}

**A:** Some sites' check-in APIs do not return the reward amount. Metapi will try to estimate the reward from the income logs, but there may be a delay.

---

## Data {#数据相关}

### Q: How do I migrate data? {#q-数据迁移怎么做}

**A:** There are three ways:

1. **In-app import and export** (recommended): Use the Import/Export page in the admin console. Suitable for migrations between SQLite, MySQL, Postgres, and Desktop.
2. **Directory migration**: Only for instances currently running on SQLite (including local data directories in the desktop version).
3. **Native database migration**: If the current database is MySQL or Postgres, use the database's own backup and restore tools rather than copying only `data/`

### Q: How do I clear historical data? {#q-如何清理历史数据}

**A:** Proxy logs and check-in logs continue to grow over time. You can clear historical records on the corresponding pages in the admin console. To also reset route occupancy statistics to zero, go to “Settings → Clear occupancy and usage logs”.

### Q: How can I avoid exposing sensitive information when making the project public? {#q-开源发布时如何避免泄露敏感信息}

**A:**

- Make sure `.gitignore` includes `.env`, `data/`, and `tmp/`
- Rotate secrets before publishing (upstream account passwords, notification SMTP credentials, and Webhook URLs)
- Use a fresh repository or clean the Git history before making it public
- Check backup JSON files for credentials

---

## More Help {#更多帮助}

If the information above does not resolve your issue:

- [Search existing Issues](https://github.com/cita-777/metapi/issues?q=is%3Aissue) — See if anyone has encountered the same problem
- [Submit a new Issue](https://github.com/cita-777/metapi/issues/new) — Report a bug or suggest a feature
- [Join the discussion](https://github.com/cita-777/metapi/discussions) — Ask questions and share experiences
