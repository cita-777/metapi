# ❓ Frequently Asked Questions (FAQ) {#❓-常见问题-faq}

[Back to Documentation Center](./README.md)

---

<a id="account-auth-guide"></a>

## Authentication Methods and Compatibility (Session / API Key / OAuth) {#账号认证方式与兼容性-session-api-key-oauth}

### Q: Should I choose Access Token, Cookie, API Key, or OAuth? {#q-access-token、cookie、api-key、oauth-应该选哪个}

**A:** The most reliable way to decide now is not just whether a token exists, but first which type of upstream you are connecting to:

| Method | Characteristics | Use case |
|------|------|----------|
| **Access Token (system access token)** | Stable, suitable for long-term use and multiple accounts | Standard panel sites such as New API / One API / OneHub / DoneHub / Veloera |
| **Cookie (browser login session)** | Broad compatibility, but expires more easily | When Access Token is unavailable, modified sites like AnyRouter, special fallback scenarios |
| **API Key** | Simplest, suitable for proxy calls | OpenAI / Claude / Gemini compatible endpoints, CPA, various official presets |
| **OAuth** | No manual entry of ordinary credentials; uses browser authorization | Codex, Claude, Gemini CLI, Antigravity |

Conclusion:

1. For panel-type sites, prefer **Access Token**
2. If an Access Token is unavailable, consider **Cookie**
3. For compatible endpoints, CPA, and official presets, prefer **API Key**
4. For provider-native authorization, prefer **OAuth**

### Q: How do I switch authentication methods in Metapi? {#q-在-metapi-里怎么切换认证方式}

**A:** There are now two entry points:

1. **Regular sites**: In "Account Management / API Key Management", choose Session or API Key
2. **OAuth providers**: Complete authorization in "OAuth Management" on the left.

If you are not sure which page to visit, start with [Upstream Integration](/upstream-integration).

### Q: Using NewAPI as an example, where is the Access Token generated? {#q-以-newapi-为例-access-token-在哪里生成}

**A:** The usual path is: **Console → Personal Settings → Security Settings → System Access Token**.  
If you really need a Cookie fallback, you can obtain the corresponding login session in the browser `F12 → Application → Cookie`.

### Q: When should I use OAuth directly? {#q-什么情况下应该直接走-oauth}

**A:** When you are connecting not to an ordinary panel site, but to a provider's own account authorization:

- Codex
- Claude
- Gemini CLI
- Antigravity

In this case, do not treat it as an ordinary Session in Account Management; go directly to [OAuth Management](/oauth).

### Q: Why are modified sites like AnyRouter more prone to errors? {#q-anyrouter-这类魔改站点为什么更容易报错}

**A:** In Metapi, AnyRouter is handled as a NewAPI-compatible site, but many instances hide the Access Token entry or add an extra login shield. Recommendations:

1. If the site backend can generate a system access token, prefer Session mode + Access Token
2. If there is no Access Token entry, or verification is blocked by a shield/authentication page, switch to Cookie import
3. If an HTML shield page error is returned, complete verification in the browser first, then bind again

### Q: How should CPA / CLIProxyAPI be connected? {#q-cpa-cliproxyapi-应该怎么接}

**A:** These sites now use the `cliproxyapi` platform type. It is recommended to add an API Key directly rather than treating it as a panel site that supports check-in and login. For detailed steps, see [Upstream Integration](/upstream-integration).

### Q: How should Sub2API sites be handled? {#q-sub2api-站点怎么处理}

**A:** Sub2API often uses a short-lived JWT session mechanism, which differs considerably from traditional NewAPI sites. Current recommendations:

1. In "Credential Mode", select Session mode, and paste the `auth_token`, `refresh_token`, and `token_expires_at` fields from the F12 panel respectively to verify. No user ID configuration is required.
2. If the site allows email/password login, you can also choose password login in Account Management. If the site returns a refresh token, Metapi will manage session renewal.
3. Sub2API is usually subscription-based and does not support check-in; if you only care about proxy calls, you can also switch directly to API Key mode.
4. If `GET /v1/models` is empty, first confirm that there is an available user API Key under the account; Metapi will then try to use it to discover models.

For detailed instructions, see [Upstream Integration](/upstream-integration).

## Deployment {#部署相关}

### Q: Cannot access the admin panel after startup {#q-启动后无法访问管理后台}

**A:** Troubleshooting steps:

1. Confirm the container is running properly: `docker compose ps`
2. Confirm the port mapping is correct: `docker compose logs | grep listening`
3. Check whether the firewall allows the port (default 4000)
4. If using a reverse proxy, confirm the proxy configuration is correct

### Q: Login fails with an invalid token message {#q-登录失败-提示令牌无效}

**A:** First confirm that you entered the admin token, not the proxy token. Logging into the admin panel uses `AUTH_TOKEN`. Note:

- Initial admin token = the `AUTH_TOKEN` set at startup
- If you did not explicitly set `AUTH_TOKEN` in a non-Compose scenario, the default value is `change-me-admin-token` (recommended only for local debugging)
- If you reuse an old SQLite `data/` directory, or the current instance has switched to MySQL / Postgres, the system will prioritize reading the `auth_token` setting from the currently running database (which may override the current environment variable)
- When using a `.env` file, confirm the file path is correct and that the value does not require quotes

### Q: Docker Compose fails to start with error `AUTH_TOKEN is required` {#q-docker-compose-启动报错-auth-token-is-required}

**A:** You are using the `${AUTH_TOKEN:?}` syntax, and you need to set the environment variable first:

```bash
export AUTH_TOKEN=your-token
export PROXY_TOKEN=your-proxy-token
docker compose up -d
```

Or use a `.env` file.

### Q: Desktop version fails to start {#q-桌面版启动失败}

**A:** Troubleshooting steps:

1. Confirm that you downloaded the desktop installer matching your system
2. If an unknown publisher prompt appears when running on Windows for the first time, first confirm that the installer comes from the official Releases
3. If the desktop version reports that the backend failed to start, first check the log directory in the tray menu
4. If you need to deploy to a server, use Docker / Docker Compose instead of the desktop installer

---

## Proxy {#代理相关}

### Q: The downstream client returns 401 / 403 {#q-下游客户端提示-401-403}

**A:** Troubleshooting:

- Confirm that you are using `PROXY_TOKEN` (proxy token), not `AUTH_TOKEN` (admin token)
- Confirm that the reverse proxy correctly forwards the `Authorization` request header
- Check whether `ADMIN_IP_ALLOWLIST` is set to restrict access

### Q: `GET /v1/models` returns an empty list {#q-get-v1-models-返回空列表}

**A:** Possible reasons:

1. No sites or accounts have been added
2. The account is in the `unhealthy` state — check and refresh on the Account Management page
3. Token not synced — click “Sync” on the Token Management page
4. No models discovered — manually trigger a model refresh; if you have recently changed a site/account/route, go to “Settings → Clear Cache and Rebuild Routes” or “TokenRoutes → Rebuild Routes” and try again

### Q: Non-streaming works normally, but streaming output is abnormal (stuck, garbled, truncated) {#q-非流式正常-但流式输出异常-卡住、乱码、截断}

**A:** This is almost always a reverse proxy configuration issue. Please confirm:

1. Nginx: add `proxy_buffering off;`
2. The Content-Type of `text/event-stream` has not been rewritten
3. No CDN or intermediate layer caches SSE responses

For the complete Nginx configuration reference, see [Deployment Guide](./deployment.md#nginx).

### Q: A model shows as available, but actual calls fail {#q-某模型显示可用-但实际调用失败}

**A:** Test the model directly in the “Model Tester” in the admin backend to see the specific failure reason:

- **Upstream account status abnormal**: account credentials expired or disabled
- **Channel is in cooling period**: a recent request to this channel failed, and the system automatically cools it down (default 10 minutes)
- **Upstream model offline**: the upstream site has removed this model
- **Insufficient balance**: the corresponding account balance has been exhausted

### Q: Request latency is very high {#q-请求延迟很高}

**A:** Troubleshooting directions:

- Check the specific latency distribution in the proxy logs
- Check whether cooling caused use of a more distant/slower upstream
- Adjust route weights: lower `COST_WEIGHT` and increase the priority of channels with high success rates

---

## Downstream API Keys {#下游-api-key-相关}

### Q: How can I limit usage for different projects/teams {#q-如何限制不同项目-团队的用量}

**A:** In the admin backend under **Settings → Downstream API Keys**, create a separate Key for each project. You can configure each independently:

- Cost limit (MaxCost) and request limit (MaxRequests)
- Model whitelist (restrict available models; supports wildcards and regular expressions)
- Route whitelist (restrict which route rules can be used)
- Site multiplier (control upstream preferences for different projects)

### Q: What is the difference between a downstream Key and PROXY_TOKEN {#q-下游-key-和-proxy-token-有什么区别}

**A:** `PROXY_TOKEN` is the global proxy token with full permissions. Downstream Keys provide project-level fine-grained control, with configurable expiration time, usage limits, and model restrictions, suitable for scenarios shared by multiple teams.

---

## Check-in {#签到相关}

### Q: Check-in always fails {#q-签到一直失败}

**A:** Possible reasons:

- The upstream site does not support check-in
- Account credentials have expired (the system will attempt automatic re-login)
- The site API has changed — check whether Metapi is the latest version

### Q: Check-in succeeds but the reward shows as 0 {#q-签到成功但奖励显示为-0}

**A:** Some sites’ check-in APIs do not return the reward amount. Metapi attempts to infer the reward from income logs, but there may be a delay.

---

## Data {#数据相关}

### Q: How do I migrate data {#q-数据迁移怎么做}

**A:** Two methods:

1. **In-app import/export** (recommended): use the Import/Export page in the admin backend; suitable for migration between SQLite / MySQL / Postgres / Desktop
2. **Directory migration**: only applicable to instances currently running on SQLite (including the local data directory of the desktop version)
3. **Native database migration**: if the current database is MySQL / Postgres, use the database’s own backup/restore tools rather than only copying `data/`

### Q: How do I clean up historical data {#q-如何清理历史数据}

**A:** Proxy logs and check-in logs continue to grow. You can clean up historical records on the corresponding pages in the admin backend; if you also need to reset route occupancy statistics to zero, go to “Settings → Clear Occupancy and Usage Logs”.

### Q: How can I avoid leaking sensitive information when open-sourcing {#q-开源发布时如何避免泄露敏感信息}

**A:**

- Confirm that `.gitignore` contains `.env`, `data/`, `tmp/`
- Perform a key rotation before release (upstream account passwords, notification SMTP, Webhook addresses)
- Use a new repository or clean Git history before making it public
- Check whether backup JSON files contain credentials

---

## More Help {#更多帮助}

If the above does not solve your problem:

- [Search existing Issues](https://github.com/cita-777/metapi/issues?q=is%3Aissue) — see whether someone has encountered the same problem
- [Submit a new Issue](https://github.com/cita-777/metapi/issues/new) — report a Bug or propose a feature
- [Join the discussion](https://github.com/cita-777/metapi/discussions) — usage questions, experience sharing
- [Documentation Center](./README.md) — view all documentation
