# 🚀 Quick Start {#🚀-快速上手}

This guide helps you complete your first Metapi deployment in 10 minutes.

---

## Prerequisites {#前置条件}

Prepare the appropriate environment for your use case:

| Scenario | Recommended method | What you need |
|------|----------|----------|
| Long-running on a cloud server / NAS / home server | Docker / Docker Compose | Docker and Docker Compose |
| Free cloud deployment (online 24 hours a day) | Render + TiDB + UptimeRobot | Free accounts for Render / TiDB Cloud / UptimeRobot; see the [Render Deployment Guide](./deployment.md#render-deployment) |
| Local use on a personal computer | Desktop installer | Download the desktop installer for your system from [Releases](https://github.com/cita-777/metapi/releases) |
| Further development / debugging | Local development | Node.js 26+ and npm |

## Method 1: Deploy with Docker Compose (Recommended) {#方式一-docker-compose-部署-推荐}

### 1. Create a project directory {#_1-创建项目目录}

```bash
mkdir metapi && cd metapi
```

### 2. Create `docker-compose.yml` {#_2-创建-docker-compose-yml}

```yaml
services:
  metapi:
    image: 1467078763/metapi:latest
    ports:
      - "4000:4000"
    volumes:
      - ./data:/app/data
      - ./runtime:/app/runtime
    environment:
      AUTH_TOKEN: ${AUTH_TOKEN:?AUTH_TOKEN is required}
      PROXY_TOKEN: ${PROXY_TOKEN:?PROXY_TOKEN is required}
      CHECKIN_CRON: "0 8 * * *"
      BALANCE_REFRESH_CRON: "0 * * * *"
      PORT: ${PORT:-4000}
      DATA_DIR: /app/data
      UPDATE_CENTER_RUNTIME_DIR: /app/runtime
      UPDATE_CENTER_RUNTIME_PERSISTENT: "true"
      TZ: ${TZ:-Asia/Shanghai}
    restart: unless-stopped
```

### 3. Set the token and start {#_3-设置令牌并启动}

The container runs as UID/GID `1000:1000`. On Linux, when creating a new deployment directory, first create the data and runtime directories.  
For migration steps for existing directories, see [Container permissions](./deployment.md#应用内一键升级).

```bash
sudo install -d -o 1000 -g 1000 ./data ./runtime
# AUTH_TOKEN = 管理后台初始管理员令牌（登录后台时输入这个值）
export AUTH_TOKEN=your-admin-token
# PROXY_TOKEN = 下游客户端调用 /v1/* 使用的令牌
export PROXY_TOKEN=your-proxy-sk-token
docker compose up -d
```

### 4. Open the admin dashboard {#_4-访问管理后台}

Open `http://localhost:4000` and sign in using the value of `AUTH_TOKEN`.

> [!TIP]
> The initial admin token is the `AUTH_TOKEN` configured at startup.  
> If it is not explicitly set (outside Compose), the default value is `change-me-admin-token` (recommended only for local debugging).  
> If you changed the admin token in the dashboard under "Settings", use the new token to sign in from then on.

## Method 2: Launch the Desktop App (Windows / macOS / Linux) {#方式二-桌面版启动-windows-macos-linux}

If you’re using Metapi locally on a personal computer, simply download the desktop installer:

1. Open [Releases](https://github.com/cita-777/metapi/releases) and download the desktop installer for your system
2. Install and launch Metapi Desktop
3. The desktop shell automatically starts the local service and saves data; you don’t need to set up a Node.js environment manually

| Item | Description |
|------|------|
| Admin interface | The desktop window opens directly when the app starts; there’s no need to assume a fixed `http://localhost:4000` |
| Local backend address | The built-in service in the desktop app listens on `0.0.0.0:4000` by default. The desktop window and local curl can continue using `http://127.0.0.1:4000`; other devices on the LAN should use the current machine’s actual IP + `4000`. To change the port, explicitly set `METAPI_DESKTOP_SERVER_PORT` |
| Data directory | Stored in `app.getPath('userData')/data`, not in the repository’s `./data` |
| Log directory | Stored in `app.getPath('userData')/logs`; the tray menu provides `Open Logs Folder` |

For Linux installer options and the initial login token, see [Deployment Guide → Desktop Deployment (Windows / macOS / Linux)](./deployment.md#桌面版部署-windows-macos-linux).

> [!TIP]
> - Common paths on Windows are `%APPDATA%\Metapi\data` and `%APPDATA%\Metapi\logs`.
> - If you haven’t overridden the port, other clients on the same machine can connect directly to `http://127.0.0.1:4000`.

> [!WARNING]
> **Troubleshooting port conflicts:** The desktop app uses port `4000` by default. If another app is using that port:
> - Set the `METAPI_DESKTOP_SERVER_PORT=<指定端口>` environment variable to an available port
> - Or close the app occupying `4000` and restart Metapi Desktop

## Method 3: Start Local Development {#方式三-本地开发启动}

```bash
git clone https://github.com/cita-777/metapi.git
cd metapi
npm install
npm run db:migrate
npm run dev
```

- Frontend address: `http://localhost:5173` (Vite dev server)
- Backend address: `http://localhost:4000`

## First-Time Setup {#首次使用流程}

After deployment, configure the following in order:

> [!TIP] Optional: Migrate from ALL-API-Hub
> First, prepare an ALL-API-Hub backup containing only supported upstreams. If the backup contains any One API, OneHub, DoneHub, Veloera, or Gemini CLI upstreams, Metapi will reject the entire backup before writing anything, and no other sites or accounts will be imported. Exclude these upstreams and their associated data when exporting.
>
> If any account’s token has expired after import, follow Step 2 to obtain new credentials and rebind the account.
>
> ![ALL-API-Hub backup import](./screenshots/allapi-hub-backup.png)

### Step 1: Add a site {#步骤-1-添加站点}

In 2.x, select "Sites and connections" and then "Add site". In 1.x, select "Site Management" and then "Add site". If you use a subscription account, you can go directly to [OAuth Management](./oauth.md) without manually adding a site.

- Enter a site name (choose any name you like) and URL.
- Choose based on the type of upstream you have:
  - Has an admin panel: `new-api` (including AnyRouter) / `sub2api`
  - Generic compatible API: `openai` / `claude` / `gemini` / `cliproxyapi` / `openrouter` / `orcarouter` / `cheaperinference` / `nodecode`
  - Official endpoint: Select the corresponding **official preset** from the dropdown, such as Alibaba Cloud / Zhipu / Doubao Coding Plan, DeepSeek, Moonshot, MiniMax, ModelScope, OpenRouter, OrcaRouter, Infinite Galaxy, Cheaper Inference, or Nodecode.
- The platform can usually be detected automatically. Select it manually only if detection fails due to a protection page, reverse proxy, or special path.
- Optionally enable the system proxy to make it easier for machines in China to access overseas relay services.
- Optionally set a site weight. The higher the weight, the more frequently routing will use models from this site.
- If the site's console URL differs from its actual API request address, don't change the main site URL directly. Instead, add an “API request address pool” below the form.

> [!IMPORTANT]
> For generic platforms, the usual approach is to enter the console address or provider base URL. However, if you select an **official preset**, keep the full path populated automatically by the preset, even if it already includes `/v1`, `/anthropic`, or `/api/coding/...`.

If you're not sure which platform or preset to choose, see [Upstream Integration](/upstream-integration) first.

![Site Management](./screenshots/site-management.png)

### Step 2: Add a connection (account / API key / OAuth) {#步骤-2-添加连接-账号-api-key-oauth}

Choose a connection method based on the credentials provided by the upstream.

#### 2A. Panel-based sites: Add an account / Session {#_2a-面板型站点-添加账号-session}

In 2.x, select “Sites and connections” → “Add connection”. In 1.x, open “Connections” and select “Add connection” under “Connection Management”. Select a site, then enter the site-level access token or login details using a method supported by that site.

![Connection Management](./screenshots/account-management.png)

- Enter the username and access credentials.

  ![Account credentials](./screenshots/account-credentials.png)

- The system will log in automatically and retrieve the balance.

  ![Account balance](./screenshots/account-balance.png)

- Enable automatic check-in (if supported by the site).

Platforms suited to this branch:

- `new-api` (including AnyRouter)
- `sub2api`

#### 2B. Compatible APIs / official presets / CPA: Add an API key {#_2b-兼容接口-官方预设-cpa-添加-api-key}

In 2.x, select “Sites and connections” → “Add connection”, select a site, then enter the API key. In 1.x, find the existing site under “Site Management” and select “Add Key”.

![API Key Management](./screenshots/api-key-management.png)

Platforms suited to this branch:

- `openai`
- `openrouter`
- `orcarouter`
- `cheaperinference`
- `nodecode`
- `claude`
- `gemini`
- `cliproxyapi`
- All official presets (Coding Plan, DeepSeek, Moonshot, MiniMax, ModelScope, Infinite Galaxy, and others)

**When using OpenRouter**, select the OpenRouter preset to automatically populate `https://openrouter.ai/api/v1`. If you have a regular API key, enter it directly. After saving, models are discovered automatically and the system attempts to check the balance.

If you only have a management key, select “Management key”. “Automatically create a model key” is checked by default. When you save, a key named `metapi` will be created in your OpenRouter account. You can enter a spending limit in USD; leave it blank for no limit. If you uncheck this option, you can still check the balance. Create or paste a model key under “Account tokens” when you need to forward requests. See [OpenRouter Integration](./upstream-integration.md#openrouter).

#### 2C. Native provider authorization: Use OAuth management {#_2c-provider-原生授权-走-oauth-管理}

For supported providers, use cases, and authorization steps, see [OAuth Management](./oauth.md).

### Step 3: Sync account tokens (optional, panel-based sites only) {#步骤-3-同步账号令牌-可选-仅面板型站点}

In 2.x, open “Account tokens” and select “Sync upstream tokens”. In 1.x, open “Tokens” under “Connections” and sync the upstream account's tokens.

If 2.x says the default token was not saved and the provider only returns a masked key, syncing again cannot reveal the full key. In “Account tokens”, verify the connection and click “Enter full token” on the matching record. If there is no matching record, click “Create token”, choose the original connection and select “Enter an existing token”. Paste the full key, set it as the default if needed, and save. Return to “Models” on the original connection and click “Reload”. You do not need to add the connection again.

- You can also create tokens on upstreams that support token management.

  ![Token Management](./screenshots/token-management.png)

This step is usually not required for API-key-only or OAuth workflows.

### Step 4: Route management {#步骤-4-路由管理}

In 2.x, open “Routes”. In 1.x, open “Routes”.

- The system automatically discovers models and generates routing rules.
- Click the refresh icon in the upper-right corner to display the selected probabilities and load them into the cache.
- You can manually adjust channel priority and weight.
- For the entry point for configuring routing policies, see [Configuration → Overview](/configuration#概述).
- Use the filters on the left to filter by brand, site, API, and other criteria, as shown below:

![Route filters](./screenshots/routes-filter.png)

- **Create groups to match and redirect upstream models. If you create the group shown below, downstream requests to Metapi for the claude-opus-4-6 model will be intelligently routed to a match from the sample set. The mapping is visible in the logs.** ![Route group example](./screenshots/route-group.png)

- **The usage logs show the model requested downstream and the model actually assigned for downstream use.**

  ![Model mapping in logs](./screenshots/proxy-logs-mapping.png)

Expand the usage logs to see the protocols used by the client and upstream, as well as the actual transport method. “Converted” in the list indicates that the protocol changed. For example, a Responses request routed to Messages displays this marker, while switching from HTTP to SSE within the same protocol does not. If a request uses streaming but receives a JSON error before streaming begins, the client column shows HTTP and the stream end reason is left blank. If the stream is interrupted after it begins, it still shows SSE.

The send count includes model requests resent within the same attempt for upstream compatibility; channel switches are counted separately. If a Codex WebSocket request has been sent but produces no output before switching to HTTP, its send count is combined only if it continues on the same channel and account. If the channel or account changes, or no channel is available, the log undercounts the earlier WebSocket send. These fields are left blank in older logs that lack this information. If an error is too long and adding protocol information would exceed the database length limit, the original error is preserved.

The new management console’s log search can still match clients, sessions, API paths, usage sources, and error details. Newly added protocol records are not included in keyword matching. Summary views and CSV exports use the same search criteria as the list.

In the new management console’s Model Hub, open a model’s details to see how many available channels support, have unknown support for, or do not support each client protocol. “Unknown” means there is not yet clear evidence. A successful Responses request that calls a Messages endpoint can also provide evidence that the model supports Messages for that account. Invalid parameters, a nonexistent model, or a mismatched request content type will not cause a channel to be marked as unsupported. This statistic does not send any additional requests upstream or change routing order.

After you replace an account’s credentials, call results associated with the old identity are no longer included in the statistics. Endpoint selection and channel statistics use only valid endpoint declarations for the current identity. Even if the old identity’s price catalog returns later, it will not override the new declaration.

### Step 5: Verify the Proxy {#步骤-5-验证代理}

Choose a verification entry point based on how you run the app:

| Run mode | Management interface | Proxy API base URL |
|----------|----------------------|--------------------|
| Docker / Docker Compose | `http://localhost:4000` | `http://localhost:4000` |
| Local development | `http://localhost:5173` | `http://localhost:4000` |
| Desktop | Use the desktop window directly | `http://127.0.0.1:4000` by default; if `METAPI_DESKTOP_SERVER_PORT` is set, use the actual port shown in the logs. For other devices on your local network, use the current machine’s IP address with the same port. |

In [Client Integration → Quick Self-Check](./client-integration.md#快速自检), replace the domain with the proxy API base URL from the table above. Use your own downstream API key to test the model list and a conversation.

### Desktop: Verify on Port 4000 by Default {#桌面版-默认直接用-4000-验证}

Open `Open Logs Folder` from the tray menu and look for startup information like the following in the latest logs:

```text
Dashboard: http://127.0.0.1:4000
Proxy API: http://127.0.0.1:4000/v1/chat/completions
```

If `METAPI_DESKTOP_SERVER_PORT` is set, use the actual port shown in the logs. To verify from another device on your local network, replace `127.0.0.1` with this machine’s local network IP address, and make sure the firewall allows traffic on that port.

## Next Steps {#下一步}

- [Upstream Integration](./upstream-integration.md) — Which upstreams are supported by the current code, and which connection segment to use by default
- [Deployment Guide](./deployment.md) — Reverse proxy, HTTPS, and upgrade strategy
- [Configuration](./configuration.md) — Detailed environment variables and routing parameters
- [Client Integration](./client-integration.md) — Connect Open WebUI, Cherry Studio, and other clients
