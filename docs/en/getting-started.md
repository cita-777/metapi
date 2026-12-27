# 🚀 Quick Start {#🚀-快速上手}

This document will help you complete your first Metapi deployment in 10 minutes.

---

## Prerequisites {#前置条件}

Prepare the appropriate environment for your use case:

| Scenario | Recommended method | What you need |
|------|----------|----------|
| Long-running on a cloud server / NAS / home server | Docker / Docker Compose | Docker and Docker Compose |
| Free cloud deployment (online 24h) | Render + TiDB + UptimeRobot | Free accounts with Render / TiDB Cloud / UptimeRobot; see the [Render deployment guide](./deployment.md#render-deployment) |
| Local use on a personal computer | Desktop installer | Download the desktop installer for your operating system from [Releases](https://github.com/cita-777/metapi/releases) |
| Secondary development / debugging | Local development | Node.js 26+ and npm |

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

The container runs with UID/GID `1000:1000`. On Linux, when creating a new deployment directory, create the data and runtime directories first.  
For migration steps for existing directories, see [Container permissions](./deployment.md#应用内一键升级).

```bash
sudo install -d -o 1000 -g 1000 ./data ./runtime
# AUTH_TOKEN = 管理后台初始管理员令牌（登录后台时输入这个值）
export AUTH_TOKEN=your-admin-token
# PROXY_TOKEN = 下游客户端调用 /v1/* 使用的令牌
export PROXY_TOKEN=your-proxy-sk-token
docker compose up -d
```

### 4. Open the admin panel {#_4-访问管理后台}

Open `http://localhost:4000` and sign in using the value of `AUTH_TOKEN`.

> [!TIP]
> The initial administrator token is the `AUTH_TOKEN` configured at startup.  
> If it is not explicitly set (outside of Compose), the default value is `change-me-admin-token` (recommended only for local debugging).  
> If you have changed the administrator token in “Settings” in the admin panel, use the new token to sign in from then on.

## Method 2: Launch the Desktop App (Windows / macOS / Linux) {#方式二-桌面版启动-windows-macos-linux}

If you want to use Metapi locally on a personal computer, download the desktop installer:

1. Open [Releases](https://github.com/cita-777/metapi/releases) and download the desktop installer for your operating system
2. Install and launch Metapi Desktop
3. The desktop shell starts the local service automatically and saves your data; there is no need to set up a Node.js environment manually

| Item | Description |
|------|------|
| Admin interface | The desktop window opens directly when the app starts; you don’t need to assume a fixed `http://localhost:4000` |
| Local backend address | The built-in desktop service listens on `0.0.0.0:4000` by default. The desktop window and local curl can continue using `http://127.0.0.1:4000`; other devices on the LAN should use the machine’s actual IP address + `4000`. To change the port, explicitly set `METAPI_DESKTOP_SERVER_PORT` |
| Data directory | Stored in `app.getPath('userData')/data`, not in the repository’s `./data` |
| Log directory | Stored in `app.getPath('userData')/logs`; the tray menu provides `Open Logs Folder` |

For Linux installer options and the initial login token, see [Deployment Guide → Desktop Deployment](./deployment.md#桌面版部署-windows-macos-linux).

> [!TIP]
> - Common paths on Windows are `%APPDATA%\Metapi\data` and `%APPDATA%\Metapi\logs`.
> - If you haven’t overridden the port, other clients on the same machine can connect directly to `http://127.0.0.1:4000`.

> [!WARNING]
> **Troubleshooting port conflicts:** The desktop app uses port `4000` by default. If another application is using that port:
> - Set the `METAPI_DESKTOP_SERVER_PORT=<指定端口>` environment variable to an available port
> - Or close the application using `4000` and restart Metapi Desktop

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

> [!TIP] Migration from ALL-API-Hub (Optional)
> Prepare an ALL-API-Hub backup containing only supported upstreams. If the backup contains an upstream from One API, OneHub, DoneHub, Veloera, or Gemini CLI, Metapi will reject the entire backup before writing anything; other sites and accounts will not be imported either. Exclude these upstreams and their associated data when exporting.
>
> If a token for an account expires after import, follow Step 2 to obtain new credentials and bind the account again.
>
> ![ALL-API-Hub Backup Import](./screenshots/allapi-hub-backup.png)

### Step 1: Add a Site {#步骤-1-添加站点}

In 2.x, select “Sites and connections” and then “Add site”. In 1.x, select “Site Management” and then “Add site”. If you use a subscription account, you can go directly to [OAuth Management](./oauth.md) without manually adding a site.

- Enter a site name (choose any name you like) and URL.
- Choose an option based on the type of upstream you have:
  - With an admin panel: `new-api` / `anyrouter` / `sub2api`
  - Generic compatible API: `openai` / `claude` / `gemini` / `cliproxyapi` / `orcarouter` / `cheaperinference` / `nodecode` / `anubisrouter`
  - Official endpoint: Select the corresponding **official preset** from the dropdown, such as Aliyun / Zhipu / Doubao Coding Plan, DeepSeek, Moonshot, MiniMax, ModelScope, OrcaRouter, Wuxian Xinghe, Cheaper Inference, Nodecode, or Anubis Router.
- The platform can usually be detected automatically. Select it manually only if detection fails because of a protection page, reverse proxy, or special path.
- Optionally enable the system proxy to make it easier for machines in China to access overseas relay services.
- Optionally set a site weight. The higher the site weight, the more frequently the router will use models from that site.
- If the site’s console URL differs from its actual API request address, don’t change the main site URL. Instead, add an “API request address pool” below the form.

> [!IMPORTANT]
> For generic platforms, the usual practice is to enter the console address or provider base URL. However, if you select an **official preset**, keep the full path populated by the preset, even if it already contains `/v1`, `/anthropic`, or `/api/coding/...`.

If you’re unsure which platform or preset to choose, see [Upstream Integration](/upstream-integration).

![Site Management](./screenshots/site-management.png)

### Step 2: Add a connection (account / API Key / OAuth) {#步骤-2-添加连接-账号-api-key-oauth}

Choose a connection method based on the credentials provided by the upstream.

#### 2A. Panel-based sites: Add an account / Session {#_2a-面板型站点-添加账号-session}

In 2.x, select “Sites and connections” → “Add connection”. In 1.x, open “Connections” and select “Add connection” under “Connection Management”. Select a site, then enter the site-level access token or login information using a method supported by that site.

![Account Management](./screenshots/account-management.png)

- Enter the username and access credentials.

  ![Account credentials](./screenshots/account-credentials.png)

- The system will log in automatically and retrieve the balance information.

  ![Account balance](./screenshots/account-balance.png)

- Enable automatic check-ins (if supported by the site).

Platforms suitable for this branch:

- `new-api`
- `anyrouter`
- `sub2api`

#### 2B. Compatible APIs / official presets / CPA: Add an API Key {#_2b-兼容接口-官方预设-cpa-添加-api-key}

In 2.x, select “Sites and connections” → “Add connection”, select a site, and enter the API Key. In 1.x, find the existing site under “Site Management” and select “Add Key”.

![API Key Management](./screenshots/api-key-management.png)

Platforms suitable for this branch:

- `openai`
- `orcarouter`
- `cheaperinference`
- `nodecode`
- `anubisrouter`
- `claude`
- `gemini`
- `cliproxyapi`
- All official presets (Coding Plan, DeepSeek, Moonshot, MiniMax, ModelScope, Wuxian Xinghe, etc.)

#### 2C. Provider-native authorization: Use OAuth Management {#_2c-provider-原生授权-走-oauth-管理}

See [OAuth Management](./oauth.md) for supported providers, use cases, and authorization steps.

### Step 3: Sync account tokens (optional, panel-based sites only) {#步骤-3-同步账号令牌-可选-仅面板型站点}

In 2.x, open “Account tokens” and select “Sync upstream tokens”. In 1.x, open “Account Token Management” under “Connections” and sync the upstream account’s tokens.

- You can also create tokens on an upstream that supports token management.

  ![Token management](./screenshots/token-management.png)

This step is usually unnecessary if you’re using an API Key-only or OAuth flow.

### Step 4: Route management {#步骤-4-路由管理}

In 2.x, open “Routes”. In 1.x, open “Routes”.

- The system automatically discovers models and generates routing rules.
- Click the refresh icon in the upper-right corner to display the selection probabilities and load them into the cache.
- You can manually adjust channel priority and weight.
- For the routing strategy settings, see [Configuration → Overview](/configuration#概述).
- Use the filters on the left to filter by brand, site, API, and more, as shown below:

![Route filters](./screenshots/routes-filter.png)

- **You can create groups to match and redirect upstream models. If you create the group shown below, downstream requests to Metapi for the claude-opus-4-6 model will be intelligently routed to a model from the matching candidates. The mapping is shown in the logs.** ![Route group example](./screenshots/route-group.png)

- **The usage logs show the model requested by the downstream client and the model actually assigned to serve the request.**

  ![Model mapping in logs](./screenshots/proxy-logs-mapping.png)

### Step 5: Verify the proxy {#步骤-5-验证代理}

Choose the verification entry point based on how you’re running the application:

| Run mode | Admin interface | Proxy API base URL |
|----------|----------|----------------|
| Docker / Docker Compose | `http://localhost:4000` | `http://localhost:4000` |
| Local development | `http://localhost:5173` | `http://localhost:4000` |
| Desktop version | Use the desktop window directly | Default: `http://127.0.0.1:4000`; if `METAPI_DESKTOP_SERVER_PORT` is set, use the actual port shown in the logs. For other devices on the LAN, use the current machine’s IP address and the same port. |

In [Client Integration → Quick Self-Check](./client-integration.md#快速自检), replace the domain with the corresponding proxy API address from the table above, then use your own downstream key to test the model list and chat.

### Desktop version: Use port 4000 by default for verification {#桌面版-默认直接用-4000-验证}

Open `Open Logs Folder` from the tray menu and look in the latest logs for startup information similar to the following:

```text
Dashboard: http://127.0.0.1:4000
Proxy API: http://127.0.0.1:4000/v1/chat/completions
```

If `METAPI_DESKTOP_SERVER_PORT` is set, use the actual port shown in the logs. To verify from another device on the LAN, replace `127.0.0.1` with this machine’s LAN IP address, and make sure the firewall allows traffic on that port.

## Next Steps {#下一步}

- [Upstream Integration](./upstream-integration.md) — Which upstreams the current code supports and which connection segment to use by default
- [Deployment Guide](./deployment.md) — Reverse proxy, HTTPS, and upgrade strategy
- [Configuration](./configuration.md) — Environment variables and route parameters in detail
- [Client Integration](./client-integration.md) — Connect Open WebUI, Cherry Studio, and other clients
