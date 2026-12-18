# 🚀 Quick Start {#🚀-快速上手}

This document helps you complete your first Metapi deployment within 10 minutes.

---

## Prerequisites {#前置条件}

Prepare the corresponding environment according to your use case:

| Scenario | Recommended Method | Requirements |
|------|----------|----------|
| Long-term operation on cloud server / NAS / home host | Docker / Docker Compose | Docker and Docker Compose |
| Free cloud deployment (24h online) | Render + TiDB + UptimeRobot | Register free Render / TiDB Cloud / UptimeRobot accounts; see [Render deployment guide](./deployment.md#render-deployment) for details |
| Local use on a personal computer | Desktop installer | Download the desktop installer for your system from [Releases](https://github.com/cita-777/metapi/releases) |
| Secondary development / debugging | Local development | Node.js 26+ and npm |

## Method 1: Docker Compose Deployment (Recommended) {#方式一-docker-compose-部署-推荐}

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

The container runs with UID/GID `1000:1000`. When creating a new deployment directory on Linux, first create the data and runtime directories.
For migration steps for existing directories, see [Container permissions](./deployment.md#应用内一键升级).

```bash
sudo install -d -o 1000 -g 1000 ./data ./runtime
# AUTH_TOKEN = 管理后台初始管理员令牌（登录后台时输入这个值）
export AUTH_TOKEN=your-admin-token
# PROXY_TOKEN = 下游客户端调用 /v1/* 使用的令牌
export PROXY_TOKEN=your-proxy-sk-token
docker compose up -d
```

### 4. Access the admin dashboard {#_4-访问管理后台}

Open `http://localhost:4000` and log in with the value of `AUTH_TOKEN`.

> [!TIP]
> The initial admin token is the `AUTH_TOKEN` configured at startup.\
> If it is not explicitly set (non-Compose scenario), the default value is `change-me-admin-token` (recommended only for local debugging).\
> If you have changed the admin token in the backend "Settings", use the new token for subsequent logins.

## Method 2: Desktop Startup (Windows / macOS / Linux) {#方式二-桌面版启动-windows-macos-linux}

If you are using it locally on a personal computer, download the desktop installer directly:

1. Open [Releases](https://github.com/cita-777/metapi/releases) to download the desktop installer matching your system
2. Install and start Metapi Desktop
3. The desktop shell automatically starts the local service and saves data, so you do not need to manually set up a Node.js environment

| Item | Description |
|------|------|
| Management UI | After the app starts, it opens the desktop window directly; there is no need to assume a fixed `http://localhost:4000` |
| Local backend address | The desktop version's built-in service listens on `0.0.0.0:4000` by default; the desktop window and local curl can continue to use `http://127.0.0.1:4000`; for other devices on the LAN, use the current machine's actual IP + `4000`; to change the port, explicitly set `METAPI_DESKTOP_SERVER_PORT` |
| Data directory | Stored in `app.getPath('userData')/data`, not the `./data` in the repository |
| Log directory | Stored in `app.getPath('userData')/logs`; the tray menu provides `Open Logs Folder` |

For Linux package selection and the initial login token, see [Deployment → Desktop deployment](./deployment.md#桌面版部署-windows-macos-linux).

> [!TIP]
> - Common paths on Windows are `%APPDATA%\Metapi\data` and `%APPDATA%\Metapi\logs`.
> - If the port is not additionally overridden, other local clients can connect directly to `http://127.0.0.1:4000`.

> [!WARNING]
> **Port conflict troubleshooting:** The desktop version uses port `4000` by default; if that port is occupied by another application:
> - Set the environment variable `METAPI_DESKTOP_SERVER_PORT=<指定端口>` to change to a free port
> - Or close the application occupying `4000` and restart Metapi Desktop

## Method 3: Local Development Startup {#方式三-本地开发启动}

```bash
git clone https://github.com/cita-777/metapi.git
cd metapi
npm install
npm run db:migrate
npm run dev
```

- Frontend address: `http://localhost:5173` (Vite dev server)
- Backend address: `http://localhost:4000`

## First-Time Use Workflow {#首次使用流程}

After deployment is complete, configure in the following order:

> [!TIP] Migrating from ALL-API-Hub (Optional)
> If you have used ALL-API-Hub, Metapi is compatible with its exported backup settings, which can be imported directly without manually configuring each item.
>
> After import, when refreshing account status, individual account tokens may appear expired. Click the rebind button and follow the method in Step 2 below to obtain the Access Token, Cookie, etc.
>
> ![ALL-API-Hub backup import](./screenshots/allapi-hub-backup.png)

### Step 1: Add a Site {#步骤-1-添加站点}

Go to **Site Management** and add the upstream relay station you use:

- Fill in the site name (call it whatever you like) and the URL
- Choose based on the upstream form you have:
  - Has a backend panel: `new-api` / `one-api` / `one-hub` / `done-hub` / `veloera` / `anyrouter` / `sub2api`
  - Generic compatible interface: `openai` / `claude` / `gemini` / `cliproxyapi` / `orcarouter` / `cheaperinference` / `nodecode` / `hopscotch`
  - Official entry points: just select the corresponding **official preset** from the dropdown, for example Alibaba Cloud / Zhipu / Doubao Coding Plan, DeepSeek, Moonshot, MiniMax, ModelScope, OrcaRouter, Infinite Galaxy, Cheaper Inference, Nodecode, Hopscotch
- The platform can usually be detected automatically; if detection fails because of a protection page, a reverse proxy, or a special path, select it manually.
- Optionally enable the system proxy, which makes it easier for domestic machines to access overseas relay sites.
- Optionally set the site weight; the higher the site weight, the more frequently routing will use models from this site.
- If this site's console URL differs from the actual API request address, don't just change the main site URL — instead, fill in the "API Request Address Pool" below the form.

> [!IMPORTANT]
> For generic platforms, the usual approach is to enter the console address or the provider base URL; but if you selected an **official preset**, keep the full path that the preset fills in automatically, even if it already contains `/v1`, `/anthropic`, or `/api/coding/...`.

If you're not sure which platform or preset to choose, start with [Upstream Integration](/upstream-integration).

![Site Management](./screenshots/site-management.png)

### Step 2: Add a Connection (Account / API Key / OAuth) {#步骤-2-添加连接-账号-api-key-oauth}

Choose a connection method based on the credentials your upstream provides.

#### 2A. Panel-based sites: add an account / Session {#_2a-面板型站点-添加账号-session}

Go to **Account Management under Connection Management** and add a registered account for each site:

![Account Management](./screenshots/account-management.png)

- Enter the username and access credentials

  ![Account Credentials](./screenshots/account-credentials.png)

- The system logs in automatically and retrieves balance information

  ![Account Balance](./screenshots/account-balance.png)

- Enable auto check-in (if the site supports it)

Platforms suited to this branch:

- `new-api`
- `one-api`
- `one-hub`
- `done-hub`
- `veloera`
- `anyrouter`
- `sub2api`

#### 2B. Compatible interface / official preset / CPA: add an API Key {#_2b-兼容接口-官方预设-cpa-添加-api-key}

Go to **API Key Management under Connection Management** and add your API Key for the site:

![API Key Management](./screenshots/api-key-management.png)

Platforms suited to this branch:

- `openai`
- `orcarouter`
- `cheaperinference`
- `nodecode`
- `hopscotch`
- `claude`
- `gemini`
- `cliproxyapi`
- All official presets (Coding Plan, DeepSeek, Moonshot, MiniMax, ModelScope, Infinite Galaxy, etc.)

#### 2C. Provider-native authorization: use OAuth Management {#_2c-provider-原生授权-走-oauth-管理}

For supported providers, use cases, and authorization steps, see [OAuth management](./oauth.md).

### Step 3: Sync Account Tokens (optional, panel-based sites only) {#步骤-3-同步账号令牌-可选-仅面板型站点}

Go to **Account Token Management under Connection Management**:

- Click "Sync" to pull account tokens from the upstream account

- Or manually add an existing account token; once added, the token will also appear on the upstream site's token management page, as shown below.

  ![Token Management](./screenshots/token-management.png)

If you're using an API Key-only or OAuth flow, this step is usually not necessary.

### Step 4: Route Management {#步骤-4-路由管理}

Go to **Route Management**:

- The system automatically discovers models and generates routing rules
- Click "Refresh Selected Probability" in the upper-right corner to display the probabilities and load them into the cache
- You can manually adjust the priority and weight of channels
- Find the routing policy settings in the [configuration overview](/configuration#概述).
- You can filter by brand, site, interface, and more on the left, as shown below:

![Route Filters](./screenshots/routes-filter.png)

- **You can create groups to match and redirect upstream models. If you set up the group shown below, the claude-opus-4-6 model that downstream gets when accessing Metapi will be intelligently selected from matching samples, and the mapping can be seen in the logs.** ![Route Group Example](./screenshots/route-group.png)

- **In the usage logs, you can see the model requested by downstream and the model actually allocated for downstream use**

  ![Model Mapping in Logs](./screenshots/proxy-logs-mapping.png)

### Step 5: Verify the Proxy {#步骤-5-验证代理}

Choose the verification entry point based on how you're running it:

| Run Mode | Admin Interface | Proxy API Base URL |
|----------|----------|----------------|
| Docker / Docker Compose | `http://localhost:4000` | `http://localhost:4000` |
| Local development | `http://localhost:5173` | `http://localhost:4000` |
| Desktop version | Use the desktop window directly | Defaults to `http://127.0.0.1:4000`; if `METAPI_DESKTOP_SERVER_PORT` is set, use the actual port from the logs. For other devices on the LAN, use the current machine's IP + the same port |

Follow the [client integration quick self-check](./client-integration.md#快速自检) using the proxy URL from the table and your downstream key to test model listing and chat.

### Desktop version: verify directly with 4000 by default {#桌面版-默认直接用-4000-验证}

Open `Open Logs Folder` from the tray menu and look for startup information like the following in the latest logs:

```text
Dashboard: http://127.0.0.1:4000
Proxy API: http://127.0.0.1:4000/v1/chat/completions
```

If you set `METAPI_DESKTOP_SERVER_PORT`, use the port shown in the logs. When testing from another device on the LAN, replace `127.0.0.1` with the computer’s LAN IP and make sure its firewall allows that port.

## Next steps {#下一步}

- [Upstream integration](./upstream-integration.md) — which upstreams the current code supports and which connection segment to use by default
- [Deployment guide](./deployment.md) — reverse proxy, HTTPS, upgrade strategy
- [Configuration](./configuration.md) — detailed environment variables and routing parameters
- [Client integration](./client-integration.md) — connecting to Open WebUI, Cherry Studio, etc.
