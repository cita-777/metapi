# 🚀 快速上手

本文档帮助你在 10 分钟内完成 Metapi 的首次部署。

---

## 前置条件

按你的使用场景准备对应环境：

| 场景 | 推荐方式 | 需要准备 |
|------|----------|----------|
| 云服务器 / NAS / 家用主机长期运行 | Docker / Docker Compose | Docker 与 Docker Compose |
| 免费云部署（24h 在线） | Render + TiDB + UptimeRobot | 注册 Render / TiDB Cloud / UptimeRobot 免费账号，详见 [Render 部署指南](./deployment.md#render-deployment) |
| 个人电脑本地使用 | 桌面版安装包 | 从 [Releases](https://github.com/cita-777/metapi/releases) 下载对应系统的桌面安装包 |
| 二次开发 / 调试 | 本地开发 | Node.js 26+ 与 npm |

## 方式一：Docker Compose 部署（推荐）

### 1. 创建项目目录

```bash
mkdir metapi && cd metapi
```

### 2. 创建 `docker-compose.yml`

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

### 3. 设置令牌并启动

容器以 UID/GID `1000:1000` 运行。在 Linux 上新建部署目录时，先创建数据和运行时目录。
已有目录的迁移步骤见 [容器权限](./deployment.md#应用内一键升级)。

```bash
sudo install -d -o 1000 -g 1000 ./data ./runtime
# AUTH_TOKEN = 管理后台初始管理员令牌（登录后台时输入这个值）
export AUTH_TOKEN=your-admin-token
# PROXY_TOKEN = 下游客户端调用 /v1/* 使用的令牌
export PROXY_TOKEN=your-proxy-sk-token
docker compose up -d
```

### 4. 访问管理后台

打开 `http://localhost:4000`，使用 `AUTH_TOKEN` 的值登录。

> [!TIP]
> 初始管理员令牌就是启动时配置的 `AUTH_TOKEN`。  
> 如果未显式设置（非 Compose 场景），默认值为 `change-me-admin-token`（仅建议本地调试）。  
> 若你在后台「设置」里修改过管理员令牌，后续登录请使用新令牌。

## 方式二：桌面版启动（Windows / macOS / Linux）

如果你是在个人电脑上本地使用，请直接下载桌面版安装包：

1. 打开 [Releases](https://github.com/cita-777/metapi/releases) 下载与你系统匹配的桌面安装包
2. 安装并启动 Metapi Desktop
3. 桌面壳会自动启动本地服务并保存数据，无需手动准备 Node.js 环境

| 项目 | 说明 |
|------|------|
| 管理界面 | 应用启动后会直接打开桌面窗口，不需要假设固定的 `http://localhost:4000` |
| 本地后端地址 | 桌面版内置服务默认监听 `0.0.0.0:4000`；桌面窗口和本机 curl 可继续使用 `http://127.0.0.1:4000`，局域网其他设备请使用当前机器的实际 IP + `4000`；如需改端口，可显式设置 `METAPI_DESKTOP_SERVER_PORT` |
| 数据目录 | 保存在 `app.getPath('userData')/data`，不是仓库里的 `./data` |
| 日志目录 | 保存在 `app.getPath('userData')/logs`；托盘菜单提供 `Open Logs Folder` |

Linux 安装包选择和首次登录令牌见[部署指南 → 桌面版部署](./deployment.md#桌面版部署-windows-macos-linux)。

> [!TIP]
> - Windows 下常见路径是 `%APPDATA%\Metapi\data` 和 `%APPDATA%\Metapi\logs`。
> - 如果没有额外覆盖端口，本机其他客户端可以直接连接 `http://127.0.0.1:4000`。

> [!WARNING]
> **端口冲突排障：** 桌面版默认使用 `4000` 端口；如果该端口被其他应用占用：
> - 设置环境变量 `METAPI_DESKTOP_SERVER_PORT=<指定端口>` 改到一个空闲端口
> - 或关闭占用 `4000` 的应用后重启 Metapi Desktop

## 方式三：本地开发启动

```bash
git clone https://github.com/cita-777/metapi.git
cd metapi
npm install
npm run db:migrate
npm run dev
```

- 前端地址：`http://localhost:5173`（Vite dev server）
- 后端地址：`http://localhost:4000`

## 首次使用流程

完成部署后，按以下顺序配置：

> [!TIP] 从 ALL-API-Hub 迁移（可选）
> 请先准备一份只含受支持上游的 ALL-API-Hub 备份。只要备份中包含 One API、OneHub、DoneHub、Veloera 或 Gemini CLI 上游，Metapi 就会在写入前拒绝整份备份，其他站点和账号也不会导入。请在导出时排除这些上游及其关联数据。
>
> 导入后如果个别账号的令牌过期，请按步骤 2 获取新凭据并重新绑定。
>
> ![ALL-API-Hub备份导入](./screenshots/allapi-hub-backup.png)

### 步骤 1：添加站点

2.x 在「站点与连接」中选择「添加站点」。1.x 在「站点管理」中选择「添加站点」。使用订阅账号时可直接前往 [OAuth 管理](./oauth.md)，无需手动建站。

- 填写站点名称（自己想怎么取就怎么取）和 URL
- 按你手上的上游形态选择：
  - 有后台面板：`new-api`（含 AnyRouter） / `sub2api`
  - 通用兼容接口：`openai` / `claude` / `gemini` / `cliproxyapi` / `openrouter` / `orcarouter` / `cheaperinference` / `nodecode`
  - 官方入口：直接在下拉里选对应**官方预设**，例如阿里云 / 智谱 / 豆包 Coding Plan，DeepSeek，Moonshot，MiniMax，ModelScope，OpenRouter，OrcaRouter，无限星河，Cheaper Inference，Nodecode
- 平台通常可自动检测；如果因为防护页、反向代理或特殊路径导致检测失败，再手动选择。
- 可选是否开启系统代理，方便国内机器访问国外中转站。
- 可选站点权重，站点权重越大，路由将更加频繁使用这个站点的模型。
- 如果这个站点的控制台 URL 和真实 API 请求地址不同，不要直接把主站点 URL 改掉，而是在表单下方补「API 请求地址池」。

> [!IMPORTANT]
> 通用平台常见写法是填控制台地址或 provider base URL；但如果你选的是**官方预设**，请保留预设自动带出的完整路径，哪怕它本来就包含 `/v1`、`/anthropic` 或 `/api/coding/...`。

如果你不确定该选哪个平台或预设，先看 [上游接入](/upstream-integration)。

![站点管理](./screenshots/site-management.png)

### 步骤 2：添加连接（账号 / API Key / OAuth）

根据上游提供的凭证选择连接方式。

#### 2A. 面板型站点：添加账号 / Session

2.x 在「站点与连接」中选择「添加连接」。1.x 打开「连接管理」，在「账号管理」中选择「添加连接」。选择站点后，按该站点支持的方式填写站点级访问令牌或登录信息。

![账号管理](./screenshots/account-management.png)

- 填入用户名和访问凭证

  ![账号凭证](./screenshots/account-credentials.png)

- 系统会自动登录并获取余额信息

  ![账号余额](./screenshots/account-balance.png)

- 启用自动签到（如站点支持）

适合这一分支的平台：

- `new-api`（含 AnyRouter）
- `sub2api`

#### 2B. 兼容接口 / 官方预设 / CPA：添加 API Key

2.x 在「站点与连接」中选择「添加连接」，选中站点后填写 API Key。1.x 在「站点管理」中找到已有站点，选择「添加 Key」。

![API Key 管理](./screenshots/api-key-management.png)

适合这一分支的平台：

- `openai`
- `openrouter`
- `orcarouter`
- `cheaperinference`
- `nodecode`
- `claude`
- `gemini`
- `cliproxyapi`
- 所有官方预设（Coding Plan、DeepSeek、Moonshot、MiniMax、ModelScope、无限星河等）

**使用 OpenRouter 时**，选择 OpenRouter 预设即可自动填写 `https://openrouter.ai/api/v1`。有普通 API Key 时直接填写，保存后自动发现模型并尝试查询余额。

如果只有管理 Key，请选择「管理 Key」。默认勾选「自动创建模型 Key」，保存时会在你的 OpenRouter 账号中创建一个名为 `metapi` 的 Key。可以填写美元消费限额，留空表示不限。取消勾选后仍可查余额，需要转发时再到「账号令牌」新建或粘贴模型 Key。详见 [OpenRouter 接入说明](./upstream-integration.md#openrouter)。

#### 2C. Provider 原生授权：走 OAuth 管理

支持的 provider、适用场景和授权步骤见 [OAuth 管理](./oauth.md)。

### 步骤 3：同步账号令牌（可选，仅面板型站点）

2.x 打开「账号令牌」，选择「同步上游令牌」。1.x 打开「连接管理」中的「账号令牌管理」，同步上游账号的令牌。

如果 2.x 提示默认令牌未保存，且上游始终只返回打码的 Key，反复同步也拿不到完整值。请在「账号令牌」核对所属连接，点对应记录的「补全令牌」。没有对应记录时，点「创建令牌」，选择原连接和「填写已有令牌」。填入完整 Key，按需勾选「设为默认令牌」并保存，再回到原连接的「模型」点「重新读取」。无需重新添加连接。

- 也可以在支持令牌管理的上游创建令牌。

  ![Token管理](./screenshots/token-management.png)

如果你走的是 API Key-only 或 OAuth 流程，这一步通常不是必需的。

### 步骤 4：路由管理

2.x 打开「路由调度」，1.x 打开「路由」。

- 系统会自动发现模型并生成路由规则
- 点击右上角的刷新选中概率可以显示并将概率载入缓存中
- 可以手动调整通道的优先级和权重
- 路由策略的设置入口见[配置说明 → 概述](/configuration#概述)。
- 左侧可以进行品牌、站点、接口等的筛选，如下图所示：

![路由筛选](./screenshots/routes-filter.png)

- **可以通过创建群组，从而对上游模型进行匹配和重定向，如果建立下图群组，下游访问Metapi时获取的claude-opus-4-6模型将在命中样本中智能选取，日志中可以看见映射。** ![路由群组示例](./screenshots/route-group.png)

- **可以在使用日志中看见下游的请求模型和实际分配给下游使用的模型**

  ![日志中的模型映射](./screenshots/proxy-logs-mapping.png)

展开使用日志可查看客户端与上游各自使用的协议和实际传输方式。列表中的“已转换”表示协议发生变化。例如，Responses 请求转到 Messages 会显示这个标记，同一协议从 HTTP 改为 SSE 则不会。请求流式输出但在开始前收到 JSON 错误时，客户端一栏显示 HTTP，流结束原因留空。流开始后中断仍显示 SSE。

发送次数包括同一次尝试内为兼容上游而重发的模型请求，换通道次数单独显示。Codex WebSocket 已发送请求但尚无输出就转到 HTTP 时，只有沿用同一通道和账户才合并发送次数。如果换了通道或账户，或没有可用通道，日志会少算先前的 WebSocket 发送。旧日志没有这些信息时留空。报错过长、加上协议信息会超过数据库长度限制时，优先保留原报错。

新版管理端的日志搜索仍可匹配客户端、会话、接口路径、用量来源和报错内容。新增的协议记录不参与关键词匹配。汇总和 CSV 导出沿用列表的搜索条件。

在新版管理端的模型广场打开模型详情，可以按客户端协议查看可用通道中支持、未知和不支持的数量。未知表示暂时没有明确依据。一次 Responses 请求成功调用了 Messages 端点，也能为该账户下这个模型的 Messages 能力提供依据。参数错误、模型不存在或请求内容类型不符不会把通道标成不支持。此统计不会额外向上游发送请求，也不改变选路顺序。

更换账户凭据后，旧身份的调用结果不再参与统计。端点选择和通道统计只使用当前身份的有效端点声明，旧身份的价格目录即使较晚返回，也不会覆盖新声明。

### 步骤 5：验证代理

按运行方式选择验证入口：

| 运行方式 | 管理界面 | 代理接口基地址 |
|----------|----------|----------------|
| Docker / Docker Compose | `http://localhost:4000` | `http://localhost:4000` |
| 本地开发 | `http://localhost:5173` | `http://localhost:4000` |
| 桌面版 | 直接使用桌面窗口 | 默认 `http://127.0.0.1:4000`；如果设置了 `METAPI_DESKTOP_SERVER_PORT`，则按日志里的实际端口访问，局域网其他设备改用当前机器 IP + 同一端口 |

将[客户端接入 → 快速自检](./client-integration.md#快速自检)里的域名换成上表对应的代理接口地址，使用自己的下游密钥测试模型列表和对话。

### 桌面版：默认直接用 4000 验证

打开托盘菜单的 `Open Logs Folder`，在最新日志里查找类似下面的启动信息：

```text
Dashboard: http://127.0.0.1:4000
Proxy API: http://127.0.0.1:4000/v1/chat/completions
```

如果设置了 `METAPI_DESKTOP_SERVER_PORT`，使用日志中的实际端口。从局域网其他设备验证时，将 `127.0.0.1` 换成本机局域网 IP，并确认防火墙已放行该端口。

## 下一步

- [上游接入](./upstream-integration.md) — 当前代码支持哪些上游、默认该走哪个连接分段
- [部署指南](./deployment.md) — 反向代理、HTTPS、升级策略
- [配置说明](./configuration.md) — 详细环境变量与路由参数
- [客户端接入](./client-integration.md) — 对接 Open WebUI、Cherry Studio 等
