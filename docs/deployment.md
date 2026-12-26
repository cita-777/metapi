# 🚢 部署指南

## 支持的运行方式

| 场景 | 推荐方式 | 对外访问方式 | 数据位置 |
|------|----------|--------------|----------|
| 云服务器 / NAS / 家用主机长期运行 | Docker / Docker Compose / Zeabur | 固定服务地址，例如 `http://your-host:4000` 或反向代理域名 | 你挂载的 `DATA_DIR` / 持久化卷 |
| 免费云部署（24h 在线） | Render + TiDB + UptimeRobot | Render 分配的 `.onrender.com` 域名或自定义域名 | TiDB Serverless（外部 MySQL 数据库） |
| 个人电脑本地使用 | 桌面版安装包 | 桌面窗口；默认本机客户端直连使用 `http://127.0.0.1:4000`，局域网客户端可使用当前机器 IP + `4000`；如有覆盖则按 `METAPI_DESKTOP_SERVER_PORT` 的实际端口访问 | Electron `app.getPath('userData')/data` |
| 二次开发 / 调试 | 本地开发 | 前端 `http://localhost:5173`，后端默认 `http://localhost:4000` | 仓库内 `./data` 或自定义 `DATA_DIR` |

> [!NOTE]
> - 当前不再提供 `Release` 压缩包 + Node.js 运行时的独立部署路径。
> - 生产/长期运行请用 Docker 系列方案；桌面版面向单机本地使用；源码运行请走本地开发流程。

## 应用内一键升级

Docker Compose 部署可在 **设置 → 更新中心** 升级和回滚，无需额外的集群组件或宿主机权限。

> **从 Node.js 25 升到 26 LTS 必须[拉取新镜像并重建容器](#升级)。**
> 1.4.x 旧镜像的更新中心仍可能显示新版本。下载并解压后，旧服务在核对
> `release.json` 时会报 `NODE_VERSION_MISMATCH`（`release requires Node 26, running Node 25`）。
> 此时尚未切换版本，也不会请求重启，原服务继续运行。

首次部署时请把两个目录都挂载出来：

```yaml
services:
  metapi:
    volumes:
      - ./data:/app/data
      - ./runtime:/app/runtime
    environment:
      UPDATE_CENTER_RUNTIME_PERSISTENT: "true"
```

Runner 和服务默认以 UID/GID `1000:1000` 运行。使用绑定挂载时，先创建 `./data` 和
`./runtime` 并确保该 UID/GID 可读写。旧卷的处理方式见 [从 1.3.x 升级](#docker-upgrade-13)。

官方发布流程使用 Sigstore 对校验清单签名。应用先核对签名标识和目标 tag，
再校验对应架构的服务器制品。

`/app/runtime` 保存版本目录、当前/上一版本指针和跨重启事务状态；
同一 Node 主版本下可复用已安装的版本。应用只从 Metapi 官方 GitHub Release
下载与当前 Linux `amd64`/`arm64` 匹配的服务器制品，并在切换前完成
HTTPS、域名、大小、SHA-256、归档、架构和 Node 主版本校验。

启用更新中心后，选择“正式版”或“开发版”，保存后点击“检查更新”：

- 正式版只接收 `vX.Y.Z`，例如 `v1.4.0`。
- 开发版接收 `vX.Y.Z-dev.N` 以及后续更高的正式版，例如
  `v1.4.1-dev.1` → `v1.4.1-dev.2` → `v1.4.1`。
- 保存渠道不会立即安装版本。点击安装按钮才开始后台任务。开发版切回正式版时，
  即使正式版版本号更低，也会提供显式切回操作。
- Node 主版本相同时，更换镜像标签不会切换渠道。runtime 卷里已有正式版时，用开发版镜像
  重建容器，运行的仍是原来的正式版，反之亦然。请在更新中心切换。
- 全新部署，或 runtime 卷里的版本与镜像的 Node 主版本不同时（例如从 1.4.0 升级），
  会使用镜像自带的版本，不区分渠道。

候选版本先写入新目录并原子切换，Runner 在 60 秒内检查 `/healthz`。
应用会核对目标版本的数据库结构指纹和迁移内容；只有兼容当前数据库的版本才能切回。
迁移已经执行或尝试执行到更高结构时，旧代码回滚会被拒绝，页面保留原因。
同一数据库契约下的启动失败可以自动恢复上一版本，最多一次。
数据库不会随应用代码自动恢复。跨结构恢复时，先停止服务和自动重启，再同时还原同一次备份的数据库、data 目录与 runtime 目录（包括版本指针、事务状态和数据库兼容记录），并使用该备份对应的镜像启动。只还原数据库不足以恢复：运行时仍可能记录更高的已尝试契约。不得单独清除或降低 `database-state.json` 或 data 中的兼容记录来强行启动旧代码。

数据库兼容记录会同时保存在 runtime 和数据目录：SQLite 使用数据库文件所在目录，外部数据库使用 `DATA_DIR`，记录按数据库身份隔离。它能在 runtime 卷丢失而数据卷保留时继续阻止不兼容降级。单独恢复外部数据库 dump 不会自动恢复这些记录，必须携带同一次备份的数据目录和 runtime；变更数据库地址或 SQLite 路径时也应迁移匹配记录。

若候选版本和自动回退都失败，Runner 会保留终止事务并阻止重启反复执行迁移。按上述匹配快照恢复后，再验证健康状态。

1.3.x 用户需要先更换为 1.4.0 或更高的完整镜像，才能获得新的 Runner 和服务器更新机制。
后续开发版和正式版都使用独立、固定的 tag 和签名制品。GitHub Latest 与 Docker `latest`
仅指向已发布的最高正式版；开发版不会覆盖它们。

从源码构建时，`npm run build:web` 按根 `package.json` 的主版本选择管理界面。v1.x 包使用原版管理界面，v2.x 包使用 V2g，两者各自从 `/` 访问，并采用同一份服务端源码和数据库迁移。Docker、独立服务包和桌面包都使用该发行版本的前端构建结果。需要指定版本时，使用对应的完整发布标签。

Docker 镜像默认使用匿名卷。通过 Compose 或 Docker 命令挂载可在容器重建时复用的
runtime 卷后，设置 `UPDATE_CENTER_RUNTIME_PERSISTENT=true` 声明持久化。
如果 runtime 目录没有持久化标记、不可写、平台不是 Linux，或架构不在支持
范围内，页面会明确显示“不支持”，不会执行下载和切换。

## Zeabur 一键部署

<a href="https://zeabur.com/templates/DOX5PR">
  <img alt="Deploy on Zeabur" src="https://zeabur.com/button.svg" height="28">
</a>

点击按钮可部署到 [Zeabur](https://zeabur.com)。仓库中的模板源文件为 [zeabur-template.yaml](https://github.com/cita-777/metapi/blob/main/zeabur-template.yaml)。

模板会自动完成：

- 拉取 `1467078763/metapi:latest` 镜像
- 配置 HTTP 端口（4000）
- 挂载持久化存储（`/app/data` 与 `/app/runtime`）
- 分配域名

部署时需要填写以下变量：

| 变量 | 说明 |
|------|------|
| `AUTH_TOKEN` | 后台管理员登录令牌（请设置强密码） |
| `PROXY_TOKEN` | 下游客户端调用 `/v1/*` 时使用的 Bearer Token |
| `TZ` | 服务时区，影响定时任务和日志（如 `Asia/Shanghai`） |
| `PORT` | 内部监听端口（默认 `4000`，一般无需修改） |

部署完成后，通过 Zeabur 分配的域名访问后台管理面板即可。

---

<a id="render-deployment"></a>

## Render 一键部署（免费 24h 运行）

<a href="https://render.com/deploy?repo=https://github.com/cita-777/metapi">
  <img alt="Deploy to Render" src="https://render.com/images/deploy-to-render-button.svg" height="28">
</a>

通过 **Render + TiDB + UptimeRobot** 组合，可以实现 **完全免费的 24 小时持续运行**：

| 组件 | 作用 | 免费额度 |
|------|------|----------|
| [Render](https://render.com) | 运行 Metapi 容器 | Free Web Service（750 小时/月，闲置 15 分钟自动休眠） |
| [TiDB Serverless](https://tidbcloud.com) | MySQL 兼容数据库，替代 SQLite 实现数据持久化 | 5 GiB 存储 + 5000 万 Request Units/月 |
| [UptimeRobot](https://uptimerobot.com) | 每 5 分钟 ping 一次，防止 Render 免费实例休眠 | 50 个免费监控 |

> [!IMPORTANT]
> Render 免费版 **不支持持久化磁盘**，容器重启后本地文件会丢失。因此 **必须使用外部数据库**（推荐 TiDB Serverless），不能使用默认的 SQLite。

### 步骤 1：注册 TiDB Serverless 并获取连接串

1. 前往 [TiDB Cloud](https://tidbcloud.com) 注册账号
2. 创建一个 **Serverless** 集群（免费）
3. 在集群概览页点击 **Connect**，在弹出的面板中：
   - **Connection Type**: Public
   - **Database**: ⚠️ **必须改为 `test`**（默认是 `sys`，这是系统库，不允许建表！）
   - 点击 **Generate Password** 生成密码并妥善保存
4. 使用面板中的参数设置 `DB_URL`，并开启数据库 TLS。

   ```dotenv
   DB_URL=mysql://<USERNAME>:<PASSWORD>@<HOST>:4000/test
   DB_SSL=true
   ```

   > ⚠️ 注意：`<HOST>`、`<USERNAME>`、`<PASSWORD>` 从 Connect 面板中获取，**数据库名必须用 `test` 而非默认的 `sys`**。

> [!TIP]
> 使用 Neon、Supabase 等其他云数据库时，将 `DB_TYPE` 设为对应的 `mysql` 或 `postgres`，并填写该服务提供的连接串。

### 步骤 2：部署到 Render

**方式一：一键部署（推荐）**

1. 点击上方 **Deploy to Render** 按钮
2. 如果你 Fork 了仓库，也可以使用你自己的仓库地址
3. 在 Render 界面中填写环境变量（见下表）

**方式二：手动创建**

1. 在 [Render Dashboard](https://dashboard.render.com) 点击 **New → Web Service**
2. 连接你的 GitHub 仓库（或使用公开仓库地址 `https://github.com/cita-777/metapi`）
3. 配置：
   - **Environment**: Docker
   - **Dockerfile Path**: `./docker/Dockerfile`
   - **Docker Build Context**: `.`（仓库根目录）
   - **Instance Type**: Free
4. 添加环境变量（见下表）

### 环境变量配置

| 变量 | 说明 | 示例值 |
|------|------|--------|
| `AUTH_TOKEN` | 管理后台登录令牌（**必填**） | 你的强密码 |
| `PROXY_TOKEN` | 代理接口 Bearer Token（**必填**） | 你的代理密钥 |
| `DB_TYPE` | 数据库类型（**必填**） | `mysql` |
| `DB_URL` | TiDB 连接串（**必填**），使用证书覆盖的主机名 | `mysql://user:pass@host:4000/test` |
| `DB_SSL` | 连接云数据库时设为 `true`，启用 TLS 并校验服务器证书和主机名 | `true` |
| `DB_SSL_CA_PATH` | 私有 CA 的 PEM 文件在服务端的路径，使用公共 CA 时留空 | `/run/secrets/db-ca.pem` |
| `TZ` | 时区 | `Asia/Shanghai` |
| `PORT` | 服务端口（默认即可） | `4000` |

### 步骤 3：配置 UptimeRobot 防休眠

Render 免费实例在 15 分钟无流量后会自动休眠。使用 UptimeRobot 定时 ping 可以保持实例 24h 在线：

1. 前往 [UptimeRobot](https://uptimerobot.com) 注册免费账号
2. 添加新监控：
   - **Monitor Type**: HTTP(s)
   - **URL**: `https://your-app.onrender.com`（替换为 Render 分配的域名）
   - **Monitoring Interval**: 5 minutes
3. 保存即可，UptimeRobot 会每 5 分钟访问一次你的服务，防止休眠

> [!TIP]
> 部署完成后，通过 Render 分配的 `.onrender.com` 域名访问后台，使用 `AUTH_TOKEN` 登录即可。也可以在 Render 设置中绑定自定义域名。

---

## Docker Compose 部署（推荐）

### 标准步骤

```bash
mkdir metapi && cd metapi

# 创建 docker-compose.yml（参见快速上手）
# 设置环境变量
export AUTH_TOKEN=your-admin-token
export PROXY_TOKEN=your-proxy-sk-token

# 启动
docker compose up -d
```

### 使用 `.env` 文件

如果不想每次 export，可以创建 `.env` 文件：

```bash
# .env
AUTH_TOKEN=your-admin-token
PROXY_TOKEN=your-proxy-sk-token
TZ=Asia/Shanghai
PORT=4000
```

```bash
docker compose --env-file .env up -d
```

> ⚠️ `.env` 文件包含敏感信息，请勿提交到 Git 仓库。

## Docker 命令部署

```bash
docker run -d --name metapi \
  -p 4000:4000 \
  -e AUTH_TOKEN=your-admin-token \
  -e PROXY_TOKEN=your-proxy-sk-token \
  -e TZ=Asia/Shanghai \
  -e UPDATE_CENTER_RUNTIME_PERSISTENT=true \
  -v ./data:/app/data \
  -v ./runtime:/app/runtime \
  --restart unless-stopped \
  1467078763/metapi:latest
```

> **路径说明：**
> - `./data:/app/data` — 相对路径，数据存到当前目录下的 `data` 文件夹
> - `./runtime:/app/runtime` — 持久化应用内升级版本与回滚状态
> - 也可以使用绝对路径：`/your/custom/path:/app/data`

## 桌面版部署（Windows / macOS / Linux）

桌面版面向个人电脑本地使用，基本安装与配置流程见 [快速上手 → 桌面版启动](./getting-started.md#方式二-桌面版启动-windows-macos-linux)。

### 桌面版特性

- 内置本地 Metapi 服务，无需手动准备 Node.js 运行环境
- 托盘菜单支持重新打开窗口、重启后端、开机自启
- 支持基于 GitHub Releases 的应用内更新检查

> [!IMPORTANT]
> 桌面版首次启动时，如果没有显式注入 `AUTH_TOKEN`，管理员登录令牌默认是 `change-me-admin-token`。
> 这只适合本机初始调试使用，首次登录后应立即修改。

### 桌面版升级

1. 通过应用内更新提示安装新版本，或从 Releases 下载最新安装包覆盖安装
2. 用户数据目录会保留，升级后自动继续使用原有数据
3. 如需排查启动问题，优先查看 `app.getPath('userData')/logs` 下的最新日志

### Linux 安装包选择

- Fedora / RHEL / CentOS / openSUSE 优先使用 `.rpm`
- Debian / Ubuntu / Linux Mint 优先使用 `.deb`
- 其他发行版可使用 `.AppImage`

## 本地开发运行（源码调试）

开发、调试或提交 PR 的完整流程见 [快速上手 → 本地开发启动](./getting-started.md#方式三-本地开发启动) 和 [CONTRIBUTING.md](https://github.com/cita-777/metapi/blob/main/CONTRIBUTING.md)。

---

## 反向代理

以下反向代理配置面向 Docker / 服务器模式。桌面版内置后端默认监听 `0.0.0.0:4000`，但通常仍作为单机桌面应用使用；如果要给局域网或公网客户端访问，请自行配置防火墙、反向代理和认证边界。若你显式设置了 `METAPI_DESKTOP_SERVER_PORT`，请把示例里的 `4000` 改成对应端口。

> [!IMPORTANT]
> Metapi 默认不信任 `X-Forwarded-For`，客户端 IP 取 TCP 直连对端。放在反向代理后面且需要 `ADMIN_IP_ALLOWLIST` 或按 IP 限流时，请把反向代理自身的地址写进 `TRUSTED_PROXIES`（逗号分隔的 IP / CIDR，例如 `127.0.0.1,172.16.0.0/12`）。只有来自这些地址的连接才会采用转发头。

### Nginx

流式请求（SSE）需要关闭缓冲，否则流式输出会异常：

```nginx
server {
    listen 443 ssl;
    server_name your-domain.com;

    ssl_certificate     /path/to/cert.pem;
    ssl_certificate_key /path/to/key.pem;

    location / {
        proxy_pass http://127.0.0.1:4000;

        # SSE 关键配置
        proxy_buffering off;
        proxy_cache off;
        proxy_set_header Connection '';
        proxy_http_version 1.1;
        chunked_transfer_encoding off;

        # 标准代理头
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;

        # 超时设置（长对话场景）
        proxy_read_timeout 300s;
        proxy_send_timeout 300s;
    }
}
```

### Caddy

```
your-domain.com {
    reverse_proxy localhost:4000 {
        flush_interval -1
    }
}
```

## 升级

### 从 Docker 1.3.x 升级到 1.4+ {#docker-upgrade-13}

先停服，备份数据库、data 和已有的 runtime。保留原数据卷，按上面的示例增加可持久化的
`/app/runtime`，再更换完整镜像。1Panel 请恢复镜像默认入口和启动命令，Compose 请移除旧的
`entrypoint:`、`command:` 覆盖。只有包含 #685 修复的镜像才会自动处理以下情况：

- 找不到 `/app/dist/server/db/migrate.js`：面板可能沿用了 1.3.x 的启动命令。新版把程序放在
  `/app/bootstrap`。入口识别原版 `sh -c "node dist/server/db/migrate.js && node dist/server/index.js"`
  后直接交给 Runner，由它选版本、检查数据库兼容记录、执行迁移并启动服务。
- `EACCES` 读写数据库兼容记录或锁：1.3.x 默认以 root 写入。若 1.4 曾用 `user: "0:0"`
  启动，锁、状态和已安装版本也可能属于 root。先停服备份，移除 `--user` 或 Compose 的
  `user:`，按默认方式启动一次。入口会尽力将以下位置中属于 root 的条目转给 `1000:1000`：
  两个默认挂载根目录、data 内配置的 SQLite 库及其辅助文件和上级目录、兼容记录、锁，
  以及 runtime 中的版本、暂存目录、状态、指针和对应临时文件。

默认卷里其他内容（如 `lost+found`、`@eaDir`、用户备份）不会被改属主或参与预检。
入口不进入嵌套挂载，不跟随符号链接，也不接管多重硬链接文件或其他 UID 的内容。
改属主失败只告警，能否继续启动取决于服务用户的实际权限。

从 root 降权时，入口保留非零附加组（`group_add`），并将空的 HOME 或 `/root` 换为
`/home/node`，供 cosign 写入签名校验缓存。自定义 HOME 会保留，请确保服务用户可写。
指定非 root 的 Compose `user:` 或 `docker run --user` 时，入口保留该身份并跳过改属主。
该用户须能读写并进入两个挂载根目录、数据库目录、锁目录、`releases` 和 `staging`，
能读写 SQLite 文件及 data 中的兼容记录，并能读取 runtime 状态文件和当前版本的程序文件。
若已安装当前版本且无需复制新版本，`releases` 只读时会告警，但仍可启动；
安装新版本需要恢复写权限。当前版本的目录只需可读、可进入，旧版本和暂存残留不阻塞启动。
覆盖入口时也要自行指定非 root 用户。
根文件系统可只读，但两个卷都需可写，且 runtime 不能以 `noexec` 挂载，否则无法加载原生模块。
若仍报错，停服备份后按日志中的路径手动授权。下面以绑定挂载的默认 SQLite 文件为例，
请按实际路径和 UID/GID 替换，先确认不是共享硬链接：

```bash
docker compose stop metapi
sudo chown -h 1000:1000 ./data/hub.db
sudo chmod u+rw ./data/hub.db
docker compose pull metapi
docker compose up -d --force-recreate metapi
docker compose logs --tail=50 metapi
```

命名卷可在停服后用
`docker compose run --rm --no-deps --user 0:0 --entrypoint chown metapi -h 1000:1000 /app/data/hub.db`
修改指定文件属主。不要对含有其他应用数据的卷执行递归授权。
不要删除卷、锁或数据库兼容记录来绕过启动检查。

### 常规升级

先同时备份数据库、`data` 和 `runtime`。若固定了镜像标签，先改用包含 Node.js 26
的目标版本，保留原有的两个卷挂载，再在 Compose 目录执行：

```bash
docker compose pull
docker compose up -d
```

首次切换 Node 主版本时，若旧 `current` 无法运行，Runner 使用镜像自带的版本，
即使应用版本号相同也会替换旧包。旧事务不会续装，旧 Node 包不能用来回滚。
若提示 `DATABASE_INCOMPATIBLE`，请使用兼容现有数据库的更新镜像，或按下节恢复整套备份。

## 回滚

如果升级后出现问题，请参考 [运维手册 → 数据备份与恢复](./operations.md#数据备份) 进行回滚。

核心思路：升级前同时备份数据库、data 和 runtime；出问题时停止服务和自动重启，恢复同一次快照的三者，再指定匹配镜像启动并验证健康。

## 数据持久化

不同运行方式的数据目录不同：

| 运行方式 | 数据目录 | 说明 |
|----------|----------|------|
| Docker / Docker Compose / Zeabur | 容器内 `DATA_DIR`（常见为 `/app/data`） | 需要映射到宿主机目录或平台持久化卷 |
| Render + TiDB | TiDB Serverless（外部 MySQL） | 无本地持久化，数据全部存储在 TiDB 云端数据库 |
| 本地开发 | `DATA_DIR`，默认 `./data` | 位于当前仓库工作目录 |
| 桌面版 | `app.getPath('userData')/data` | 不在仓库目录里，升级桌面应用时会保留 |

桌面版日志位于 `app.getPath('userData')/logs`；Docker / 本地开发模式的日志则跟随各自进程输出或你配置的日志目录。

只要备份了对应的数据目录，升级、重启通常都不会丢失现有配置和 SQLite 数据。

完整备份策略见 [运维手册 → 数据备份](./operations.md#数据备份)。

---

## 下一步

- [配置说明](./configuration.md) — 详细环境变量
- [运维手册](./operations.md) — 日志排查、健康检查
