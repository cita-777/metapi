# 🚢 Deployment Guide {#🚢-部署指南}

## Supported Run Modes {#支持的运行方式}

| Scenario | Recommended Method | External Access | Data Location |
|------|----------|--------------|----------|
| Long-term operation on cloud servers / NAS / home hosts | Docker / Docker Compose / Zeabur | Fixed service address, such as `http://your-host:4000` or a reverse proxy domain | The `DATA_DIR` you mounted / persistent volume |
| Free cloud deployment (24/7 online) | Render + TiDB + UptimeRobot | The `.onrender.com` domain assigned by Render or a custom domain | TiDB Serverless (external MySQL database) |
| Local use on a personal computer | Desktop app installer | Desktop window; by default, the local client connects directly using `http://127.0.0.1:4000`; LAN clients can use the current machine IP + `4000`; if overridden, access via the actual port in `METAPI_DESKTOP_SERVER_PORT` | Electron `app.getPath('userData')/data` |
| Secondary development / debugging | Local development | Frontend `http://localhost:5173`, backend defaults to `http://localhost:4000` | `./data` in the repository or a custom `DATA_DIR` |

> [!NOTE]
> - The standalone deployment path using the `Release` archive + Node.js runtime is no longer provided.
> - For production/long-term operation, use the Docker-based options; the desktop version is intended for local single-machine use; to run from source, follow the local development workflow.

## In-App One-Click Upgrade {#应用内一键升级}

For Docker Compose deployments, use **Settings → Update Center** to upgrade or roll back without additional cluster components or host privileges.

> **Moving from Node.js 25 to 26 LTS requires [pulling a new image and recreating the container](#升级).**
> Update Center in a 1.4.x image may still offer the new release. After download and extraction,
> the old service checks `release.json` and returns `NODE_VERSION_MISMATCH`
> (`release requires Node 26, running Node 25`). The active release keeps running:
> no pointer has changed and no restart is requested.

On first deployment, mount both directories:

```yaml
services:
  metapi:
    volumes:
      - ./data:/app/data
      - ./runtime:/app/runtime
    environment:
      UPDATE_CENTER_RUNTIME_PERSISTENT: "true"
```

The runner and server default to UID/GID `1000:1000`. For bind mounts, create `./data` and
`./runtime` and grant this user read and write access. For existing volumes, see
[Upgrading from 1.3.x](#docker-upgrade-13).

The official release process uses Sigstore to sign the checksum manifest. The application first verifies the signing identity and target tag,
then verifies the server artifact for the corresponding architecture.

`/app/runtime` stores version directories, current/previous version pointers, and transaction state across restarts;
installed releases can be reused on the same Node major. The application downloads only the server artifact
matching the current Linux `amd64`/`arm64` from the official Metapi GitHub Release, and completes
HTTPS, domain, size, SHA-256, archive, architecture, and Node major version validation before switching.

After enabling Update Center, select "Stable" or "Development", save, and then click "Check for Updates":

- The Stable channel only receives `vX.Y.Z`, for example `v1.4.0`.
- The Development channel receives `vX.Y.Z-dev.N` and subsequent higher stable versions, for example
  `v1.4.1-dev.1` → `v1.4.1-dev.2` → `v1.4.1`.
- Saving the channel does not immediately install a version. The background task starts only after you click the install button. When switching from Development back to Stable,
  even if the stable version number is lower, an explicit switch-back action is provided.
- When the Node.js major version stays the same, changing the image tag does not switch channels. If the runtime volume contains a Stable release, recreating the container with a Development image keeps the Stable release, and vice versa. Switch channels in Update Center.
- A fresh deployment uses the release bundled with the image, regardless of channel. The same applies when the release in the runtime volume uses a different Node.js major version from the image, for example when upgrading from 1.4.0.

The candidate version is first written to a new directory and switched atomically; Runner checks `/healthz` within 60 seconds.
The application verifies the target version's database schema fingerprint and migration content; only versions compatible with the current database are eligible for switch-back.
If migrations have been executed or attempted to a higher schema, rollback to old code is rejected, and the page retains the reason.
A startup failure under the same database contract can automatically restore the previous version, at most once.
The database is not automatically restored along with the application code. For cross-schema recovery, first stop the service and automatic restart, then simultaneously restore the database, data directory, and runtime directory from the same backup (including version pointers, transaction state, and database compatibility records), and start with the image corresponding to that backup. Restoring only the database is not sufficient for recovery: the runtime may still record a higher attempted contract. Do not separately clear or lower the compatibility records in `database-state.json` or data to force old code to start.

Database compatibility records are stored in both the runtime and data directories: SQLite uses the directory containing the database file, external databases use `DATA_DIR`, and records are isolated by database identity. They can continue to block incompatible downgrades when the runtime volume is lost while the data volume is retained. Restoring an external database dump alone does not automatically restore these records; you must include the data directory and runtime from the same backup. When changing the database address or SQLite path, matching records should also be migrated.

If both the candidate version and automatic rollback fail, Runner retains the terminated transaction and prevents migrations from being repeatedly executed on restart. After restoring from a matching snapshot as described above, verify the health status.

Users of 1.3.x must first switch to a complete image of 1.4.0 or higher to get the new Runner and server update mechanism.
Subsequent Development and Stable releases use independent, fixed tags and signed artifacts. GitHub Latest and Docker `latest`
point only to the highest published stable version; Development releases do not overwrite them.

Metapi 2.x Docker images, standalone server bundles, and desktop packages all serve V2g at `/`. When you build from source, `npm run build:web` checks the version in the root `package.json`. To use the 1.x interface, check out the full release tag for the version you need or use the corresponding maintenance branch.

Docker images use anonymous volumes by default. After mounting a runtime volume that can be reused across container recreation
via Compose or Docker commands, set `UPDATE_CENTER_RUNTIME_PERSISTENT=true` to declare persistence.
If the runtime directory does not have a persistence marker, is not writable, the platform is not Linux, or the architecture is outside the supported
range, the page explicitly displays "Unsupported" and does not download or switch.

## Zeabur One-Click Deployment {#zeabur-一键部署}

<a href="https://zeabur.com/templates/DOX5PR">
  <img alt="Deploy on Zeabur" src="https://zeabur.com/button.svg" height="28">
</a>

Use the button to deploy to [Zeabur](https://zeabur.com). The template source in this repository is [zeabur-template.yaml](https://github.com/cita-777/metapi/blob/main/zeabur-template.yaml).

The template automatically:

- Pulls the `1467078763/metapi:latest` image
- Configures the HTTP port (4000)
- Mounts persistent storage (`/app/data` and `/app/runtime`)
- Assigns a domain

The following variables must be filled in during deployment:

| Variable | Description |
|------|------|
| `AUTH_TOKEN` | Admin panel login token (please set a strong password) |
| `PROXY_TOKEN` | Bearer Token used by downstream clients when calling `/v1/*` |
| `TZ` | Service time zone; affects scheduled tasks and logs (e.g., `Asia/Shanghai`) |
| `PORT` | Internal listening port (default `4000`; usually no need to change) |

After deployment is complete, simply access the admin panel via the domain assigned by Zeabur.

---

<a id="render-deployment"></a>

## One-Click Deployment on Render (Free 24h Operation) {#render-一键部署-免费-24h-运行}

<a href="https://render.com/deploy?repo=https://github.com/cita-777/metapi">
  <img alt="Deploy to Render" src="https://render.com/images/deploy-to-render-button.svg" height="28">
</a>

With the **Render + TiDB + UptimeRobot** combination, you can achieve **completely free 24-hour continuous operation**:

| Component | Purpose | Free quota |
|------|------|----------|
| [Render](https://render.com) | Run the Metapi container | Free Web Service (750 hours/month, automatically sleeps after 15 minutes of inactivity) |
| [TiDB Serverless](https://tidbcloud.com) | MySQL-compatible database, replacing SQLite for data persistence | 5 GiB storage + 50 million Request Units/month |
| [UptimeRobot](https://uptimerobot.com) | Pings every 5 minutes to prevent the Render free instance from sleeping | 50 free monitors |

> [!IMPORTANT]
> The Render free tier **does not support persistent disks**, so local files are lost after the container restarts. Therefore, you **must use an external database** (TiDB Serverless recommended); you cannot use the default SQLite.

### Step 1: Register TiDB Serverless and Obtain the Connection String {#步骤-1-注册-tidb-serverless-并获取连接串}

1. Go to [TiDB Cloud](https://tidbcloud.com) and register an account
2. Create a **Serverless** cluster (free)
3. On the cluster overview page, click **Connect**, and in the panel that appears:
   - **Connection Type**: Public
   - **Database**: ⚠️ **must be changed to `test`** (the default is `sys`; this is a system database, and creating tables is not allowed!)
   - Click **Generate Password** to generate a password and save it securely
4. Set `DB_URL` with the connection details from the panel and enable database TLS.

   ```dotenv
   DB_URL=mysql://<USERNAME>:<PASSWORD>@<HOST>:4000/test
   DB_SSL=true
   ```

   > ⚠️ Note: `<HOST>`, `<USERNAME>`, and `<PASSWORD>` are obtained from the Connect panel. **The database name must be `test`, not the default `sys`**.

> [!TIP]
> For other cloud databases such as Neon or Supabase, set `DB_TYPE` to `mysql` or `postgres` as appropriate and use the connection string supplied by the service.

### Step 2: Deploy to Render {#步骤-2-部署到-render}

**Option 1: One-click deployment (recommended)**

1. Click the **Deploy to Render** button above
2. If you forked the repository, you can also use your own repository URL
3. Enter the environment variables in the Render interface (see the table below)

**Option 2: Manual creation**

1. In the [Render Dashboard](https://dashboard.render.com), click **New → Web Service**
2. Connect your GitHub repository (or use the public repository URL `https://github.com/cita-777/metapi`)
3. Configure:
   - **Environment**: Docker
   - **Dockerfile Path**: `./docker/Dockerfile`
   - **Docker Build Context**: `.` (repository root)
   - **Instance Type**: Free
4. Add environment variables (see the table below)

### Environment Variable Configuration {#环境变量配置}

| Variable | Description | Example value |
|------|------|--------|
| `AUTH_TOKEN` | Admin panel login token (**required**) | your strong password |
| `PROXY_TOKEN` | Proxy API Bearer Token (**required**) | your proxy key |
| `DB_TYPE` | Database type (**required**) | `mysql` |
| `DB_URL` | TiDB connection string (**required**). Use a hostname covered by the certificate. | `mysql://user:pass@host:4000/test` |
| `DB_SSL` | Set to `true` for a cloud database to enable TLS and verify the server certificate and hostname. | `true` |
| `DB_SSL_CA_PATH` | Server-side path to a private CA bundle in PEM format. Leave empty for public CAs. | `/run/secrets/db-ca.pem` |
| `TZ` | Time zone | `Asia/Shanghai` |
| `PORT` | Service port (default is fine) | `4000` |

### Step 3: Configure UptimeRobot to Prevent Sleeping {#步骤-3-配置-uptimerobot-防休眠}

Render free instances automatically sleep after 15 minutes without traffic. Using UptimeRobot to ping them regularly can keep the instance online 24h:

1. Go to [UptimeRobot](https://uptimerobot.com) and register a free account
2. Add a new monitor:
   - **Monitor Type**: HTTP(s)
   - **URL**: `https://your-app.onrender.com` (replace with the domain assigned by Render)
   - **Monitoring Interval**: 5 minutes
3. Save it, and UptimeRobot will access your service every 5 minutes to prevent it from sleeping

> [!TIP]
> After deployment is complete, access the admin panel via the `.onrender.com` domain assigned by Render and log in using `AUTH_TOKEN`. You can also bind a custom domain in the Render settings.

---

## Docker Compose Deployment (Recommended) {#docker-compose-部署-推荐}

### Standard Steps {#标准步骤}

```bash
mkdir metapi && cd metapi

# 创建 docker-compose.yml（参见快速上手）
# 设置环境变量
export AUTH_TOKEN=your-admin-token
export PROXY_TOKEN=your-proxy-sk-token

# 启动
docker compose up -d
```

### Using the `.env` File {#使用-env-文件}

If you don't want to export every time, you can create a `.env` file:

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

> ⚠️ The `.env` file contains sensitive information; do not commit it to a Git repository.

## Docker Command Deployment {#docker-命令部署}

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

> **Path notes:**
> - `./data:/app/data` — relative path; data is stored in the `data` folder under the current directory
> - `./runtime:/app/runtime` — persists in-app upgrade versions and rollback state
> - You can also use an absolute path: `/your/custom/path:/app/data`

## Desktop Deployment (Windows / macOS / Linux) {#桌面版部署-windows-macos-linux}

The desktop version is intended for local use on personal computers. For the basic installation and configuration process, see [Quick Start → Desktop Startup](./getting-started.md#方式二-桌面版启动-windows-macos-linux).

### Desktop Version Features {#桌面版特性}

- Built-in local Metapi service; no need to manually prepare a Node.js runtime environment
- The tray menu supports reopening the window, restarting the backend, and launching at startup
- Supports in-app update checks based on GitHub Releases

> [!IMPORTANT]
> On the desktop version's first launch, if `AUTH_TOKEN` is not explicitly injected, the administrator login token defaults to `change-me-admin-token`.
> This is only suitable for initial local debugging; change it immediately after the first login.

### Desktop Version Upgrades {#桌面版升级}

1. Install the new version through the in-app update prompt, or download the latest installer from Releases and install it over the existing version
2. The user data directory is preserved, and the original data continues to be used automatically after the upgrade
3. To troubleshoot startup issues, check the latest logs under `app.getPath('userData')/logs` first

### Choosing a Linux package {#linux-安装包选择}

- Fedora / RHEL / CentOS / openSUSE: prefer `.rpm`
- Debian / Ubuntu / Linux Mint: prefer `.deb`
- Other distributions can use `.AppImage`

## Running Locally for Development (Source Code Debugging) {#本地开发运行-源码调试}

For the complete workflow for development, debugging, or submitting a PR, see [Quick Start → Local Development Startup](./getting-started.md#方式三-本地开发启动) and [CONTRIBUTING.md](https://github.com/cita-777/metapi/blob/main/CONTRIBUTING.md).

---

## Reverse Proxy {#反向代理}

The following reverse proxy configurations are intended for Docker / server mode. The desktop version's built-in backend listens on `0.0.0.0:4000` by default, but it is usually still used as a standalone desktop application; if you want to provide access to LAN or public clients, configure the firewall, reverse proxy, and authentication boundaries yourself. If you explicitly set `METAPI_DESKTOP_SERVER_PORT`, change `4000` in the examples to the corresponding port.

> [!IMPORTANT]
> Metapi does not trust `X-Forwarded-For` by default; the client IP is taken from the TCP direct peer. When placed behind a reverse proxy and you need `ADMIN_IP_ALLOWLIST` or IP-based rate limiting, write the reverse proxy's own addresses into `TRUSTED_PROXIES` (comma-separated IP / CIDR, e.g. `127.0.0.1,172.16.0.0/12`). Only connections from these addresses will use the forwarded headers.

### Nginx {#nginx}

Streaming requests (SSE) require buffering to be disabled; otherwise streaming output will be abnormal:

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

### Caddy {#caddy}

```
your-domain.com {
    reverse_proxy localhost:4000 {
        flush_interval -1
    }
}
```

## Upgrade {#升级}

### Upgrading Docker from 1.3.x to 1.4+ {#docker-upgrade-13}

Stop the service and back up the database, data and any existing runtime together. Keep the data
volume, persist `/app/runtime` as shown above, and replace the full image. In 1Panel, restore the
image's default entrypoint and command. In Compose, remove old `entrypoint:` and `command:` overrides.
Only images containing the fix for #685 handle these cases automatically:

- Missing `/app/dist/server/db/migrate.js`: a panel may have kept the 1.3.x command. New images
  store the application under `/app/bootstrap`. The entrypoint redirects the original
  `sh -c "node dist/server/db/migrate.js && node dist/server/index.js"` to the runner, which
  selects the release, checks database compatibility, runs migrations and starts the server.
- `EACCES` accessing database compatibility records or locks: 1.3.x wrote files as root. Running
  1.4 with `user: "0:0"` can also leave root-owned locks, state and installed releases. Stop the
  service, back up, then start once without `--user` or Compose `user:`. The entrypoint tries to
  transfer root-owned Metapi entries to `1000:1000`: the two default mount roots, the configured
  SQLite database under data, its sidecars and parent directories, compatibility records, locks,
  releases, staging, state, pointers and their temporary files.

Unrelated entries such as `lost+found`, `@eaDir` and backups are neither changed nor checked.
The entrypoint skips nested mounts, symlink targets, files with multiple hard links and entries
owned by other users during repair. A failed repair logs a warning. Startup depends on the
service user's actual access.

When dropping root privileges, the entrypoint keeps nonzero supplementary groups (`group_add`).
It replaces an empty HOME or `/root` with `/home/node` for the cosign verification cache. If you set
a different HOME, make sure the service user can write to it.

An explicit non-root Compose `user:` or `docker run --user` is preserved and skips ownership
changes. Grant that user read, write and search access to both mount roots, database and lock
directories, `releases` and `staging`. SQLite files and compatibility records in data need read and
write access. Runtime state and current release files need read access. Current release directories
need read and search access only. A read-only `releases` directory triggers a warning but still
allows reuse of the current release. Restore write access to install new versions. Old releases
and leftover staging files do not block startup.

Set a non-root user explicitly if overriding the entrypoint. The root filesystem can be read-only, but both mounts must be writable
and the runtime mount must allow execution. Mounting it with `noexec` prevents native modules from loading. If a path still fails, stop the service
and back up before granting access. This example uses the default SQLite bind mount. Substitute
the reported path and your UID/GID, and check for shared hard links first:

```bash
docker compose stop metapi
sudo chown -h 1000:1000 ./data/hub.db
sudo chmod u+rw ./data/hub.db
docker compose pull metapi
docker compose up -d --force-recreate metapi
docker compose logs --tail=50 metapi
```

For named volumes, after stopping the service, change ownership of the specific file with
`docker compose run --rm --no-deps --user 0:0 --entrypoint chown metapi -h 1000:1000 /app/data/hub.db`.
Avoid recursive ownership changes on shared volumes.
Do not delete volumes, locks or database compatibility records to bypass startup checks.

### Routine upgrades {#常规升级}

Back up the database, `data` and `runtime` together. If you pin an image tag, select a release
that ships Node.js 26. Keep both volume mounts and run these commands in the Compose directory:

```bash
docker compose pull
docker compose up -d
```

If the old `current` uses a different Node major, the runner starts the release bundled with
the image, replacing the old package even when the application version is identical.
It does not resume the old transaction or roll back to packages built for the old Node major.
For `DATABASE_INCOMPATIBLE`, pull a newer image compatible with the database or restore a matched backup as described below.

## Rollback {#回滚}

If problems occur after an upgrade, refer to [Operations Manual → Data Backup and Restore](./operations.md#数据备份) to roll back.

Core approach: before upgrading, back up the database, data, and runtime together; if a problem occurs, stop the service and automatic restart, restore all three from the same snapshot, then start with a matching image and verify health.

## Data Persistence {#数据持久化}

The data directory differs by run mode:

| Run Mode | Data Directory | Notes |
|----------|----------|------|
| Docker / Docker Compose / Zeabur | `DATA_DIR` inside the container (commonly `/app/data`) | Must be mapped to a host directory or platform persistent volume |
| Render + TiDB | TiDB Serverless (external MySQL) | No local persistence; all data is stored in the TiDB cloud database |
| Local development | `DATA_DIR`, default `./data` | Located in the current repository working directory |
| Desktop version | `app.getPath('userData')/data` | Not in the repository directory; preserved when upgrading the desktop app |

Desktop version logs are located in `app.getPath('userData')/logs`; in Docker / local development mode, logs follow the output of their respective processes or the log directory you configured.

As long as you back up the corresponding data directory, upgrades and restarts will generally not lose existing configuration or SQLite data.

For the complete backup strategy, see [Operations Manual → Data Backup](./operations.md#数据备份).

---

## Next Steps {#下一步}

- [Configuration](./configuration.md) — detailed environment variables
- [Operations Manual](./operations.md) — log troubleshooting, health checks
