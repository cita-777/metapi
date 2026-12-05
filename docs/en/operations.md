# 🔧 Operations Manual {#🔧-运维手册}

[Back to Documentation Center](./README.md)

---

## Data Backup {#数据备份}

### Option 1: Directory backup (SQLite / Desktop, recommended) {#方式一-目录备份-sqlite-desktop-推荐}

If Metapi is currently running on SQLite, the simplest backup method is to back up the data directory directly:

- Docker / local development: `data/` in the repository
- Desktop: the `data/` subdirectory under the application user data directory

```bash
# 手动备份
cp -r data/ data-backup-$(date +%Y%m%d)/

# 自动备份（crontab）
0 2 * * * cp -r /path/to/metapi/data/ /path/to/backups/metapi-$(date +\%Y\%m\%d)/
```

Recommendations:
- Run an automatic backup once per day
- Retain backups for the last 7–30 days
- On Desktop, exit the application before backing up
- If the active database has already been switched to MySQL / Postgres, do not back up only `data/`
- Do not commit backup files to Git

### Option 2: Native database backup (MySQL / PostgreSQL) {#方式二-数据库原生备份-mysql-postgresql}

If the active database has already been switched to MySQL / Postgres, use the database's own backup tools or cloud snapshots.

**MySQL backup example:**

```bash
# 全量导出（替换为你的实际连接信息）
mysqldump -h <HOST> -u <USER> -p<PASSWORD> metapi > metapi-backup-$(date +%Y%m%d).sql

# 自动备份（crontab，每天凌晨 3 点）
0 3 * * * mysqldump -h <HOST> -u <USER> -p<PASSWORD> metapi | gzip > /path/to/backups/metapi-$(date +\%Y\%m\%d).sql.gz
```

**PostgreSQL backup example:**

```bash
# 全量导出
pg_dump -h <HOST> -U <USER> -d metapi -F c -f metapi-backup-$(date +%Y%m%d).dump

# 自动备份（crontab，每天凌晨 3 点，使用 .pgpass 免交互密码）
0 3 * * * pg_dump -h <HOST> -U <USER> -d metapi -F c -f /path/to/backups/metapi-$(date +\%Y\%m\%d).dump
```

**Cloud-managed databases:** RDS, PlanetScale, Neon, and similar services can use the platform's automatic snapshot feature directly.

Recommendations:
- Before upgrading, migrating, or running "Reinitialize System," perform a database-level backup first
- Back up the active database that Metapi is currently using, not just the local `data/`
- After restoration, restart Metapi once to confirm it reconnects to the correct active database
- Retain backups for the last 7–30 days and regularly clean up expired files

### Option 3: In-app export {#方式三-应用内导出}

On the Admin → Import/Export page:

- **Full export**: sites, accounts, Tokens, routes, settings
- **Accounts only**: site and account information
- **Preferences only**: settings and notification configuration

Exports are JSON files and can be used for cross-instance migration.

## Data Recovery {#数据恢复}

### Directory recovery (SQLite / Desktop) {#目录恢复-sqlite-desktop}

For server-side SQLite, restore using the following process. For Desktop, exit the application first, replace `data/` under the application user data directory, and then restart.

```bash
# 1. 停止容器
docker compose down

# 2. 替换数据目录
rm -rf data/
cp -r data-backup-20260228/ data/

# 3. 重新启动
docker compose up -d
```

### In-app import {#应用内导入}

On the Admin → Import/Export page, upload a previously exported JSON file. The system automatically validates data integrity.

### Database recovery (MySQL / PostgreSQL) {#数据库恢复-mysql-postgresql}

If the current active database is MySQL / Postgres, first restore the backup to the target database using the database's own restore process, then restart Metapi. If the instance has saved an active database configuration, it will still prioritize connecting to that external database after restart rather than automatically falling back to local SQLite.

## Log Troubleshooting {#日志排查}

### Docker environment {#docker-环境}

```bash
# 查看实时日志
docker compose logs -f

# 查看最近 100 行
docker compose logs --tail 100

# 只看错误
docker compose logs -f 2>&1 | grep -i error
```

### Local development {#本地开发}

```bash
npm run dev
# 日志直接输出到终端
```

### Desktop {#desktop}

- Prefer `Open Logs Folder` from the tray menu
- The data directory and log directory for Desktop's built-in backend are both under the application user data directory

### Key logs to watch {#重点关注的日志}

| Keyword | Meaning | Action |
|--------|------|----------|
| `auth failed` | Upstream site authentication failed | Check whether account credentials have expired; the system will automatically attempt to log in again |
| `no available channel` | No available channel for route | Check whether Tokens are synced and whether channels are cooling down; you can view cooldown status on the Routes page |
| `channel cooling` | Channel entered cooldown period | A channel automatically cools down for 10 minutes after a request failure and will not be selected by routing during this period; no intervention is needed, and it recovers automatically |
| `upstream 429` | Upstream rate limiting | The upstream site triggered a rate limit; the routing engine will automatically switch to other channels and retry after the cooldown period |
| `upstream 5xx` | Upstream server error | The upstream site is temporarily unavailable; the routing engine automatically fails over to other channels |
| `notify failed` | Notification sending failed | Check the [notification channel configuration](./configuration.md#通知渠道详细说明) |
| `checkin failed` | Check-in failed | Check account status and site connectivity |
| `balance refresh failed` | Balance refresh failed | Check account credentials; you may need to log in again |
| `proxy timeout` | Proxy request timed out | The upstream response is too slow; check network latency or consider switching to another channel |
| `token expired` | Token expired | The system will automatically attempt renewal; if this occurs repeatedly, refresh the Token manually |

## Health Checks {#健康检查}

### Manual check {#手动检查}

```bash
# 检查服务是否响应
curl -sS http://localhost:4000/v1/models \
  -H "Authorization: Bearer <PROXY_TOKEN>" | head -5

# 检查特定模型可用性
curl -sS http://localhost:4000/v1/chat/completions \
  -H "Authorization: Bearer <PROXY_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"ping"}]}'
```

The examples above assume a server deployment listening on `localhost:4000`. Desktop's built-in backend listens on `0.0.0.0:4000` by default; for local troubleshooting, you can usually use `127.0.0.1:4000` directly. If `METAPI_DESKTOP_SERVER_PORT` is explicitly set, use the actual port shown in the logs. For LAN troubleshooting, use the current machine's actual IP instead.

### Automated monitoring recommendations {#自动化监控建议}

- Periodically request `/v1/models` and check the returned status code and model count
- Periodically send sample requests to `/v1/chat/completions` to check end-to-end availability
- SQLite / Desktop: monitor disk space (SQLite WAL logs may grow)
- MySQL / Postgres: monitor external database space, connection count, and slow queries
- Monitor Docker container status

## Common Operations {#常见运维操作}

### Clean up proxy logs {#清理代理日志}

Proxy logs continue to grow. If disk space is tight, clear historical records on the Admin → Proxy Logs page.

### Reset account status {#重置账号状态}

If account status is abnormal (`unhealthy`), on the Account Management page:

1. Click "Refresh" to recheck account health status
2. If credentials have expired, the system will attempt automatic re-login
3. Manually disable/enable the account

### Force refresh models {#强制刷新模型}

Manually trigger the following in Admin:

- Balance refresh: immediately update the balances of all accounts
- Model refresh: rediscover all upstream models
- Check-in: immediately perform a check-in

### System proxy {#系统代理}

After you save a global proxy address in Admin under Settings → System Proxy, only sites with "Use System Proxy" enabled will use this outbound proxy.

- A single site can toggle it directly on the site page
- The site page supports batch enabling/disabling of the system proxy
- After changing the system proxy address, Metapi automatically invalidates the site proxy cache; a manual restart is usually not required

### Clear cache and rebuild routes {#清理缓存并重建路由}

When the model list (`GET /v1/models`), route list, or selection probabilities are noticeably out of date, use the following operations:

| Operation | Location | When to Use |
|------|------|----------|
| **Clear Cache and Rebuild Routes** | Settings → Clear Cache and Rebuild Routes | Global refresh: clears the model discovery cache, automatic routes, and automatic channels; triggers model refresh and route rebuild in the background |
| **Rebuild Routes** | TokenRoutes → Rebuild Routes | Local refresh: manually regenerates automatic routes after adjusting accounts, tokens, or routing rules |

Prefer **Rebuild Routes** for local refreshes; use the global clear only if the issue persists.

### Batch Operations {#批量操作}

The admin backend supports the following batch maintenance actions:

- Sites: batch enable, disable, delete, enable system proxy, disable system proxy
- Accounts: batch refresh balance, enable, disable, delete
- Tokens: batch enable, disable, delete

After batch operations complete, the UI returns the number of successes and failures; after deleting a site or account, route-related caches are automatically invalidated.

### Reinitialize System {#重新初始化系统}

This is a high-risk operation, located under Settings → Dangerous Operations.

- It clears all business data currently used by metapi.
- If currently running on external MySQL / Postgres, it first clears metapi data in that external database, then switches back to the default SQLite.
- The admin token is reset to `change-me-admin-token`.
- The current login session exits immediately; after the page refreshes, it returns to the initial setup state.

Before executing, it is recommended to export data or back up the database first.

## Next Steps {#下一步}

- [FAQ](./faq.md) — Common errors and fixes
- [Configuration](./configuration.md) — Environment variable details
- [Upstream Integration](./upstream-integration.md) — Platform-specific connection and troubleshooting
- [Client Integration](./client-integration.md) — Downstream client integration
