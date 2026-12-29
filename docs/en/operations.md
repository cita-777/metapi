# 🔧 Operations Manual {#🔧-运维手册}

## Data Backups {#数据备份}

### Method 1: Directory Backup (SQLite / Desktop, Recommended) {#方式一-目录备份-sqlite-desktop-推荐}

If you are currently running SQLite, the simplest backup method is to back up the data directory directly:

- Docker / local development: `data/` in the repository
- Desktop: the `data/` subdirectory under the application user data directory

```bash
# 手动备份
cp -r data/ data-backup-$(date +%Y%m%d)/

# 自动备份（crontab）
0 2 * * * cp -r /path/to/metapi/data/ /path/to/backups/metapi-$(date +\%Y\%m\%d)/
```

Recommendations:
- Back up automatically once a day
- Keep the most recent 7–30 days
- Quit the Desktop app before backing up
- If the active database has been switched to MySQL / Postgres, backing up only `data/` is not sufficient
- Do not commit backup files to Git

### Method 2: Native Database Backups (MySQL / PostgreSQL) {#方式二-数据库原生备份-mysql-postgresql}

If the active database has been switched to MySQL / Postgres, use the database’s own backup tools or cloud snapshots.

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

**Managed cloud databases:** RDS, PlanetScale, Neon, and others can use their platforms’ automatic snapshot features.

Recommendations:
- Make a database-level backup before upgrading, migrating, or running “Factory reset”
- Back up the active database Metapi is using, not just the local `data/`
- After restoring, restart Metapi once and confirm that it has reconnected to the correct database
- Keep the most recent 7–30 days of backups and regularly remove expired files

### Method 3: In-App Export {#方式三-应用内导出}

On the “Import and export” page, select a scope and download the JSON file.

- **All** includes both accounts and routes, and settings.
- **Accounts and routes** includes sites, connections, tokens, routes, and downstream keys.
- **Settings** includes portable preferences and notification settings.

Keep the backup private. It may contain credentials and keys. In-app exports omit usage logs and cannot replace a full database backup.

Check the WebDAV account, file URL, and backup scope first. “Upload now” overwrites the destination file. If the schedule was saved but is not active, restart the service and check the upload schedule on this page. If an upload result is uncertain, check the remote file before overwriting it again.

## Data Recovery {#数据恢复}

### Directory Recovery (SQLite / Desktop) {#目录恢复-sqlite-desktop}

To restore server-side SQLite, follow the steps below. For Desktop, quit the app first, replace `data/` under the application user data directory, and then restart the app.

```bash
# 1. 停止容器
docker compose down

# 2. 替换数据目录
rm -rf data/
cp -r data-backup-20260228/ data/

# 3. 重新启动
docker compose up -d
```

### In-App Import {#应用内导入}

Select the backup file on the “Import and export” page and review the preview before confirming. Importing “Accounts and routes” replaces existing data and deletes entries missing from the backup. Export your current configuration first.

A WebDAV restore uses the contents of the remote file. An older backup can still include accounts and routes even if you now upload only settings. If another page changed the file URL, account, or upload scope, the operation stops. Refresh the page and verify the settings again.

Accounts and routes may be saved separately from settings. After an interruption, check which sections were imported. If the data was saved and only the route rebuild failed, regenerate the routes on the “Routes” page without repeating the import.

### Database Recovery (MySQL / PostgreSQL) {#数据库恢复-mysql-postgresql}

If the active database is MySQL / Postgres, first restore the backup to the target database using the database’s own restore process, then restart Metapi. If the instance has saved database configuration, it will continue to prioritize connecting to that external database after restarting rather than automatically falling back to local SQLite.

## Log Troubleshooting {#日志排查}

### Docker Environment {#docker-环境}

```bash
# 查看实时日志
docker compose logs -f

# 查看最近 100 行
docker compose logs --tail 100

# 只看错误
docker compose logs -f 2>&1 | grep -i error
```

### Local Development {#本地开发}

```bash
npm run dev
# 日志直接输出到终端
```

### Desktop {#desktop}

- Prefer using `Open Logs Folder` in the tray menu
- The data and log directories for the built-in Desktop backend are both under the application user data directory

### Logs to Pay Close Attention To {#重点关注的日志}

| Log location | Log excerpt | Troubleshooting |
|--------|------|----------|
| Server log | `[Scheduler] Check-in error:` | The scheduled check-in task raised an exception. Review the attached error details and the check-in records in the admin console |
| Server log | `[Scheduler] Balance refresh error:` | The scheduled balance refresh task raised an exception. Review the error details and retry in account management |
| Server log | `[post-refresh-probe] route rebuild failed` | Route rebuilding failed after model discovery. Rebuild routes on the Routes page and verify the model list |
| Usage log | `Gemini upstream stream closed before` | The upstream closed normally but did not provide a candidate `finishReason` or valid blocking feedback. Check the upstream final frame; any existing usage will still be settled. If the client reports a transport interruption, check the upstream connection and proxy timeout. |
| Application log | `No available channels after retries` | Check whether the route has an available channel for the model in the record and whether the associated credentials are valid |
| Application log | `checkin failed (cloudflare challenge)` | The upstream requires browser verification. Review the check-in records for that account |
| Application log | `Token 已失效` | Update the credentials for the site and account shown in the log |

## Health Checks {#健康检查}

### Manual Checks {#手动检查}

Follow [Client Integration → Quick Self-Check](./client-integration.md#快速自检) to check the model list and a conversation. The default local address is `http://127.0.0.1:4000`. If the Desktop version is using a different port, use the actual value of `METAPI_DESKTOP_SERVER_PORT` in the logs.

### Automated Monitoring Recommendations {#自动化监控建议}

- Periodically request `/v1/models` and check the response status code and model count
- Periodically send sample requests to `/v1/chat/completions` to check end-to-end availability
- SQLite / Desktop: monitor disk space (SQLite WAL files may grow)
- MySQL / Postgres: monitor external database space, connection count, and slow queries
- Monitor Docker container status

## Common Operations {#常见运维操作}

### Clear Proxy Logs {#清理代理日志}

Proxy logs continue to grow. If disk space is running low, clear historical records from the admin console → Proxy Logs page.

### Reset Account Status {#重置账号状态}

If an account has an abnormal status (`unhealthy`), you can do the following on the Account Management page:

1. Click “Refresh” to check the account’s health status again
2. If the credentials have expired, the system will attempt to sign in again automatically
3. Manually disable or enable the account

### Force Model Refresh {#强制刷新模型}

Trigger the following manually in the admin console:

- Balance refresh: immediately update the balances of all accounts
- Model refresh: rediscover all upstream models
- Check-in: perform a check-in immediately

### System Proxy {#系统代理}

After saving a global proxy address in the admin console under “Settings → System proxy”, only sites with “Use system proxy” enabled will use this outbound proxy.

- You can toggle it directly on the individual site page
- The site page supports bulk enabling / disabling of the system proxy
- After the system proxy address is changed, Metapi automatically invalidates the site proxy cache. A manual restart is usually unnecessary

### Clear Cache and Rebuild Routes {#清理缓存并重建路由}

Use the following operations when the model list (`GET /v1/models`), route list, or selection probabilities are noticeably out of date:

| Operation | Location | Use case |
|------|------|----------|
| **Refresh models and regenerate** | Routes → More actions | Fetch models and regenerate routes after changing connections, tokens, or routing rules |
| **Reset all routes** | System settings → Maintenance | Clear the model discovery cache, delete all routes and channels, then start a background rebuild |

Try “Refresh models and regenerate” first. A reset deletes even the routes you created or adjusted manually. Requests may fail during the rebuild. After a reset, select the routes again for any downstream keys restricted to specific routes.

### Bulk Operations {#批量操作}

The admin console supports the following bulk operations:

- Sites: bulk enable, disable, delete, enable system proxy, or disable system proxy
- Accounts: bulk refresh balances, enable, disable, or delete
- Tokens: bulk enable, disable, or delete

After a bulk operation completes, the interface shows the number of successes and failures. After deleting a site or account, route-related caches are automatically invalidated.

### Reinitialize System {#重新初始化系统}

Before choosing “System settings → Maintenance → Factory reset”, back up your active database and confirm you can sign in with the current administrator token.

- The reset deletes sites, connections, tokens, downstream keys, routes, logs, and other application data. It recreates the default sites.
- With MySQL or PostgreSQL, Metapi resets the current external database and continues using it.
- With SQLite, the startup configuration determines the target database. If it differs from the active database, back up both. Metapi clears the original database after resetting the target.
- The administrator token, global access token, and system proxy are preserved. Sign in again with the same administrator token.

If the page reports that the target database was reset, check the cleanup or scheduler status as directed. Avoid repeating the reset.

## Next steps {#下一步}

- [FAQ](./faq.md) — Common errors and fixes
- [Configuration](./configuration.md) — Environment variable details
- [Upstream integration](./upstream-integration.md) — Platform-specific connections and troubleshooting
- [Client integration](./client-integration.md) — Downstream client integration
