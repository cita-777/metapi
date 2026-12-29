# ⚙️ 配置说明

## 概述

环境变量提供启动默认值和部署参数。管理后台保存的设置写入当前运行数据库，通常覆盖环境变量提供的默认值；运行数据库类型、连接串和 SSL 设置在后端重启后生效。

| 要改什么 | 配置入口 |
|----------|----------|
| 管理员令牌、全局下游令牌、定时任务、系统代理、路由策略、批量测活开关、安全白名单、运行数据库与更新中心 | 系统 → 设置 |
| 通知渠道与告警冷静期 | 系统 → 通知设置 |
| 项目级下游 Key、限额与模型权限 | 控制台 → 下游密钥 |
| 初始令牌、端口、数据目录、时区、凭证加密密钥和更新运行时目录 | `.env` 或容器环境变量 |
| OAuth 客户端凭证、路由缓存、日志保留和探测间隔等高级参数 | `.env` 或容器环境变量 |

---

## 配置入口总览

### 1. 管理后台「设置」

侧边栏入口：**系统 → 设置**

当前已经能直接在这里配置的内容包括：

| UI 项 | 对应能力 | 生效方式 |
|------|----------|----------|
| 管理员登录令牌 | `AUTH_TOKEN` 的后续修改 | 保存后即时生效 |
| 定时任务 | `CHECKIN_CRON`、`BALANCE_REFRESH_CRON`、日志清理计划 | 保存后即时生效 |
| 系统代理 | `SYSTEM_PROXY_URL` | 保存后即时生效 |
| 代理失败判定 | 失败关键词、空内容失败判定 | 保存后即时生效 |
| Codex 上游传输与会话并发 | WebSocket 开关、并发与队列参数 | 保存后即时生效 |
| 批量测活 | 后台模型可用性探测开关 | 保存后即时生效 |
| 下游访问令牌 | `PROXY_TOKEN` | 保存后即时生效 |
| 路由策略 | 成本/余额/使用率权重、默认单价、首字超时、协议选路、协议回退、失败冷却上限 | 保存后即时生效 |
| 全局品牌屏蔽 | 全局品牌屏蔽 | 保存后即时生效，并触发路由重建 |
| 全局模型白名单 | 全局模型白名单 | 保存后即时生效，并触发路由重建 |
| 数据库迁移 / 运行数据库 | `DB_TYPE`、`DB_URL`、`DB_SSL` | 保存后下次后端重启生效 |
| 更新中心 | 官方 Release、本地版本与升级策略 | 保存后即时生效 |
| 会话与安全 | `ADMIN_IP_ALLOWLIST` | 保存后即时生效 |

#### 协议选路

在 V2g 的「设置 → 路由与请求」中选择**协议选路**。它对 Chat Completions、Messages、Responses 和 Gemini 生效，计数与 compact 请求沿用所属协议。1.x 管理端不显示此项，保存其他设置时会保留已选的模式。

| 选项 | `PROTOCOL_ROUTING_MODE` | 如何选通道 |
| --- | --- | --- |
| 沿用现状（默认） | `default` | 按原有优先级选通道，协议不同时自动转换。 |
| 优先同协议 | `prefer` | 先在未熔断的通道中选，依次尝试确认支持请求协议、支持情况未知、已知需要转换的通道。全部熔断时仍按这个顺序尝试。 |
| 仅同协议 | `strict` | 只用确认支持请求协议的通道，排除支持情况未知的通道。没有可用通道时返回 503，不转换协议。 |

「优先同协议」在新选通道时避开站点或模型熔断，已绑定的会话不会仅因熔断而换通道。「仅同协议」即使遇到熔断也不会改用其他协议。

可先在模型详情查看各协议的通道数。要查某条通道为何被排除或后移，在路由编辑页选择「模拟请求协议」，点击「模拟选路」后展开通道。不指定协议时显示通用选路结果。

环境变量只提供初值，未设置或值无效时使用 `default`。管理后台保存的值优先，导入缺少该字段的旧备份会保留当前选择。保存后下一次请求或 WebSocket 下一轮立即生效，已开始的请求和重试沿用原策略。之前绑定的通道也要符合新策略。

「失败时不换用其他协议」只限制失败后的端点切换。选择「仅同协议」时该开关没有额外作用，切回其他模式仍保留原来的开关值。

### 2. 管理后台「通知设置」

管理后台填写的 Webhook、Bark、Telegram API 地址及站点主地址最长为 8,192 个字符。备份导入会在写入前检查这些字段；ALL-API-Hub 的站点和 API 凭据地址在提取域名前检查。超长时请缩短地址后重试，系统不会自动截断。

侧边栏入口：**系统 → 通知设置**

当前已经有独立页面可直接配置：

| UI 项 | 说明 | 生效方式 |
|------|------|----------|
| Webhook | 企业微信 / 飞书 / 通用 Webhook | 保存后即时生效 |
| Bark | Bark 推送地址与开关 | 保存后即时生效 |
| Server酱 | SendKey 与开关 | 保存后即时生效 |
| Telegram | API Base URL、Chat ID、Topic ID、Bot Token、是否走系统代理 | 保存后即时生效 |
| SMTP | SMTP 主机、端口、账号、密码、发件/收件地址 | 保存后即时生效 |
| 告警冷静期 | `NOTIFY_COOLDOWN_SEC` | 保存后即时生效 |

通知设置页面已经支持：

- 直接保存
- 直接发测试通知
- 屏蔽回显已保存的敏感字段

通知配置可直接在该页面完成，无需先记环境变量名。

### 3. 管理后台「下游密钥」

侧边栏入口：**控制台 → 下游密钥**

「下游密钥」页面负责的是项目级下游 API Key，而不是全局 `PROXY_TOKEN`。

适合在这里配置的内容：

- Key 名称
- 过期时间
- 费用 / 请求上限
- 模型白名单
- 路由白名单
- 站点权重倍率
- 启停、重置用量、趋势与统计

这类能力可直接在页面里完成，不需要额外依赖环境变量。

---

## 首次启动时，至少准备这些环境变量

**首次把服务跑起来**时，建议先在环境变量里准备以下几项：

| 变量名 | 说明 | 默认值 |
|--------|------|--------|
| `AUTH_TOKEN` | 初始管理员登录令牌 | `change-me-admin-token` |
| `PROXY_TOKEN` | 初始下游访问令牌 | `change-me-proxy-sk-token` |
| `PORT` | 服务监听端口 | `4000` |
| `DATA_DIR` | 数据目录（SQLite 默认落这里） | `./data` |
| `TZ` | 时区 | `Asia/Shanghai` |

---

## 环境变量配置

### 1. 启动与部署级

这类配置要么属于进程启动参数，要么属于当前确实没有 UI 的部署项：

| 变量名 | 说明 | 默认值 |
|--------|------|--------|
| `PORT` | 服务监听端口 | `4000` |
| `DATA_DIR` | 数据目录（SQLite 数据库存储位置） | `./data` |
| `DB_SSL_CA_PATH` | MySQL 或 PostgreSQL 使用的 CA 证书文件路径（PEM 格式），仅在启用 SSL 时读取 | 空 |
| `UPDATE_CENTER_RUNTIME_DIR` | 应用内升级 runtime 目录 | `./runtime` |
| `UPDATE_CENTER_RUNTIME_PERSISTENT` | 将 runtime 标记为持久化并启用升级能力 | `false` |
| `TZ` | 时区 | `Asia/Shanghai` |
| `ACCOUNT_CREDENTIAL_SECRET` | 账号凭证加密密钥（用于加密存储的上游账号密码） | 默认使用 `AUTH_TOKEN` |
| `TRUSTED_PROXIES` | 可信反向代理地址（逗号分隔的 IP / CIDR）。只有来自这些地址的连接才会采用 `X-Forwarded-For`；放在反向代理后面且依赖 `ADMIN_IP_ALLOWLIST` 或按 IP 限流时必须设置 | 空（不信任任何转发头） |

反向代理与 Metapi 同机时，请让代理在 HTTP 请求和 WebSocket 握手中设置 `X-Forwarded-For`、`X-Real-IP` 或 `Forwarded`。只要带有其中一个头，Metapi 就会忽略模型测试用的指定通道，按普通请求选路。

#### 数据库 TLS

设置 `DB_SSL=true` 或在管理后台启用数据库 SSL 后，Metapi 会验证 MySQL 和 PostgreSQL 的服务器证书链及主机名。连接测试、迁移和运行库使用同一规则。连接串中的参数不能关闭这两项校验。未启用时，驱动仍按原连接串处理 TLS。SQLite 不受影响。

使用私有 CA 时，将签发数据库证书的 CA 文件只读挂载到容器内，把 `DB_SSL_CA_PATH` 设为容器内的路径，然后重启后端。该文件优先于连接串中的 CA，并替代数据库连接默认信任的 CA 列表。升级前请确认 `DB_URL` 的主机名与证书匹配，且服务进程能读取证书文件，否则连接会失败。

#### 鉴权失败限流

管理 API 和代理 API 分开统计，从第一次计入的失败开始计算 60 秒：

- 管理端每分钟 60 次。仅当请求携带非空令牌且与 `AUTH_TOKEN` 不符时计数。管理员 IP 白名单拒绝不计数。
- 代理端每分钟 120 次。仅未知令牌（`invalid`）计数。已知 key 被禁用、已过期、费用超额或次数用尽（`disabled`、`expired`、`over_cost`、`over_requests`）均不计数。

两端缺失凭据、鉴权成功和数据库异常都不计数，也不会清空已有记录。在途请求不预占额度。达到上限后，同一来源的新令牌校验会在鉴权前收到 `429` 和 `Retry-After`（秒），有效令牌也需等待窗口结束；已开始的校验会继续完成。

Responses WebSocket 握手和连接内每轮令牌复验与 HTTP 代理共用额度。握手被限流时返回 HTTP `429`；已连接的客户端会收到 `status: 429` 的错误帧，`error.retry_after` 表示建议等待的秒数。

IPv4 按地址计数，IPv6 按 `/64` 前缀计数，IPv4 映射地址按对应的 IPv4 计数，回环地址 `::1` 与 `127.0.0.1` 共用计数。此规则不改变 IP 白名单。反向代理部署需正确设置 `TRUSTED_PROXIES`，否则同一代理后的请求可能共用代理地址的额度。

计数只在单个 Metapi 进程内生效，重启后重置，实例间不共享。鉴权和业务接口共用的计数表最多保留 50,000 条记录，达到容量时先清理过期记录，仍满则淘汰最早创建的窗口。业务接口限流和下游 key 累计配额仍分别生效。

### 2. OAuth 与 Provider 登录

这一节只在你需要覆盖默认 OAuth client 配置时才看。

| 变量名 | 说明 | 默认值 |
|--------|------|--------|
| `CODEX_CLIENT_ID` | 覆盖内置 Codex OAuth Client ID | 内置默认值 |
| `CLAUDE_CLIENT_ID` | 覆盖内置 Claude OAuth Client ID | 内置默认值 |
| `CLAUDE_CLIENT_SECRET` | 预留的 Claude OAuth Client Secret（默认留空） | 空 |

说明：

- `Antigravity` 当前不需要额外环境变量即可启用。
- 如果你的部署环境访问 provider 受限，优先先在 UI 里配置**系统代理**。
- 如果 OAuth 页面运行在远程服务器上，还要考虑 SSH 隧道或手动回填 callback，详见 [OAuth 管理](./oauth.md)。

### 3. 应用内更新中心

在 **设置 → 更新中心** 配置以下字段：

| 字段 | 说明 | 默认值 |
|------|------|--------|
| `enabled` | 是否允许下载并切换官方服务器 Release | `false` |
| `channel` | 更新通道：`stable` 正式版，`development` 开发版及后续正式版 | `stable` |
| `autoCheck` | 是否定期检查并生成站内提醒 | `false` |

支持平台、runtime 卷挂载与权限要求见[部署指南 → 应用内一键升级](./deployment.md#应用内一键升级)。

### 4. 当前没有 UI 的高级部署级参数

下面这些参数目前更偏部署级，仍然建议通过环境变量维护：

| 变量名 | 说明 | 默认值 |
|--------|------|--------|
| `TOKEN_ROUTER_CACHE_TTL_MS` | Token 路由缓存 TTL（毫秒） | `1500` |
| `PROXY_STICKY_SESSION_ENABLED` | 同一下游会话优先复用已成功使用的渠道 | `true` |
| `PROXY_STICKY_SESSION_TTL_MS` | 会话粘性有效期（毫秒） | `1800000` |
| `PROXY_LOG_RETENTION_DAYS` | 代理日志保留天数 | `30` |
| `PROXY_LOG_RETENTION_PRUNE_INTERVAL_MINUTES` | 代理日志清理任务执行间隔（分钟） | `30` |
| `MODEL_AVAILABILITY_PROBE_INTERVAL_MS` | 批量测活间隔（毫秒） | `1800000` |
| `MODEL_AVAILABILITY_PROBE_TIMEOUT_MS` | 批量测活单次探测超时（毫秒） | `15000` |
| `MODEL_AVAILABILITY_PROBE_CONCURRENCY` | 批量测活并发数 | `1` |

注意：

- **批量测活开关本身**已经在 UI 里有了
- 这里只剩下间隔、超时、并发这些更高级的细项还没有 UI

会话粘性适用于 Session、OAuth 和 API Key 上游连接，需要下游请求携带可识别的会话 ID。同一模型、请求路径和下游密钥的会话会优先复用渠道；渠道失效或不再符合路由条件时会重新选择。普通 API Key 连接不会因此启用 Session 专属的并发队列。若希望每次请求重新参与路由选择，可将 `PROXY_STICKY_SESSION_ENABLED` 设为 `false` 后重启。

---

## 通知渠道详细说明

请填写通知服务的最终接收地址。测试通知和自动通知遇到 HTTP 重定向时都会停止，并报告原状态码。首次请求可能已经投递，请先核对收件记录，再决定是否重发。

### Webhook

| UI / 变量 | 说明 | 默认值 |
|--------|------|--------|
| `WEBHOOK_ENABLED` | 启用 Webhook 通知 | `true` |
| `WEBHOOK_URL` | Webhook 推送地址 | 空 |

### Bark（iOS 推送）

| UI / 变量 | 说明 | 默认值 |
|--------|------|--------|
| `BARK_ENABLED` | 启用 Bark 推送 | `true` |
| `BARK_URL` | Bark 推送地址 | 空 |

### Server酱

| UI / 变量 | 说明 | 默认值 |
|--------|------|--------|
| `SERVERCHAN_ENABLED` | 启用 Server酱 通知 | `true` |
| `SERVERCHAN_KEY` | Server酱 SendKey（支持 Max `scx-...`、Server酱³ `sctp...` 与 Turbo `SCT...`） | 空 |

### Telegram Bot

| UI / 变量 | 说明 | 默认值 |
|--------|------|--------|
| `TELEGRAM_ENABLED` | 启用 Telegram 通知 | `false` |
| `TELEGRAM_BOT_TOKEN` | Telegram Bot Token（形如 `123456:abc`） | 空 |
| `TELEGRAM_CHAT_ID` | 接收消息的 Chat ID（如 `-100xxxx` 或 `@channel`） | 空 |

**配置步骤：**

1. **创建 Bot**：在 Telegram 中搜索 [@BotFather](https://t.me/BotFather)，发送 `/newbot`，按提示设置名称后获取 Bot Token
2. **获取 Chat ID**：
   - 个人聊天：给 Bot 发消息后，通过 `getUpdates` 或 @userinfobot / @getmyid_bot 查看 `chat.id`
   - 群组：把 Bot 拉进群并发送消息后，通过 `getUpdates` 查看群组 Chat ID
   - 频道：可直接使用 `@your_channel`（前提是 Bot 是频道管理员）
3. **填入位置**：优先去 **通知设置** 页面填写
4. **大陆服务器反代**：如果服务器不能直连 Telegram，可在 UI 里填写 `Telegram API Base URL`
5. **测试**：保存后直接点“发送测试通知”

### SMTP 邮件

| UI / 变量 | 说明 | 默认值 |
|--------|------|--------|
| `SMTP_ENABLED` | 启用邮件通知 | `false` |
| `SMTP_HOST` | SMTP 服务器地址 | 空 |
| `SMTP_PORT` | SMTP 端口 | `587` |
| `SMTP_SECURE` | 使用 SSL/TLS | `false` |
| `SMTP_USER` | SMTP 用户名 | 空 |
| `SMTP_PASS` | SMTP 密码 | 空 |
| `SMTP_FROM` | 发件人地址 | 空 |
| `SMTP_TO` | 收件人地址 | 空 |

### 告警控制

| UI / 变量 | 说明 | 默认值 |
|--------|------|--------|
| `NOTIFY_COOLDOWN_SEC` | 相同告警冷静期（秒），防止同一事件重复通知 | `300` |

---

## 站点公告

公告来源、同步通知与清空操作见[上游接入 → 站点公告](./upstream-integration.md#📰-站点公告)。

## 更新提醒

更新中心同时开启 `enabled` 和 `autoCheck` 后，会定时检查所选渠道的官方 Release，并把结果保存为本地运行时状态。

- 首次发现所选渠道的新候选版本时，会写入站内通知，并按现有通知渠道外发一次
- 相同候选后续重复检查只更新本地运行时状态，不会重复外发同一条提醒
- 这类提醒不会自动触发升级，只是把用户带到「设置 → 更新中心」继续手动确认和执行

## 下一步

- [部署指南](./deployment.md) — Docker Compose 与反向代理
- [客户端接入](./client-integration.md) — 对接下游应用
- [上游接入](./upstream-integration.md) — 添加和管理上游平台
- [OAuth 管理](./oauth.md) — 授权 Codex / Claude / Antigravity
- [运维手册](./operations.md) — 备份、日志与健康检查
