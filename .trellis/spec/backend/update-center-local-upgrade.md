# 更新中心本地升级规范

本规范约束 Metapi 在 Docker/Compose 中使用持久化 runtime 卷完成服务器
Release Bundle 的检查、安装、重启确认和回滚。它是跨服务端、Runner、发布制品
和前端状态的代码契约；不适用于桌面 Electron 更新，也不允许恢复 K3s、Helm、
Kubectl 或 Deploy Helper 路径。

## 1. Scope / Trigger

- Trigger：修改更新中心 API、`updateCenter*Service`、`scripts/runtime/docker-runner.mjs`、
  Release Bundle 构建、`docker/Dockerfile`、Compose runtime 卷或对应前端状态时，必须
  同步遵守本规范。
- Scope：官方 GitHub Release 发现、Linux `amd64`/`arm64` Bundle、Node 26 运行时、
  `runtime/current` 与 `runtime/previous` 指针、持久化事务状态、健康确认和一次性
  自动回滚。
- Non-scope：任意用户提供的下载源、Docker Socket/CLI、特权容器、Bun/Node SEA、
  Windows/macOS 服务器 Bundle、多节点滚动发布和数据库自动降级。
- Owner：路由只负责 Zod 解析、授权和 HTTP 映射；下载、解包、校验、锁、切换和
  回滚由 `src/server/services/updateCenterLocalUpdateService.ts` 负责；跨重启状态由
  `updateCenterRuntimeStateService.ts` 负责；PID 1 生命周期由稳定 Runner 负责。

## 2. Signatures

### Service

```ts
getUpdateCenterRuntimeCapability(input?): Promise<UpdateCenterRuntimeCapability>
getUpdateCenterLocalStatus(runtimeDir?): Promise<{
  capability: UpdateCenterRuntimeCapability;
  state: UpdateCenterRuntimeState;
  pending: UpdateCenterPendingState | null;
  installedVersions: UpdateCenterInstalledVersion[];
}>
installUpdateCenterRelease(input: UpdateCenterInstallInput): Promise<UpdateCenterInstallResult>
rollbackUpdateCenter(input?: UpdateCenterRollbackInput): Promise<UpdateCenterRollbackResult>
markUpdateCenterFailed(error, runtimeDir?): Promise<UpdateCenterRuntimeState>
rollbackPendingUpdateCenter(error?, runtimeDir?): Promise<UpdateCenterRuntimeState>
```

`installUpdateCenterRelease` 和 `rollbackUpdateCenter` 成功时都返回
`restartRequired: true`；服务不得在当前进程仍运行时把候选版本标记为最终健康。

安装与回滚共用 `.update.lock`。`installUpdateCenterRelease` 直接调用
`acquireUpdateCenterLock`，在 `finally` 中释放锁；`rollbackUpdateCenter`
通过 `withUpdateCenterLock` 执行回滚事务。`rollbackPendingUpdateCenter` 先读取
pending：没有待处理事务时直接记为失败；有事务时取得更新锁，在锁内重读后再决定是否回滚。

Runner 通过健康检查后尝试获取更新锁清理旧版本；即使拿不到锁，仍会继续处理启动结果。
记录状态和清除已完成的 pending 不要求持有更新锁。无论 Runner 还是服务端，更新
`state.json` 都用 `state` 文件锁，写入或删除 `pending.json` 都用 `pending` 文件锁。

### HTTP API

| 方法与路径 | 请求 | 成功响应 |
| --- | --- | --- |
| `GET /healthz` | 无 | `{ status: "ok", ready: true, version }` |
| `GET /api/update-center/status` | 无 | `UpdateCenterStatusResult` |
| `POST /api/update-center/check` | 无或 `{}` | 最新 `UpdateCenterStatusResult` |
| `PUT /api/update-center/config` | `{ enabled?, channel?, autoCheck? }` | `{ success: true, config }` |
| `POST /api/update-center/deploy` | `{ targetVersion? }`，兼容 `targetTag` | `202 { success: true, reused, task }` |
| `POST /api/update-center/rollback` | `{ targetVersion? }`，兼容 `targetRevision` | `202 { success: true, reused, task }` |
| `GET /api/update-center/tasks/:id/stream` | 无 | SSE `log` 与终止 `done` 事件 |

`source`、`targetDigest` 等已移除字段必须由 contract 以 `400` 拒绝。更新和回滚
分别使用各自的后台任务 dedupe key，避免回滚请求错误复用正在执行的升级任务；
runtime 文件锁仍是跨操作的最终互斥边界。SSE 在进程重启时可以断开，客户端应根据
持久化 status 继续轮询。

### Runner

```text
node scripts/runtime/docker-runner.mjs
```

Runner 以 UID/GID `1000:1000` 运行，是容器 PID 1，使用 `UPDATE_CENTER_RUNTIME_DIR`（默认 `/app/runtime`）、
`METAPI_BOOTSTRAP_DIR`（默认 `/app/bootstrap`）和 `PORT`。它把
`METAPI_RELEASE_ROOT`、`METAPI_RELEASE_VERSION` 和 runtime 路径传给子进程，转发
`SIGTERM`/`SIGINT`，先运行 `migrationEntrypoint`，再运行 `entrypoint`。

## 3. Contracts

### Runtime layout

```text
<runtime>/
├── releases/<full-version>/release.json + payload
├── staging/<task-id>/
├── current -> releases/<full-version>
├── previous -> releases/<full-version>
├── pending.json
├── database-state.json
├── state.json（含终止失败 startupBlocked）
├── .persistent
└── .update.lock
```

- runtime 根目录、`releases` 和 `staging` 必须是真实目录，不能是符号链接。
- `current`/`previous` 必须是相对链接，目标只能是 `releases/<normalized-version>`；
  目标 release 目录和 `release.json` 必须是普通文件/目录，realpath 必须仍位于
  runtime 的 `releases` 下。
- 指针通过同一文件系统的临时链接加 `rename` 原子替换；下载、解包或校验失败
  不得改变 `current`。
- Compose 与 Zeabur 在挂载可跨容器重建复用的 `/app/runtime` 后，通过
  `UPDATE_CENTER_RUNTIME_PERSISTENT=true` 声明持久化。未设置此变量时，运维可以在
  自行挂载的持久卷上放置普通文件 `.persistent`。显式设置 `false` 优先于该文件。
  裸镜像仅提供 UID/GID `1000:1000` 可写的目录与匿名卷，更新能力默认关闭。

### Release Bundle and manifest

正式资产固定为：

- `metapi-server-v<version>-linux-amd64.tar.gz`
- `metapi-server-v<version>-linux-arm64.tar.gz`
- `checksums.txt`
- `checksums.txt.sigstore.json`

归档应包含 `dist/server/index.js`、`dist/server/db/migrate.js`、`dist/web/**`、
`drizzle/**`、运行时 `node_modules/**`、`package.json` 和 `release.json`。Manifest
至少包含：

```json
{
  "schemaVersion": 1,
  "version": "1.2.3",
  "channel": "stable",
  "platform": "linux",
  "arch": "amd64",
  "nodeMajor": 26,
  "entrypoint": "dist/server/index.js",
  "migrationEntrypoint": "dist/server/db/migrate.js",
  "artifactName": "metapi-server-v1.2.3-linux-amd64.tar.gz",
  "artifactSha256": "<sha256>",
  "gitSha": "<optional>",
  "databaseCompatibility": {
    "schemaFingerprint": "<sha256 schemaContract JSON>",
    "migrations": [{ "id": "0000_initial", "hash": "<sha256 SQL>" }]
  }
}
```

Bundle 由 esbuild 以 `platform=node`、ESM、`target=node26` 构建。动态运行依赖和
`better-sqlite3` 保留在生产依赖树中。发布任务在目标架构的原生 runner 上使用
与生产 Docker 镜像相同的 `node:26-bookworm-slim` 基础环境编译并冒烟，确保原生模块
即使从源码构建也以 Bookworm 的 glibc 为基线。`artifactSha256` 记录 Bundle payload
摘要，`checksums.txt` 记录整个归档的摘要。

入口合并后不得假设原始 TypeScript 模块层级仍存在。Runner 必须向迁移和服务器进程
传递 `METAPI_RELEASE_ROOT`；数据库迁移、`drizzle` 文件和 generated schema artifact
统一从该根目录解析，并保留源码布局作为开发环境 fallback。

### 双渠道和数据库契约

`scripts/runtime/update-contract.mjs` 是服务端、Web、Runner 和发布脚本的唯一版本契约。
`parseReleaseVersion()` 只接受 `X.Y.Z` 与 `X.Y.Z-dev.N`（可带 `v`，N 为正安全整数）。
排序为 `1.4.0 < 1.4.1-dev.2 < 1.4.1-dev.10 < 1.4.1`，不按字符串排序或删除后缀。
完整版本贯穿 `release.json`、目录名、pending、健康检查和签名 tag。

保存 `channel` 只改变发现范围；status 缓存必须绑定 channel，不能复用另一渠道结果。
保存开始时使旧 status/check 请求失效，保存期间阻止新的检查；提醒文案按候选 tag
的实际 channel 生成，不能因为 development 同时接收正式版而误标。
从开发版保存 stable 后，即使正式版更低也允许显式切回；更新和 rollback 均校验目标
契约。`currentChannel` 表示实际运行版本，不能用保存的 channel 伪装当前版本。

`release-metadata.mjs` 对生成的 schemaContract JSON 计算指纹，并记录 journal 中
每笔 migration 的 id 和 SQL SHA-256。相同指纹且迁移序列完全相同才允许双向切换。
前进版本必须保留旧序列作为精确前缀，并增加 migration；不能改写旧 SQL。

Runner 在执行迁移之前原子写入 `database-state.json`，记录最高已尝试契约。
即使迁移失败也不可清除此记录或启动不兼容的旧版本。手动安装、回滚、自动回滚
与 bootstrap 必须使用同一兼容规则；不提供数据库自动恢复。无契约旧稳定版本可
启动以兼容旧状态，但存在高水位后不得切回未知契约。开发制品必须包含契约。

### State and transaction

`pending.json` 使用 `schemaVersion: 1`，必须有正式或开发版完整 SemVer 的 `targetVersion`、
可空的 `previousVersion`、合法 `taskId`、阶段 `downloading | staging | switching |
restarting | health-check`、时间戳和安全整数 `rollbackBudget`（只允许 `0` 或 `1`）。
`isUpdateTaskId()` 必须拒绝单独的 `.` 和 `..`，服务写入 staging 与
应用侧、Runner 解析 pending 必须共用该校验，防止清理路径越过任务目录。
应用侧与 Runner 必须使用相同的解析规则；明确损坏的 JSON、目录或符号链接应清理，
瞬时读取错误不得误删文件。安装默认预算为 `1`，手动回滚为 `0`。Runner 在自动切回
上一版本前把本次事务的预算持久化为 `0`。后续每笔升级使用自身的预算，即使稳定
Runner 进程持续运行。

发布主版本由 `scripts/runtime/update-contract.mjs` 的 `RELEASE_NODE_MAJOR` 定义。
更新中心在解包后、发布目录和写入 pending 前核对实际 Node 主版本，不一致时返回
`NODE_VERSION_MISMATCH`。跨主版本需要拉取新镜像并保留 data、runtime 卷重建容器。

若 `current` 的 Node 主版本不匹配，先校验镜像内置 Bundle 与数据库高水位，
不兼容时保留指针和事务并提示恢复方式。兼容时放弃旧事务，使用镜像版本；
同版冲突先完整暂存新包，再解除旧链接并替换目录。禁止从 staging 直接启动，
禁止切回不同 Node 主版本的 previous。健康确认后的清理须保护指针和 pending
两端的版本，删除失败不得导致回滚。

同一 Node 主版本下，Runner 先恢复已写入的 pending 事务。没有 pending 时，内置 Bundle 仅在版本同时
高于 `current` 与已有的 `previous` 时进入切换。回滚后的 `previous` 指向离开的版本，
因此用同一镜像重新启动或重建容器会继续运行已回滚的版本。普通重启保留与当前版本
匹配的完成状态、任务编号和错误。

候选通过迁移后有 60 秒返回匹配版本的 `/healthz`。健康检查失败时，Runner 发送
`SIGTERM` 后最多等 5 秒，必要时发送 `SIGKILL` 并再等最多 5 秒。确认候选退出后
才启动回滚版本，确保同一数据目录在同一时刻只有一个服务进程在运行。

`state.json` 是跨重启唯一事实来源，`updateState` 使用
`idle/checking/downloading/staging/switching/restarting/healthy/failed/rolled_back/
unsupported`；同时保存当前/上一版本、安装列表、`restartPending`、任务编号、最后
错误和最近 Release 快照。异步 Release 检查与通知只能 patch 自己拥有的字段，禁止把
早先读取的完整 state snapshot 写回，以免覆盖同时进行的升级阶段。数据库仅保存
`{ enabled, channel: "stable" | "development", autoCheck }` 配置与通知偏好。

### Discovery and security

- Release 源固定为 `cita-777/metapi` 的 GitHub API；stable 只接受非 draft、非 prerelease 的
  正式版本；development 还接收标记为 prerelease 的 `vX.Y.Z-dev.N`。
- 下载必须是 HTTPS、无凭据/自定义端口，且每一跳重定向 host 都在
  `github.com`、`api.github.com`、`objects.githubusercontent.com`、
  `release-assets.githubusercontent.com` 或 `github-releases.githubusercontent.com`。
- 归档下载上限为 512 MiB；解包前后限制条目数和展开大小，并拒绝绝对路径、父级
  跳转、反斜杠路径、符号链接、硬链接、设备文件等危险项。
- `checksums.txt` 与 `checksums.txt.sigstore.json` 的下载上限分别为 64 KiB 和
  256 KiB。Cosign 验证时校验证书的 GitHub Actions OIDC issuer 和本仓库
  `release.yml@refs/tags/v<version>` 身份。签名通过后读取对应归档的 SHA-256，
  并校验资产名、manifest 版本/架构/Node 主版本、入口文件和原生 addon。
- Docker Hub 与 GHCR 的 `latest` 指向已发布的最高稳定 SemVer。发布旧版本时保留
  该指针。分支构建使用分支标签，手动 GHCR 工作流仅使用指定的版本或预览标签。

## 4. Validation & Error Matrix

| 条件 | 必须结果 | 允许的领域错误/HTTP |
| --- | --- | --- |
| 非 Linux、非 `amd64`/`arm64`、Node 非 26 | capability `supported=false`，不下载 | `UNSUPPORTED_PLATFORM`、`UNSUPPORTED_ARCHITECTURE`、`NODE_VERSION_MISMATCH`；API `409` |
| runtime 未持久化、不可写或布局含危险链接 | 不创建更新事务、不改指针 | `RUNTIME_NOT_PERSISTENT`、`RUNTIME_NOT_WRITABLE`、`RUNTIME_PATH_UNSAFE`；API `409` |
| 非对象 body（如 null）/未知字段/移除字段 | route 立即拒绝 | `400`，稳定 `message` |
| target 不是支持的正式或开发 SemVer | 不启动后台任务 | `400`、`INVALID_VERSION` |
| 官方 Release/架构资产/checksum 不存在 | 保持 `current` | `RELEASE_NOT_FOUND`、`ASSET_NOT_FOUND`、`CHECKSUM_MISSING` |
| 签名清单缺失或身份、签名验证失败 | 清理 staging，保持 `current` | `SIGNATURE_MISSING`、`SIGNATURE_INVALID` |
| URL 非 HTTPS、host 不在 allowlist、重定向越界 | 不写入归档 | `INVALID_DOWNLOAD_URL`、`INSECURE_DOWNLOAD_URL`、`UNTRUSTED_DOWNLOAD_HOST`、`DOWNLOAD_REDIRECT` |
| 超过 512 MiB、展开上限或危险 tar entry | 删除 staging，不改指针 | `DOWNLOAD_TOO_LARGE`、`ARCHIVE_TOO_LARGE`、`UNSAFE_ARCHIVE`、`ARCHIVE_INVALID` |
| hash、资产名、manifest、native addon 不匹配 | 删除候选 release，不改指针 | `CHECKSUM_MISMATCH`、`ASSET_MISMATCH`、`VERSION_MISMATCH`、`ARCHITECTURE_MISMATCH`、`INVALID_MANIFEST` |
| 已有锁或 restart pending | 不并发写 runtime | `UPDATE_IN_PROGRESS` 或 API `409`；同类后台任务可复用，升级与回滚不得互相复用 |
| 指针切换失败 | 清理未切换 staging/release，旧版本继续服务 | `POINTER_SWITCH_FAILED`、`UPDATE_FAILED` |
| 候选迁移失败、退出或 60 秒内未通过 `/healthz` | 确认候选退出且 previous 支持数据库当前契约后切回，预算减为 0；不兼容则保留 failed | `failed` → `rolled_back` |
| 候选收到 `SIGKILL` 后仍未确认退出 | Runner 停止启动后续应用进程，保留 pending 供下次启动诊断 | `failed`，保留错误 |
| 回滚后同一镜像重建，且复用 runtime 卷 | `current` 保持在回滚后的版本，保留最后事务结果 | `healthy` 或 `rolled_back` |
| 无 previous 或预算已耗尽 | 停止重试，保留诊断 | `failed`，Runner 退出，避免循环 |
| SSE 客户端断开或 response 已关闭 | 只清理订阅/定时器，`write`/`end` 不再冒泡 | 不改变后台任务结果；客户端读取 `state.json` 映射的 status |

## 5. Good / Base / Bad Cases

- Good：runtime 有持久卷且标记为持久化；服务下载官方匹配架构资产，流式校验后在
  `staging/<task-id>` 安全解包，写入 pending，再原子切换；Runner 迁移并确认
  `/healthz` 的 `version` 后清 pending、标记 `healthy`，保留 current/previous。
- Base：首次启动 runtime 为空时，Runner 从镜像内置 bootstrap Bundle 初始化；容器
  重建仍从卷恢复更高版本，旧版本只在未受保护时按保留策略清理。
- Bad：把 GitHub URL 交给 UI 任意配置、直接覆盖 current 目录、在容器内调用 Docker
  CLI、把候选进程健康当作原进程已升级，或让旧 K3s 配置的 `enabled=true` 自动继承。

## 6. Tests Required

- 双渠道测试必须覆盖数字排序、非法 tag、开发版筛选、分页、缓存隔离、完整签名身份、
  显式切回、实际渠道展示、容器重建保留用户选择。
- 数据库契约测试覆盖同契约双向、新迁移前进、旧迁移改写拒绝、迁移失败高水位保留、
  不兼容自动回滚拒绝以及已安装版本的阻断原因。
- 发布验证覆盖开发版 prerelease、草稿完整上传后公开、禁止覆盖已发布资产、正式版
  按最高版本推进 GitHub Latest/Docker latest、bootstrap 与 bundle 元数据一致。


- `updateCenterLocalUpdateService.test.ts`：下载上限、HTTPS/allowlist/重定向、checksum、
  tar 路径安全、manifest/架构/Node/native addon、锁、原子指针、重复安装、回滚和
  保留策略；断言失败时 `current` 未改变。
- `scripts/dev/repo-drift-check.ts` 中的 `update-center-route-io` 禁止
  `src/server/routes/api/updateCenter.ts` 直接导入 `fs`、`crypto`、`tar` 或 `undici`。
  `runtime-lock-nonblocking` 禁止 `scripts/runtime/runtime-state-async.mjs` 使用
  `Atomics.wait` 或 `execFileSync`，避免阻塞服务端事件循环。
- `updateCenterRuntimeStateService.test.ts`：JSON 原子写入、state/pending 归一化、
  pointer realpath 边界、损坏状态清理和持久化标记。
- `scripts/runtime/docker-runner.test.ts`：bootstrap、manifest 校验、信号/健康轮询、
  pending reconcile、一次性回滚和危险 releases 链接。通过真实子进程覆盖迁移失败、
  健康失败且忽略 `SIGTERM`、同一 Runner 连续处理两笔失败升级，以及同镜像重启后的
  版本选择与终态保留。
- `build-server-bundle.test.ts`：资产命名、Node 26 manifest、amd64/arm64 目标、无
  `.d.ts`、旧 Helper/K3s 产物及 glibc 服务器归档中随可选依赖安装的 musl addon。
  发布工作流在每种目标架构上调用生产 `validateUpdateCenterBundle()`，
  并单独执行 `better-sqlite3` 查询及 Runner 健康探针。
- API route 测试覆盖 config、invalid/兼容 payload、能力不支持、同类/跨类后台 dedupe、
  202/409、`/healthz` 和 response close 后的 SSE `log/done`。前端测试覆盖 unsupported
  禁用、重复 check single-flight、SSE unmount abort、重载后根据 `restartPending`
  或 `runningTask` 恢复轮询，以及终态和卸载时结束轮询。
- 更新中心界面遵循根目录 `design.md`。渠道使用现有 `ModernSelect`，复用 Settings
  领域样式；尚无任务时显示空状态，不能由 runtime 的 `healthy` 推导出任务已完成。
  `lastError` 同时承载检查及环境诊断，不能作为存在升级任务的依据；真实运行中或
  失败的任务状态优先于 runtime 的 `healthy`。
  浏览器验收必须实际展开控件，分别检查明暗主题、桌面／375px、键盘选择、保存后刷新、
  错误可见性及未改动页面的视觉基准。容器安装／回滚测试不能代替这些 UI 检查。
- 交付门禁包括 `npm run typecheck`、`npm run build`、`npm run repo:drift-check`、
  `npm test`、`npm run docs:build` 和 `git diff --check`。双架构容器冒烟应验证
  非 root UID、原生 SQLite、匿名卷禁用升级及持久卷跨重建恢复。

## 7. Wrong vs Correct

### Wrong

```text
路由读取 targetTag 后直接执行 Helm/Kubectl，或下载 UI 提供的 URL 并覆盖
runtime/current；子进程返回 200 就把更新标记为成功，未保存 pending/previous。
```

### Correct

```text
route -> Zod parser -> background task -> local update service
      -> official Release/HTTPS+checksum -> staging -> manifest/native checks
      -> pending.json -> atomic current/previous switch -> SIGTERM
      -> stable Runner migration + /healthz(version) -> healthy 或一次 rollback
```

路由不拥有下载、重试、解包或持久化；Runner 不调用 Docker API；所有跨重启结论都
从 `state.json`/`pending.json` 和真实指针重新读取。

## CI 实库与发布外围守卫

真实数据库 schema parity、upgrade、runtime bootstrap 涉及数据库重建、DDL 与 introspection，三份 live suite 使用局部 `timeout: 120_000`；不更改普通单测默认预算或降低断言。

标签工作流使用受信任默认分支上的 `workflow_run(CI/completed)`，仅处理原始事件为 pull_request 的运行。不得检出或执行 PR 代码、下载 PR 产物。修改标签前重新核对 open、head SHA 与 base repository ID；无唯一匹配时跳过。公开仓库限制 `pull_request_target` 时不得通过放开仓库安全策略绕过。

## 审查补充契约

- Runner 与应用共享状态文件的完整读改写临界区；原子 rename 不能代替跨进程互斥。IO 读取失败不得当作文件不存在。清理只删除本次调用拥有、且仍未被替换的资源。
- SQLite 顶层异步事务和事务外查询由 db 连接层统一串行，站点写入与导入不得使用互不相知的队列。查询在实际执行时入队；事务内部通过 `AsyncLocalStorage` 识别当前连接上下文，嵌套事务使用 `tx.transaction()` 的 savepoint，不能再次排入顶层队列。事务结束后失效上下文，防止延迟回调继承过期所有权。真实 SQLite 回归必须覆盖并发提交、回滚、外部查询隔离和嵌套 savepoint。
- 备份和恢复必须以数据库、data 与 runtime 为匹配快照。恢复前停止服务与自动重启，不得只恢复数据库或单独清除兼容高水位。终止失败后保留恢复记录，避免重启重复迁移。
- 桌面、服务器 Bundle 和 Docker 必须携带 scripts/runtime 下实际依赖的中性模块；桌面编译通过不足以证明安装包后端可启动。
- Let electron-builder fetch the Electron binary for each target platform and architecture. Electron 42 and later may leave `node_modules/electron/dist` absent after dependency installation.
- The Windows runner's Visual Studio version must be compatible with the locked node-gyp version. Rebuilding native modules with Electron 42 and MSVC requires the upstream header fix from Electron 42.3.0 or later.
- Smoke-test the packaged app on each desktop target before release. The macOS update manifest must identify the version being published and include ZIP entries for both Intel and Apple Silicon.
- 已公开 Release 的资产不可覆盖；重试验证既有资产后继续推广步骤，发布队列保留等待中的 tag。

数据库 floor 副本位于 SQLite 文件同目录或外部数据库 DATA_DIR，按数据库身份 hash 分离；不保存明文连接字符串。运行时与数据目录记录不一致且互不兼容时拒绝启动。仅恢复外部数据库 dump 而丢弃 data/runtime 不属于可验证的恢复路径。
数据库类型沿用应用配置的归一化规则；`postgresql` 和 `postgres` 及对应 URL scheme 必须映射到相同身份，凭据轮换不改变有明确数据库名的连接身份。

运行时保存的数据库配置与管理 API 切库也必须在打开目标连接、执行兼容 DDL 或迁移前验证并记录该目标数据库契约；不能只依赖 Runner 的环境变量。SQLite 路径解析由数据库连接、迁移与兼容记录共用。

凭据和配置快照的条件写入统一使用 `db/textComparison.ts`，MySQL 必须采用二进制文本比较，覆盖大小写与尾部空格变化；普通站点 URL 快照也复用这一约定。并发测试应观察数据库队列实际入队，HTTP handler 到达不能证明数据库操作已重叠。

服务端锁等待与文件 IO 使用异步接口，并与 Runner 的同步锁协议互通。只读状态观察依赖原子文件替换，不创建锁或清理文件；会清理文件或读改写的操作仍必须互斥。同步锁仅接受同步回调。

通知发送结果使用独立数据库 delivery receipt 和进程缓存确认，只重试失败渠道；配置已停用的待重试渠道仍算未完成。发送成功与持久确认之间进程崩溃仍可能重发，不宣称跨系统 exactly-once。
