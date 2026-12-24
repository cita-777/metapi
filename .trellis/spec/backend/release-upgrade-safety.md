# 发版安全清单

本规范约束 Metapi 打 `vX.Y.Z` 或 `vX.Y.Z-dev.N` tag 之前的准备和检查：
`npm run release:prepare` 合成发布说明并同步版本号，`npm run release:preflight`
输出 pass / stop / needs a human 结论表，并按上一个 tag 以来的改动路径列出必须执行的发版 gate。

## 1. Scope / Trigger

- Trigger：准备发版时；修改 `changelog.d/README.md`、`scripts/release/changelog-fragments.mjs`、
  `release-prepare.mjs`、`release-preflight.mjs`、`validate-release.mjs`、
  `.github/workflows/changelog.yml`、`.github/release.yml`、`release.yml` 的发布说明步骤，或本文件的 gate 表时。
- Scope：changelog 片段格式、发布说明合成、版本号同步、发版前只读检查、按路径触发的 gate。
- Non-scope：打 tag、推送和发布由维护者与 `release.yml` 完成；preflight 不创建 tag，不 fetch，
  不改 GitHub 状态，远端只用 `git ls-remote` 和 `gh run list` 做只读查询。更新中心和数据库兼容的
  运行时契约见 [`update-center-local-upgrade.md`](./update-center-local-upgrade.md)。
- Owner：`validate-release.mjs` 是版本号契约的唯一入口；`changelog-fragments.mjs` 是片段格式的
  唯一实现；本文件第 3 节的 gate 表是“改动路径 → gate”映射的唯一来源，preflight 运行时读取它。

## 2. Signatures

```text
npm run release:prepare -- <版本号> [--dry-run]
npm run release:preflight -- <版本号> [--branch <发版分支，默认 main>]
npm run changelog:check -- [片段路径...]
node scripts/release/changelog-fragments.mjs compose
node scripts/release/changelog-fragments.mjs pr --base <rev> [--head <rev>] [--branch <分支名>]
```

```ts
resolveReleaseTarget(input): { version, tag, channel, prerelease }       // validate-release.mjs
parseFragment(text): { sections, errors }                                 // changelog-fragments.mjs
planRelease({ input, fragments, packageJsonText, packageLockText, exists }) // release-prepare.mjs
parseReleaseGates(markdown): { id, name, globs }[]                         // release-preflight.mjs
runPreflight({ input, root, branch, run }): { rows, exitCode }               // release-preflight.mjs
```

版本号接受 `X.Y.Z` 和 `X.Y.Z-dev.N`，可带前缀 `v`，主版本必须有对应的管理端（当前为 1 和 2）。
preflight 退出码：没有 stop 为 `0`，有 stop 为 `1`，用法错误为 `2`。needs a human 不改变退出码。

## 3. Contracts

### 发版流程

1. 在发版分支运行 `release:prepare`，检查生成的 `docs/releases/v<版本>.md`，需要时在最前面补充亮点和升级说明。
2. 提交 prepare 的全部改动并合入 `main`（维护线合入对应分支）。这个 PR 不新增片段，打 `no-changelog` 标签。
3. 在合入后的分支上运行 `release:preflight`。有 stop 时不打 tag；needs a human 逐项人工确认，
   被触发的 gate 按下文命令执行并记录结论。
4. 打 tag 并推送。`release.yml` 创建草稿时，如果 tag 对应的 `docs/releases/<tag>.md` 存在，就用
   `--notes-file` 传入并保留 `--generate-notes`：GitHub 把说明文件放在前面，自动生成的 PR 列表作为附录接在后面。
   文件不存在时保持只用 `--generate-notes`。附录按 `.github/release.yml` 分类：`no-changelog` 的 PR 不列出，
   带 `dependencies` 标签的 Dependabot PR 归入“依赖更新”。
5. Release 公开后，`release.yml` 调用 `promote-release.yml` 合并多架构镜像标签，最后才更新 Docker `latest` 和
   GitHub Latest。Release 已公开但后续步骤失败时，先重跑失败的任务；重跑仍失败且需要修改流程时，修复合入
   `main` 后在 `main` 上手动运行 `Promote release` 并填写该 tag。它可以重复运行，不重新构建镜像，也不改动
   已公开的资产。

### changelog 片段

- 文件放在 `changelog.d/`，文件名为分支名、斜杠换成横杠，例如 `fix/foo` 对应 `fix-foo.md`。
- 只允许 `### 新增`、`### 变更`、`### 修复` 三个小节；条目以顶格的 `- ` 开头，用中文写面向用户的描述，
  续行缩进至少两个空格，不支持嵌套和编号列表。
- 条目中的 HTML 标签和 `{{` 必须放进反引号：GitHub 会吞掉未知标签，文档站会把 `{{` 当成 Vue 模板。
- `.github/workflows/changelog.yml` 要求 PR 新增或修改至少一个片段并通过校验；带 `no-changelog` 标签或
  作者为 `dependabot[bot]` 时 job 跳过。片段名与分支不一致只给 warning。

### `release:prepare`

- 先完成全部检查再写盘：目标版本合法且高于当前 `package.json` 版本；说明文件尚不存在；至少有一个片段；
  所有片段通过校验；`package.json` 和 `package-lock.json` 是 npm 默认的两空格 JSON 格式。任一失败时不改动任何文件。
- 正式版：合成全部片段，删除已合成的片段，保留 `changelog.d/README.md`。
- 开发版：合成全部片段但不删除，同一批片段还要进入之后的正式版说明；因此开发版说明是自上一个正式版以来的累计内容。
- 版本号只改 `package.json` 的 `version`，以及 lockfile 的 `version` 和 `packages[""].version`，不重新解析依赖，
  也不调用会创建提交和 tag 的 `npm version`。

### 按路径和发版渠道触发的 gate

preflight 用上一个 tag 到 HEAD 的改动路径匹配下表的 glob：`*` 只匹配同一级目录内的字符，`**` 匹配任意多级目录，
区分大小写，也匹配以点开头的文件（例如 `docker/.env.example`）。
上一个 tag 取已合入 HEAD、版本低于目标的最高 tag；正式版只看正式版 tag。只改了根版本号的
`package.json`、`package-lock.json` 不算改动，避免每次发版都触发依赖相关的 gate。
表格是机器可读的：每行三列，第一列是反引号包住的 gate id，第三列写反引号包住的 glob。
`live-e2e` 的第三列固定为 `@stable`，仅正式版触发，与变更路径和是否找到上一个 tag 无关。

<!-- release-gates:begin -->
| Gate | 名称 | 触发路径 |
| --- | --- | --- |
| `database` | 数据库迁移 | `drizzle/**` `drizzle.config.ts` `src/server/db/**` `scripts/dev/db-smoke.ts` `scripts/dev/generate-schema-contract.ts` `scripts/dev/generate-upgrade-fixture.ts` `scripts/dev/copy-runtime-db-generated.ts` |
| `update-center` | 更新中心 | `src/server/services/updateCenter*` `src/server/routes/api/updateCenter*` `src/server/shared/updateCenterReminder.ts` `src/shared/updateCenterReminder*` `src/web/pages/settings/UpdateCenterSection*` `src/web/pages/helpers/updateCenterPresentation*` `src/web/v2g/src/pages/operations/UpdateCenterPanel*` `scripts/runtime/**` `scripts/release/build-server-bundle.mjs` `scripts/release/release-metadata.mjs` `test/fixtures/mock-release/**` `docker/Dockerfile` `docker/docker-compose*.yml` `.nvmrc` |
| `desktop` | 桌面打包 | `src/desktop/**` `scripts/desktop/**` `electron-builder.yml` `build/**` `tsconfig.desktop.json` `scripts/runtime/**` `package.json` `package-lock.json` `.github/workflows/release.yml` |
| `docker` | Docker 多架构 | `docker/**` `.dockerignore` `.nvmrc` `scripts/runtime/**` `scripts/release/build-server-bundle.mjs` `package.json` `package-lock.json` `.github/workflows/release.yml` `.github/workflows/promote-release.yml` `.github/workflows/publish-ghcr.yml` |
| `auth-boundary` | 鉴权边界 | `src/server/middleware/**` `src/server/desktop.ts` `src/server/config.ts` `test/ci/auth-boundary-allow.txt` `test/scripts/ci/auth-boundary-guard.mjs` |
| `live-e2e` | 本地 Live E2E | `@stable` |
<!-- release-gates:end -->

gate 被触发时 preflight 记为 needs a human；维护者按下文执行后，结论同样分 pass / stop / needs a human。

#### `database` 数据库迁移

只用一次性数据库，不连接生产库或真实数据库副本；`db-smoke` 会把连接串打印到输出。

```bash
DATA_DIR="$(mktemp -d)" npm run smoke:db:sqlite
npm run smoke:db:mysql -- --db-url <一次性 MySQL 连接串>
npm run smoke:db:postgres -- --db-url <一次性 Postgres 连接串>
npm run test:schema:upgrade
DB_PARITY_SQLITE=false DB_PARITY_MYSQL_URL=<一次性 MySQL 连接串> npm run test:schema:upgrade
DB_PARITY_SQLITE=false DB_PARITY_POSTGRES_URL=<一次性 Postgres 连接串> npm run test:schema:upgrade
```

- pass：三次 smoke 都输出 `[db-smoke] success`，三种方言的 `test:schema:upgrade` 通过，preflight 的
  “迁移登记”“已发布迁移”两项为 pass。HEAD 在 `main` 上时，CI push 运行的 `Schema Check (SQLite)`、
  `Schema Check (MySQL)`、`Schema Check (Postgres)` 已跑过 parity 和 upgrade（MySQL、Postgres 另跑 runtime bootstrap），
  preflight 的 CI 项为 pass 可以作为 `test:schema:upgrade` 的证据。
- stop：任一命令失败；已发布的迁移被改写、删除或重排。`release-metadata.mjs` 记录每笔迁移的 SQL
  哈希，更新中心要求旧序列是新序列的精确前缀，改写旧迁移会让已安装的实例无法升级或回滚。

#### `update-center` 更新中心

```bash
npx vitest run --root . test/fixtures/mock-release src/server/services/updateCenter src/server/routes/api/updateCenter scripts/runtime
```

- pass：命令全部通过，并且 mock-release 的 7 个场景都得到下表的结果。

| 场景 | fixture 提供的内容 | 更新中心应得到的结果 |
| --- | --- | --- |
| `normal` | 校验和与内容一致的正常包 | 通过校验 |
| `swapped` | 包内容与 `checksums.txt` 不符 | `CHECKSUM_MISMATCH`，`current` 不变 |
| `tar-parent` | 含父目录跳转的条目 | `UNSAFE_ARCHIVE` |
| `tar-symlink` | 含符号链接条目 | `UNSAFE_ARCHIVE` |
| `checksum-missing` | `checksums.txt` 缺少这个包 | `CHECKSUM_MISSING` |
| `checksum-duplicate` | 同一文件名有两个不同哈希 | 拒绝安装（当前未实现，见下） |
| `older-as-newer` | 旧版本包以更高版本号发布 | `VERSION_MISMATCH` |

- 现状：`test/fixtures/mock-release/mock-release-server.mjs` 只跑自身单测，还没有接入更新中心的黑盒流程；
  生产代码只接受 GitHub 的 HTTPS 下载地址，不能直接指向本地 fixture。`updateCenterLocalUpdateService.ts`
  的 `parseChecksums()` 取第一条匹配行，`checksum-duplicate` 没有拒绝逻辑。补齐黑盒测试之前，
  这个 gate 被触发时只能记为 needs a human，由维护者逐项核对上表与服务单测的覆盖。
- 容器层面按 `update-center-local-upgrade.md` 第 6 节做双架构冒烟。

#### `desktop` 桌面打包

在 GitHub Actions 对发版分支手动运行 `Release` workflow（`workflow_dispatch`）。非 tag 运行只构建和冒烟：
`publish-release`、`publish-docker-arch` 和 `publish-docker` 都要求 `refs/tags/`，不会创建 Release 或推送镜像。
本地可以先在当前平台运行 `npm run dist:desktop` 和
`node scripts/desktop/smokePackagedBackend.mjs --release-dir release`。

- pass：`Build Desktop Package` 的 linux、windows、mac-arm64、mac-x64 都成功，包括
  `Smoke test packaged backend startup`，两个 macOS 包通过 `Verify packaged macOS architecture`，
  `Prepare Desktop Release Assets` 成功。
- stop：任一平台打包或冒烟失败。

#### `docker` Docker 多架构

- HEAD 在 `main` 上时，CI push 运行包含 `Publish Docker Image (amd64)`、`Publish Docker Image (arm64)`
  和 `Publish Docker Manifest`；CI 为 pass 即两种架构都构建成功。
- 维护分支不会触发 CI push，用 `手动发布 GHCR 镜像` workflow 以预览标签构建两种架构；不要使用 `latest`。
- 两种架构的镜像都按 `update-center-local-upgrade.md` 第 6 节做容器冒烟：非 root UID、原生 SQLite、
  匿名卷禁用升级、持久卷跨重建恢复。
- pass：两种架构构建成功且冒烟通过。stop：任一架构失败。

#### `auth-boundary` 鉴权边界

```bash
node test/scripts/ci/auth-boundary-guard.mjs --base <上一个 tag>
```

- pass：输出 `auth boundary: matches <上一个 tag>`。
- needs a human：输出差异。`test/ci/auth-boundary-allow.txt` 有理由时 guard 也返回 0，但理由只针对单个 PR，
  不能代表整个版本；维护者逐项确认每处差异都来自已审查的 PR 并有测试覆盖，再记为 pass。
- stop：差异无法对应到已审查的改动。

#### `live-e2e` 本地 Live E2E

正式版打 tag 前，按[本地 Live E2E](../../../docs/engineering/live-e2e.md)准备专用限额账号，
在候选提交上运行 `npm run build:server` 和 `npm run e2e:live`。preflight 仅提示 needs a human，
不执行请求、不读取凭据或报告。不得用自测代替、接入 CI 或上传报告。

- pass：四种协议共五次请求的状态、内容、流结束、代理日志、用量及计费均通过。
- needs a human：配置缺失或不合法、上游额度不足或限流（含限流后的渠道冷却）、输出 token 用尽且没有正文
  （Responses 因此返回 `incomplete` 时，带部分正文也算）。这不算通过，处理后复测到 pass 才打 tag，并在本地记录结论。
- stop：其他错误、流未结束或日志、用量、计费检查失败。修复前不打 tag。

## 4. Validation & Error Matrix

| 检查项 | pass | stop | needs a human |
| --- | --- | --- | --- |
| 版本号 | 合法，主版本有管理端 | 格式错误或没有管理端；后续检查不再执行 | — |
| 版本号同步 | `package.json` 与 lockfile 两处根版本都等于目标版本 | 任一不等或文件缺失 | — |
| 工作树 | `git status --porcelain` 为空 | 有未提交改动或未跟踪文件 | — |
| 本地 tag | 不存在 | 已存在 | — |
| 远端 tag | `git ls-remote --tags origin` 没有该 tag | 已存在 | 无法访问 origin |
| 分支同步 | HEAD、本地分支与 `git ls-remote --heads origin` 查到的分支指向同一提交 | 任一不同，或 origin 没有该分支；本地有远端提交时给出领先、落后的提交数，没有时提示先 `git fetch` | 无法访问 origin |
| CI | HEAD 最近一次 `CI` push 运行成功 | 结论为 `failure`、`timed_out` 或 `startup_failure` | `gh` 不可用、没有 push 运行记录、仍在运行，或结论为 `cancelled` 等 |
| 其他 push workflow | 各 workflow 最近一次 push 运行成功或跳过 | — | 有未成功或未结束的运行 |
| 迁移登记 | journal 与 `drizzle/*.sql` 一一对应，`idx` 从 0 连续 | 缺文件、未登记、重复或序号错误 | — |
| 上一个 tag | 找到基线 tag，列出改动文件数 | — | 找不到，gate 全部按触发处理 |
| 已发布迁移 | 上一个 tag 的迁移序列是当前序列的前缀，旧 SQL 未改动 | 改写、删除或重排 | 找不到上一个 tag |
| 发布说明 | 说明文件存在；正式版没有剩余片段（开发版保留片段属正常） | 既没有说明文件也没有片段 | 正式版说明已生成但仍有剩余片段，或片段还没合成 |
| gate 表 | — | 本文件的 gate 表无法解析 | — |
| 路径 gate | 没有命中的改动文件 | — | 有命中，或找不到上一个 tag |
| 本地 Live E2E | — | — | 正式版始终提示手动运行，开发版跳过 |

任一检查自身出错（例如读不到文件、git 命令失败）时记为 stop，并写明出错原因。

`drizzle/0005_proxy_log_billing_details.sql` 从未登记进 journal，列为已知例外：它的列由
`src/server/db/index.ts` 的兼容逻辑补齐，`src/server/db/schemaContract.ts` 生成契约时仍会读取它。不要再新增例外。

## 5. Good / Base / Bad Cases

- Good：正式版发布前所有用户可见 PR 都带片段；prepare 生成说明并删除片段，合入 `main` 后 preflight
  没有 stop，被触发的 gate 逐项执行并写下结论，再打 tag。
- Base：只触发本地 Live E2E 的正式补丁版本；或本机没有 `gh`，CI 项为 needs a human，维护者在 Actions
  页面确认 HEAD 的 CI 后继续。
- Bad：preflight 有 stop 仍然打 tag；在未合入的分支上打 tag；为了让检查通过而修改已发布的迁移；
  开发版删除片段，导致之后的正式版说明缺少这些条目。

## 6. Tests Required

- `scripts/release/changelog-fragments.test.ts`：三个小节、续行、CRLF、BOM、未知标题、重复小节、嵌套列表、
  非中文条目、HTML 和 `{{`、文件名规则、合成顺序、PR 规则，以及 CLI 只校验指定文件。
- `scripts/release/release-prepare.test.ts`：只改根版本字段、拒绝非 npm 格式、开发版保留片段、
  目标版本不高于当前版本、说明文件已存在，以及校验失败时不写任何文件。
- `scripts/release/release-preflight.test.ts`：每个检查项的三档结论（git 和 `gh` 以参数注入）、
  上一个 tag 的选择、只改版本号的 lockfile 不触发 gate；解析本文件的 gate 表，确认每个 glob 至少
  匹配一个已跟踪文件，鉴权 gate 覆盖 `auth-boundary-guard.mjs` 的 `BOUNDARY_FILES`。
- `scripts/release/validate-release.test.ts`：`resolveReleaseTarget()` 的合法与非法输入。
- `scripts/release/promote-release.workflow.test.ts`：正式发布与手动补发共用同一流程、只接受已公开的 tag、
  合并两个仓库的双架构标签，以及只有最高正式版更新 latest。
- `scripts/release/release-notes.workflow.test.ts`：`changelog.yml` 的触发、权限和跳过条件，
  `release.yml` 的说明文件分支，`.github/release.yml` 的排除与分类。

## 7. Wrong vs Correct

### Wrong

```text
在 preflight 脚本里另写一份路径表；用 --notes-file 替换 --generate-notes；
用 npm version 同步版本号（会运行生命周期脚本并创建提交和 tag）；开发版发布时删除片段。
```

### Correct

```text
changelog.d/*.md --release:prepare--> docs/releases/v<版本>.md + 版本号同步
  --合入 main--> release:preflight（读取本文件 gate 表）--> 无 stop 且 gate 已确认 --> 打 tag
  --> release.yml：--notes-file docs/releases/<tag>.md --generate-notes
```
