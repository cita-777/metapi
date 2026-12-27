# 发版安全

打 tag 之前要回答两个问题：这次改动有没有触发需要额外验证的风险，以及老用户能不能安全升级上来。`npm run release:preflight` 按上一个 tag 以来的改动路径列出必须做的检查，人负责执行并下结论。操作顺序见 [metapi-release](../../../.agents/skills/metapi-release/SKILL.md)，片段写法见 [changelog.d](../../../changelog.d/README.md)。

## 不能破坏的约定

- 已公开的 tag、Release 资产和迁移 SQL 不改写。有问题就发新版本。
- 预检有 `stop` 时不打 tag。`needs a human` 逐项确认，不能当作通过。
- 预检只读，不创建 tag，不改 GitHub 状态，也不发真实请求。
- 发布说明由片段合成。正式版合成后删除片段；开发版保留，因为同一批片段还要进入之后的正式版。
- 版本号用 `release:prepare` 同步，不用 `npm version`，后者会自己创建提交和 tag。
- `docs/releases/<tag>.md` 是写给用户的说明，GitHub 自动生成的 PR 列表接在后面作附录，不互相替代。
- 镜像的 `latest` 和 GitHub Latest 只指向最高的正式版。Release 已公开但后续推广失败时，先重跑任务，仍失败就在 `main` 修好流程，再手动运行 `Promote release`，不重新构建资产。
- `drizzle/0005_proxy_log_billing_details.sql` 没有登记进 journal，是唯一的已知例外，由启动时的兼容逻辑补齐。不要再新增。

## 按路径触发的检查

下面的表由 [release-preflight.mjs](../../../scripts/release/release-preflight.mjs) 直接读取，是路径和检查的唯一对应关系。每行三列，第一列是反引号里的编号，第三列是反引号里的 glob。`*` 只匹配同一级目录，`**` 匹配任意层级。`@stable` 表示每个正式版都触发。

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

#### `database` 数据库迁移

只用一次性数据库。`db-smoke` 会把连接串打印到输出，不要连接生产库或它的副本。

```bash
DATA_DIR="$(mktemp -d)" npm run smoke:db:sqlite
npm run smoke:db:mysql -- --db-url <一次性 MySQL 连接串>
npm run smoke:db:postgres -- --db-url <一次性 Postgres 连接串>
npm run test:schema:upgrade
DB_PARITY_SQLITE=false DB_PARITY_MYSQL_URL=<一次性 MySQL 连接串> npm run test:schema:upgrade
DB_PARITY_SQLITE=false DB_PARITY_POSTGRES_URL=<一次性 Postgres 连接串> npm run test:schema:upgrade
```

三种方言的冒烟和升级都通过，预检的“迁移登记”和“已发布迁移”也通过，才算通过。候选提交在 `main` 上时，CI 的三个 `Schema Check` 可以作为升级测试的证据。已发布的迁移被改写、删除或重排时必须停下，已安装的实例会因此无法升级或回滚。

#### `update-center` 更新中心

```bash
npx vitest run --root . test/fixtures/mock-release src/server/services/updateCenter src/server/routes/api/updateCenter scripts/runtime
```

命令全部通过后仍记为 `needs a human`，因为有两个已知缺口：

- [mock-release](../../../test/fixtures/mock-release/) 提供了内容被替换、危险条目、缺少校验和、旧包冒充新版本等场景，但还没有接入更新中心的黑盒流程。需要人工核对每个场景是否有服务单测覆盖。
- `checksums.txt` 里同一个文件名出现两个不同哈希时，`parseChecksums()` 取第一条，没有拒绝。

容器层面在 AMD64 和 ARM64 上各验证一次：非 root 用户运行、原生 SQLite 可用、匿名卷禁用升级、持久卷在重建后恢复版本。

#### `desktop` 桌面打包

在 GitHub Actions 对发版分支手动运行 `Release` workflow。不是 tag 的运行只构建和冒烟，不会发布。本地可以先在当前平台运行 `npm run dist:desktop` 和 `node scripts/desktop/smokePackagedBackend.mjs --release-dir release`。

Linux、Windows、macOS ARM64 和 macOS x64 都要构建成功，并通过安装包后端启动冒烟。macOS 的更新清单要包含两种架构的 ZIP。升级 Electron 时留意：新版本安装依赖后不一定有 `node_modules/electron/dist`，让 electron-builder 按目标平台下载；Windows 的 Visual Studio 版本要和锁定的 node-gyp 兼容。

#### `docker` Docker 多架构

候选提交在 `main` 上时，CI 会构建两种架构和清单。维护分支不触发这些任务，用 `手动发布 GHCR 镜像` workflow 以预览标签构建，不要用 `latest`。两种架构的镜像都做一遍上面的容器验证。

#### `auth-boundary` 鉴权边界

```bash
node test/scripts/ci/auth-boundary-guard.mjs --base <上一个 tag>
```

输出 `auth boundary: matches <上一个 tag>` 才是通过。有差异时，逐项确认每一处都来自审查过的改动并有测试。`test/ci/auth-boundary-allow.txt` 里的理由只针对单个 PR，不能代表整个版本。

#### `live-e2e` 本地 Live E2E

正式版打 tag 前，按[本地 Live E2E](../../../docs/engineering/live-e2e.md)准备专用限额账号，在候选提交上运行 `npm run build:server` 和 `npm run e2e:live`。

- 四种协议的状态、内容、流结束、日志、用量和计费都正确，才算通过。
- 配置缺失、上游限流、额度不足或输出额度用尽时没有结论，处理后复测。
- 其他错误先修复，再打 tag。

自测不能代替它，它也不接入 CI，报告只留在本地。

## CI 的信任边界

标签工作流通过 `workflow_run` 在默认分支上运行，不检出 PR 代码，也不下载 PR 产物；改标签前重新核对 PR 仍然打开、head 提交和目标仓库都没变。遇到权限限制时，不能靠放开仓库安全策略绕过。
