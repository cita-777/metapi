# CI 聚合门禁与代理黑盒测试

`All required checks pass`（`required`）在 CI 的其他 job 结束后始终运行。
所有结果均为 `success` 或 `skipped` 才通过。失败、取消、未知状态和空输入都会使门禁失败。
按条件跳过的文档构建或镜像发布不会阻塞 PR。`QA Guards`（包含仓库边界检查）和 `E2E Proxy` 任一失败都会阻塞 PR。
新增 job 时同步更新 `.github/workflows/ci.yml` 的 `required.needs`。`scripts/dev/harness.workflow.test.ts` 会检查遗漏。

## CI 路由

排查跳过的检查时，先看 [CI 工作流](https://github.com/cita-777/metapi/blob/main/.github/workflows/ci.yml) 中 `changes` 的输出。它只在 PR 中按路径筛选。一个文件可以命中多条 lane，多个文件取并集。共享输入（例如 `package.json`、`.github/**` 和 `scripts/dev/**`）会命中全部六条 lane。

| lane | 改动示例 | 影响 |
| --- | --- | --- |
| `server` | `src/server/**` | `e2e` 也覆盖这些路径 |
| `web` | `src/web/**` | 运行 `storybook` |
| `desktop` | `src/desktop/**` | 运行 `build-desktop` |
| `db` | `src/server/db/**` | 运行 `schema-mysql` 和 `schema-postgres` |
| `e2e` | `test/**` | 运行 `e2e-proxy` |
| `docs` | `docs/**`、`scripts/docs/**`、`src/brand/**` | 运行 `storybook`，文档构建位置见下文 |

**找不到文档构建时**，先区分 PR 来源。同仓 PR 命中 `web` 或 `docs` 时，`storybook` 一同构建文档和演示并上传 `static-preview`，此时跳过 `docs-build` 属于正常情况。来自 fork 的 PR 不上传预览，仅在命中 `docs` 时由 `docs-build` 构建文档。

- 推送到 `main` 或 `master` 时，若改动仅限于 `docs/**`、`README.md`、`README_CN.md`、`CONTRIBUTING.md`、`SECURITY.md` 和 `CODE_OF_CONDUCT.md`，则不触发 CI。文档站由 `docs-pages.yml` 按自己的路径规则在 `main` 上单独构建。
- 只要推送包含上述范围外的改动，CI 就会运行，所有 lane 均按 `true` 处理。手动触发（`workflow_dispatch`）也会全量运行检查。只有 push 会发布 Docker 镜像。
- PR 使用 `pull-requests: read` 读取文件列表。[固定版本的 paths-filter](https://github.com/dorny/paths-filter/blob/ceb8a2b8f2d89434be7ff52d3de7ec3738c5cc9d/src/main.ts#L225-L244) 同时匹配重命名前后的路径。超过 [API 的 3,000 个文件上限](https://docs.github.com/en/rest/pulls/pulls#list-pull-requests-files) 时跳过过滤，全量检查。
- 未执行过滤步骤或缺少某条输出时，该 lane 默认为 `true`。下游只在对应输出明确为 `false` 时按路径跳过。检测失败会使聚合门禁失败。
- `test-core`、`typecheck`、`qa-guards`、`build-web`、`build-server`、`schema-sqlite` 和 `audit` 不依赖路径判定。例如，只改 `src/server/db/**` 时，除这些常规检查外还会运行两个外部数据库检查和 `e2e-proxy`。

## 合并后切换规则集

1. 维护者先确认新工作流已在目标仓库跑出 `All required checks pass`，并核对其依赖结果。
2. 在 GitHub 仓库的 **Settings → Rules → Rulesets** 中编辑保护目标分支的规则集。
3. 在 **Require status checks to pass** 中添加来自 GitHub Actions 的 `All required checks pass`，移除原先逐项要求的检查，仅保留该项后保存。用新 PR 确认检查生效。

同一规则集如果还保护 `release/*` 等维护分支，要先确认这些分支的 `ci.yml` 也有 `required` job。否则指向这些分支的 PR 永远等不到这项检查。可以把 `main` 拆成单独的规则集，也可以先把门禁移植到维护分支再切换。

## 本地运行

使用项目指定的 Node 版本安装依赖，然后在仓库根目录运行以下命令。

```sh
npm run build:server
npm run build:web
npm run e2e:proxy
```

`home-ok` 会访问首页，因此需要 Web 构建产物。脚本使用随机回环端口、临时 SQLite 数据库、合成令牌和 mock 上游，结束后清理进程与数据目录。
用例失败时命令返回非零，报告仍写入 `tmp/e2e-proxy/report.json`。可用 `npm run e2e:proxy -- --report tmp/other.json` 指定路径。
CI 将报告作为 `e2e-proxy-report` 保留 7 天。构建或服务启动失败时，runner 还未生成报告，请查看 job 日志。
