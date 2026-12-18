# CI 聚合门禁与代理黑盒测试

`All required checks pass`（`required`）在 CI 的其他 job 结束后始终运行。
所有结果均为 `success` 或 `skipped` 才通过。失败、取消、未知状态和空输入都会使门禁失败。
因此按条件跳过的文档构建或镜像发布不会阻塞 PR，`Repo Drift Check`、`QA Guards` 和 `E2E Proxy` 的失败都会阻塞。
新增 job 时同步更新 `.github/workflows/ci.yml` 的 `required.needs`；`scripts/dev/harness.workflow.test.ts` 会检查遗漏。

## 合并后切换规则集

1. 维护者先确认新工作流已在目标仓库跑出 `All required checks pass`，并核对其依赖结果。
2. 在 GitHub 仓库的 **Settings → Rules → Rulesets** 中编辑保护目标分支的规则集。
3. 在 **Require status checks to pass** 中添加来自 GitHub Actions 的 `All required checks pass`，移除原先逐项要求的检查，仅保留该项后保存。用新 PR 确认检查生效。

同一规则集如果还保护 `release/*` 等维护分支，要先确认这些分支的 `ci.yml` 也有 `required` job。否则指向这些分支的 PR 永远等不到这项检查。可以把 `main` 拆成单独的规则集，也可以先把门禁移植到维护分支再切换。

## 本地运行

在仓库根目录使用项目指定的 Node 版本，安装依赖后执行：

```sh
npm run build:server
npm run build:web
npm run e2e:proxy
```

`home-ok` 会访问首页，因此需要 Web 构建产物。脚本使用随机回环端口、临时 SQLite 数据库、合成令牌和 mock 上游，结束后清理进程与数据目录。
用例失败时命令返回非零，报告仍写入 `tmp/e2e-proxy/report.json`；可用 `npm run e2e:proxy -- --report tmp/other.json` 指定路径。
CI 将报告作为 `e2e-proxy-report` 保留 7 天。构建或服务启动失败时，runner 还未生成报告，请查看 job 日志。
