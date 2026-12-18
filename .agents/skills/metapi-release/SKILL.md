---
name: metapi-release
description: "执行 Metapi 发版前预检、路径触发的安全 gate、正式版本地 Live E2E 与 release:prepare 准备流程；在准备发版、打 release tag 或核对发布安全清单时触发。"
---

# Metapi 发版流程

按 `.trellis/spec/backend/release-upgrade-safety.md` 与 `CONTRIBUTING.md`（`版本与发布维护` 一节）执行发版准备，本 skill 只编排顺序与停机门禁，不重复规范细则。

## 前置确认

- 确认当前 Node.js 主版本与 `.nvmrc` 一致，且工作区干净。
- 明确本次目标版本号（正式版如 `1.4.0`，开发版如 `1.4.1-dev.1`）及发版分支。

## 执行步骤

1. **运行只读预检**：

   ```bash
   npm run release:preflight -- <版本号> [--branch <发版分支>]
   ```

2. **按预检结论判定去留**：
   - 出现 `stop`（命令以 1 退出）：**立即停止**，列出全部阻断项，待修复后重跑 `release:preflight`。
   - 出现 `needs a human`：逐项列出需要维护者人工确认的事项，不得自行忽略或代为放行。

3. **执行路径触发的安全 gate**：
   - 对照 `.trellis/spec/backend/release-upgrade-safety.md` 中的「按路径和发版渠道触发的 gate」表格，按本次发版改动路径逐项运行触发的 gate（`database`、`update-center`、`desktop`、`docker`、`auth-boundary`、`live-e2e`）。

4. **正式版执行本地 Live E2E**：
   - 若本次为正式版（非 `-dev.N` 预发布），按 `docs/engineering/live-e2e.md` 运行本地 `npm run e2e:live`（先以回环自测确认脚本正常，再使用独立小额测试配置运行，报告只存本地临时目录）。

5. **准备发布说明与版本号**：
   - 先预演确认变更范围：

     ```bash
     npm run release:prepare -- <版本号> --dry-run
     ```

   - 确认无误后正式生成 `docs/releases/v<版本号>.md`、移除已合入的 `changelog.d/` 片段并同步 `package.json` 与 `package-lock.json` 版本号：

     ```bash
     npm run release:prepare -- <版本号>
     ```

6. **打 tag 前停下来交由维护者确认**：
   - 汇总 `release:preflight` 结论、已执行的 gate 与结果、生成的 `docs/releases/v<版本号>.md` 路径，以及版本号变更 diff，等待维护者确认下一步。

## 硬性边界

- 本 skill **不得**执行 `git push`、`git tag`、推送 tag 或创建 GitHub Release。所有对外发布动作必须由维护者显式确认后执行。
- 不得跳过 `release:preflight` 的 `stop` 结论，也不得在仓库、提交或发布说明中写入私有部署地址、密钥或真实用户数据。
