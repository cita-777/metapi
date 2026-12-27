---
name: metapi-release
description: "准备 Metapi 发版：合成发布说明、同步版本、运行预检和按路径触发的检查，打 tag 前停下来确认。在准备发版、打 release tag 或核对发布安全清单时使用。"
---

# Metapi 发版流程

每项检查怎么做、怎样算通过，见[发版安全](../../../.trellis/spec/backend/release-upgrade-safety.md)；版本和渠道规则见 [CONTRIBUTING.md](../../../CONTRIBUTING.md#版本与发布维护)。这里只写顺序和停下来的位置。

开始前确认 Node.js 主版本和 `.nvmrc` 一致、工作区干净，并明确目标版本（正式版如 `1.4.0`，开发版如 `1.4.1-dev.1`）和发版分支。

1. **合成说明，同步版本。** `changelog.d/` 有片段时先预演，确认范围后再正式运行：

   ```bash
   npm run release:prepare -- <版本号> --dry-run
   npm run release:prepare -- <版本号>
   ```

   它生成 `docs/releases/v<版本号>.md`，并同步 `package.json` 和 `package-lock.json`。正式版会删除已合成的片段，开发版保留。没有片段时，手写同名说明，再手动同步这两个文件的版本。

2. **合入发版分支。** 把这次改动交给维护者审查和合入。预检只接受已经和 `origin` 一致的候选提交，在此之前运行一定会停下。

3. **在候选提交上运行预检。**

   ```bash
   npm run release:preflight -- <版本号> [--branch <发版分支>]
   ```

   出现 `stop` 就停止，列出原因，修复并合入后重新运行。`needs a human` 逐项列给维护者，不能自行放行。

4. **执行被触发的检查。** 预检会列出这次改动触发了哪些。正式版还要按 [Live E2E 说明](../../../docs/engineering/live-e2e.md)运行 `npm run e2e:live`：先用回环自测确认脚本正常，再使用专用限额账号，报告只留在本机。

5. **停下来等维护者确认。** 汇总预检结论、每项检查的结果、没有验证的部分，以及发布说明的路径。

## 边界

- 不执行 `git push`、`git tag`，也不创建 GitHub Release。对外的发布动作由维护者确认后执行。
- 候选提交变了，预检和受影响的检查都要重做。
- 仓库、提交和发布说明里不写部署地址、密钥或真实用户数据。
