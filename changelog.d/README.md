# changelog 片段

每个带用户可见改动的 PR 在这个目录新增一个片段。发版时 `npm run release:prepare` 把全部片段合成为
`docs/releases/v<版本>.md`，GitHub Release 草稿以它开头，自动生成的 PR 列表接在后面作为附录。

## 文件名

用分支名，斜杠换成横杠：分支 `fix/model-list-refresh` 对应 `changelog.d/fix-model-list-refresh.md`。
文件名只能包含字母、数字、`.`、`_`、`-`，扩展名为 `.md`，不要建子目录。

## 格式

```markdown
### 修复

- 修复切换站点后模型列表没有刷新的问题
  需要手动刷新页面的旧行为不再出现
```

- 只允许 `### 新增`、`### 变更`、`### 修复` 三个小节，每个小节至少一条，同一个小节只写一次。
- 每条以顶格的 `- ` 开头，用中文写面向用户的描述：改了什么、影响谁，不写实现细节。
- 一条写不下时，续行缩进至少两个空格。不支持嵌套列表和编号列表。
- HTML 标签和 `{{` 要放进反引号，例如 `` `<model>` ``。GitHub 会吞掉未知标签，文档站会把 `{{` 当成模板。
  链接用 `<https://…>` 或 `[文字](https://…)`。

## 什么时候可以不写

只改 CI、测试、内部重构或文档的 PR 对用户不可见，可以不写片段，由维护者给 PR 打 `no-changelog` 标签。
运行 `release:prepare` 的发版 PR 不新增片段，也打这个标签。Dependabot 的 PR 自动豁免。

## 检查

`.github/workflows/changelog.yml` 在 PR 上检查：PR 必须新增或修改至少一个片段，并且格式正确。
片段文件名与分支不一致时只给提示。本地可以先运行：

```bash
npm run changelog:check -- changelog.d/fix-model-list-refresh.md
```

不带参数时检查目录下的全部片段。

## 发版

`npm run release:prepare -- <版本号>` 合成发布说明并同步 `package.json`、`package-lock.json` 的版本号。
正式版会删除已合成的片段；开发版（`X.Y.Z-dev.N`）保留片段，留给之后的正式版一起合成。
完整流程和发版前检查见 `.trellis/spec/backend/release-upgrade-safety.md`。
