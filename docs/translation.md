# 官网语言与文档翻译

官网默认显示英文，可通过导航中的语言菜单切换简体中文。两种语言使用同一套页面结构、π 角色与动画。中文源文档继续放在 `docs/`，构建前的 `docs:prepare` 生成 `/zh/` 页面和搜索索引所需的 Markdown，生成页不提交；原有文档链接保留跳转。英文文档从 `docs/en/` 构建到根路径，已有译文时英文官网优先链接英文页面，缺少译文时链接中文原文。

## 配置翻译 API

打开仓库的 [Settings → Secrets and variables → Actions](https://github.com/cita-777/metapi/settings/secrets/actions)。

| 位置 | 名称 | 内容 |
| --- | --- | --- |
| Secrets → New repository secret | `DOCS_TRANSLATION_API_KEY` | 翻译服务的 API Key |
| Variables → New repository variable | `DOCS_TRANSLATION_BASE_URL` | OpenAI 兼容接口地址，包含 `/v1`，例如 `https://api.example.com/v1` |
| Variables → New repository variable | `DOCS_TRANSLATION_MODEL` | 服务支持的模型名称 |

Key 只通过运行时环境传入 API 请求，不写入代码、翻译结果、PR 或日志。地址和模型使用仓库变量，便于单独调整。未配置完整时，工作流明确跳过翻译并在运行摘要中说明缺少配置。

## 测试与首次翻译

需要在 PR 合并前运行时，由维护者给同仓库 PR 添加 `translate-docs` 标签。工作流使用该 PR 的分支翻译，生成 `chore/docs-translations-pr-<编号>` 分支，并向原 PR 分支创建译文 PR。移除再添加标签可重新运行；外部 fork 的 PR 不使用仓库翻译密钥。

工作流合并到默认分支后，在 **Actions → Translate Documentation → Run workflow** 中选择 `main` 操作。其他分支使用 PR 标签触发，避免覆盖主线的译文分支：

1. 先勾选 `probe_only`，测试两条短文案的 JSON 翻译，不修改文件。
2. 测试成功后取消勾选，选择 `missing` 补齐尚无英文版的文档。
3. 后续中文文档或官网文案合入 `main` 时，`changed` 模式按内容哈希处理变化。
4. 生成内容通过结构校验与官网构建后，机器人创建或更新 `chore/docs-translations` 分支上的翻译 PR，审阅后再合并。

GitHub 需要允许 Actions 创建 PR；对应开关位于 **Settings → Actions → General → Workflow permissions → Allow GitHub Actions to create and approve pull requests**。流程只创建 PR，不执行自动合并。

`all` 会重新检查全部源文档，但仍保护手工修改的译文。文档按段落分批翻译，最多同时请求两个分段；代码块、行内代码（包括中文示例）、HTML 块和 frontmatter 使用占位标记保留原文，失败的分段最多重试一次。同段中的行内代码与链接可按英文语序换序，内容与数量必须一致。标题、列表步骤、段落与表格结构必须保持，新增 HTML 属性或提示块标题中的 HTML 会被拒绝；可翻译正文不能遗留中文；受保护的代码、HTML 块和 frontmatter 保留原文，可能包含中文。模型返回截断、不完整或改变这些内容时，脚本失败，工作流不会发布生成 PR。

每次运行都会把已经通过校验的译文和哈希清单保存为 `docs-translations-<运行编号>` artifact，保留 7 天。即使后续文档翻译失败，也可以从 Actions 运行页下载此前完成的译文，恢复后继续运行增量翻译；artifact 不包含 API 配置或密钥。

英文源文件保留原始链接，构建时按实际存在的译文选择目标语言，避免批量翻译顺序使链接永久停留在中文。英文标题保留中文原始锚点，因此已有译文的章节链接直接打开英文页面。

## 合并与发布

译文 PR 的目标若是官网功能分支，必须先把译文 PR 合入该分支，再把官网功能分支合入 `main`。如果官网功能分支已经合入 `main`，需要补一个以 `main` 为目标的 PR，将译文及对应的哈希清单合入主线；仅把译文合入旧功能分支不会更新线上官网。

发布前核对 `docs/en/` 与当前中文源文档是否同步，完成结构校验和 `npm run docs:build` 后，确认 `main` 上的 Docs Pages 工作流部署成功。GitHub Pages 官网与 `cita1` 上的 Metapi 管理端分别发布：官网部署不会更新管理端，管理端升级也不会发布官网文档。

## 本地维护

本地命令读取同名环境变量。不要把密钥保存到仓库文件或 shell 历史中。

```bash
# 只列出待处理文件，不调用 API
npm run docs:translate -- --dry-run

# 连通性与 JSON 结构测试
npm run docs:translate -- --probe

# 只翻译一份源文档
npm run docs:translate -- --file docs/getting-started.md

# 补齐缺失译文
npm run docs:translate -- --mode missing

# 人工审阅现有英文文案后，记录为当前基线
npm run docs:translate -- --record-existing --file docs/.vitepress/theme/locales/zh-CN.json
```

官网文案位于 `docs/.vitepress/theme/locales/zh-CN.json` 与 `en.json`，键必须一致；界面错误和无障碍标签也由语言资源提供。JSON 翻译只提交变化的键。`translation-state.json` 保存源文与译文的哈希，检测到手工修改时默认保留；明确需要替换时可使用 `--force`。

中文标题变化后运行 `node scripts/brand/generate-heading-fonts.mjs`，更新本地字体子集。该脚本从语言资源读取标题字符，不解析或剥离 HTML。验证两种语言的桌面与手机布局、搜索、语言切换和文档链接后再提交。

自动化方式参考 [All API Hub 的翻译工作流](https://github.com/qixing-jk/all-api-hub/blob/main/.github/workflows/translate-docs.yml)，实现保持 Metapi 自身的 VitePress 和 Node.js 工具链。
