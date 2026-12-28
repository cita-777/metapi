# 官网语言与文档翻译

官网默认显示英文，可通过导航中的语言菜单切换简体中文。两种语言使用同一套页面结构、π 角色与动画。中文源文档继续放在 `docs/`，构建前的 `docs:prepare` 生成 `/zh/` 页面和搜索索引所需的 Markdown，生成页不提交；原有文档链接保留跳转。英文文档从 `docs/en/` 构建到根路径，已有译文时英文官网优先链接英文页面，缺少译文时链接中文原文。

## 配置翻译 API

打开仓库的 [Settings → Secrets and variables → Actions](https://github.com/cita-777/metapi/settings/secrets/actions)。

| 位置 | 名称 | 内容 |
| --- | --- | --- |
| Secrets → New repository secret | `DOCS_TRANSLATION_API_KEY` | 翻译服务的 API Key |
| Secrets → New repository secret | `DOCS_TRANSLATION_BASE_URL` | 接口地址，包含 `/v1`，例如 `https://api.example.com/v1` |
| Variables → New repository variable | `DOCS_TRANSLATION_MODEL` | 服务支持的模型名称 |

接口需要支持 OpenAI Responses 的 WebSocket 连接。脚本用 `DOCS_TRANSLATION_BASE_URL` 加 `/responses` 建立连接，每个分段使用一个新连接，120 秒没有完成即失败。请求带有 `originator: metapi_docs_translator` 和 `User-Agent: metapi-docs-translator/1.0`，网关限制客户端时可按这组标识放行。

Key 和地址只通过运行时环境传入 API 请求，不写入代码、翻译结果、PR 或日志；仓库变量会显示在公开的 Actions 日志里，所以地址也使用 Secret。模型使用仓库变量，便于单独调整。未配置完整时，工作流明确跳过翻译并在运行摘要中说明缺少配置。

## 触发翻译

- **主线更新**：中文文档或官网文案合入 `main` 后，工作流按内容哈希翻译有变化的文件。
- **合并前审阅**：给同仓库 PR 添加 `translate-docs` 标签，译文 PR 会以该 PR 的分支为目标。外部 fork 无法使用翻译密钥。
- **手动运行**：在 **Actions → Translate Documentation → Run workflow** 选择 `main`。`changed` 处理变化，`missing` 补齐缺失译文，`probe_only` 仅测试 API。

在仓库 Actions 设置中允许创建 PR。译文通过校验和构建后由工作流提交 PR，维护者审阅后合并。

`all` 会重新检查全部源文档，但仍保护手工修改的译文。文档按段落分批翻译，最多同时请求两个分段；代码块、行内代码（包括中文示例）、HTML 块、frontmatter 以及链接和图片的目标地址用占位标记保留原文。链接和图片的标题会翻译，不能漏掉。译文校验失败时，只重试出错的分段，并附上校验原因，每段最多请求三次。首次请求遇到接口故障时只重试一次。原文引号里的界面名称会附上英文界面的现有词条，译文据此使用一致的按钮名。同段中的行内代码与链接可按英文语序换序，内容与数量必须一致。标题、列表步骤、段落与表格结构必须保持，新增 HTML 属性或提示块标题中的 HTML 会被拒绝；可翻译正文不能遗留中文；受保护的代码、HTML 块和 frontmatter 保留原文，可能包含中文。模型返回截断、不完整或改变这些内容时，脚本失败，工作流不会发布生成 PR。

每次运行都会把已经通过校验的译文和哈希清单保存为 `docs-translations-<运行编号>` artifact，保留 7 天。即使后续文档翻译失败，也可以从 Actions 运行页下载此前完成的译文，恢复后继续运行增量翻译；artifact 不包含 API 配置或密钥。

英文源文件保留原始链接，构建时按实际存在的译文选择目标语言，避免批量翻译顺序使链接永久停留在中文。英文标题保留中文原始锚点，因此已有译文的章节链接直接打开英文页面。

## 合并与发布

发布前核对 `docs/en/` 与中文源文档，运行结构校验和 `npm run docs:build`，并确认 `main` 上的 Docs Pages 工作流部署成功。GitHub Pages 官网与 Metapi 管理端独立发布。

## 本地维护

本地预览期间修改中文源文档后，重新运行 `npm run docs:prepare` 刷新中文页面。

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

修改中文首页或架构图的标题文案后，运行 `node scripts/brand/generate-heading-fonts.mjs` 更新本地字体子集。提交前检查两种语言的桌面与手机布局、搜索、语言切换和文档链接。

自动化方式参考 [All API Hub 的翻译工作流](https://github.com/qixing-jk/all-api-hub/blob/main/.github/workflows/translate-docs.yml)，实现保持 Metapi 自身的 VitePress 和 Node.js 工具链。
