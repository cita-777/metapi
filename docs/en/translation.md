# Website Language and Documentation Translation {#官网语言与文档翻译}

The website displays English by default. You can switch to Simplified Chinese from the language menu in the navigation. Both languages use the same page structure, π character, and animations. Chinese source documents remain in `docs/`. Before the build, `docs:prepare` generates the Markdown needed for `/zh/` pages and the search index. Generated pages are not committed; existing document links retain their redirects. English documentation is built from `docs/en/` to the root path. When an English translation exists, the English website links to the English page; otherwise, it links to the Chinese original.

## Configure the Translation API {#配置翻译-api}

Open the repository’s [Settings → Secrets and variables → Actions](https://github.com/cita-777/metapi/settings/secrets/actions).

| Location | Name | Value |
| --- | --- | --- |
| Secrets → New repository secret | `DOCS_TRANSLATION_API_KEY` | API key for the translation service |
| Secrets → New repository secret | `DOCS_TRANSLATION_BASE_URL` | Endpoint URL, including `/v1`, for example `https://api.example.com/v1` |
| Variables → New repository variable | `DOCS_TRANSLATION_MODEL` | Model name supported by the service |

The endpoint must support OpenAI Responses WebSocket connections. The script appends `/responses` to `DOCS_TRANSLATION_BASE_URL` to establish the connection. Each segment uses a new connection, and the request fails if it does not complete within 120 seconds. Requests include `originator: metapi_docs_translator` and `User-Agent: metapi-docs-translator/1.0`; if the gateway restricts clients, allow requests using this pair of identifiers.

The key and endpoint are passed to API requests only through the runtime environment; they are not written to code, translation results, PRs, or logs. Repository variables are visible in public Actions logs, so store the endpoint as a Secret too. The model uses a repository variable so it can be adjusted independently. If the configuration is incomplete, the workflow explicitly skips translation and explains what is missing in the run summary.

## Trigger Translation {#触发翻译}

- **Updates to the main branch**: After Chinese documentation or website copy is merged into `main`, the workflow uses content hashes to translate files that have changed.
- **Review before merging**: Add the `translate-docs` label to a PR in the same repository. The translation PR will target that PR’s branch. External forks cannot use the translation key.
- **Manual run**: Under **Actions → Translate Documentation → Run workflow**, select `main`. `changed` processes changes, `missing` fills in missing translations, and `probe_only` tests the API only.

Allow PR creation in the repository’s Actions settings. After translations pass validation and the build, the workflow opens a PR. Maintainers review and merge it.

`all` rechecks all source documents while still protecting manually edited translations. Documents are translated in paragraph-based batches, with at most two segments requested at a time. Code blocks, inline code (including Chinese examples), HTML blocks, frontmatter, and link and image destinations are preserved using placeholders. Link and image titles must be translated and retained. If validation fails, only the affected segment is retried with feedback, up to three requests per segment. If the first request fails at the API, it is retried only once. Existing English UI terms are supplied for interface names in quotation marks in the source, so translations use consistent button labels. Inline code and links within a paragraph may be reordered to match English word order, but their content and counts must remain unchanged. Heading, list-step, paragraph, and table structures must be preserved. Added HTML attributes and HTML in callout titles are rejected. Translatable body text must not contain any Chinese; protected code, HTML blocks, and frontmatter are preserved as-is and may contain Chinese. If the model returns truncated or incomplete content, or changes any of these elements, the script fails and the workflow will not publish a generated PR.

Each run saves translations that have passed validation, along with a hash manifest, as a `docs-translations-<运行编号>` artifact, retained for 7 days. Even if a later document translation fails, you can download previously completed translations from the Actions run page, restore them, and resume incremental translation. The artifact does not contain API configuration or secrets.

English source files retain their original links. At build time, the target language is selected based on which translations actually exist, preventing batch translation order from leaving links permanently pointed to Chinese pages. English headings retain their original Chinese anchors, so links to sections with existing translations open the English page directly.

## Merge and Publish {#合并与发布}

Before publishing, compare `docs/en/` with the Chinese source documents, run the structural checks and `npm run docs:build`, and confirm that the Docs Pages workflow on `main` deployed successfully. The GitHub Pages website and the Metapi admin console are published independently.

## Local Maintenance {#本地维护}

If you modify Chinese source documents while previewing locally, rerun `npm run docs:prepare` to refresh the Chinese pages.

Local commands read environment variables with the same names. Do not save secrets in repository files or shell history.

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

Website copy is located in `docs/.vitepress/theme/locales/zh-CN.json` and `en.json`; keys must match. Interface errors and accessibility labels are also provided by the language resources. Only changed keys are included in JSON translation commits. `translation-state.json` stores hashes of the source and translation, and by default preserves translations that have been manually modified. To explicitly replace them, use `--force`.

After changing the Chinese homepage or architecture diagram title copy, run `node scripts/brand/generate-heading-fonts.mjs` to update the local font subset. Before committing, check desktop and mobile layouts, search, language switching, and document links in both languages.

For an automation example, see [All API Hub’s translation workflow](https://github.com/qixing-jk/all-api-hub/blob/main/.github/workflows/translate-docs.yml). The implementation uses Metapi’s own VitePress and Node.js toolchain.
