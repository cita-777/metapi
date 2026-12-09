# Website Language and Documentation Translation {#官网语言与文档翻译}

The website displays English by default; you can switch to Simplified Chinese from the language menu in the navigation. Both languages use the same page structure, π character, and animations. Chinese source documentation remains in `docs/`, and before the build, `docs:prepare` generates the Markdown needed for `/zh/` pages and the search index; generated pages are not committed, and existing documentation links continue to redirect. English documentation is built from `docs/en/` to the root path. When a translation exists, the English website links to the English page first; when a translation is missing, it links to the original Chinese.

## Configure the Translation API {#配置翻译-api}

Open the repository's [Settings → Secrets and variables → Actions](https://github.com/cita-777/metapi/settings/secrets/actions).

| Location | Name | Content |
| --- | --- | --- |
| Secrets → New repository secret | `DOCS_TRANSLATION_API_KEY` | API key for the translation service |
| Variables → New repository variable | `DOCS_TRANSLATION_BASE_URL` | OpenAI-compatible endpoint URL, including `/v1`, for example `https://api.example.com/v1` |
| Variables → New repository variable | `DOCS_TRANSLATION_MODEL` | Model name supported by the service |

The key is passed to API requests only through the runtime environment; it is never written to code, translation output, PRs, or logs. The endpoint and model use repository variables so they can be adjusted independently. When configuration is incomplete, the workflow explicitly skips translation and states the missing configuration in the run summary.

## Triggering translations {#触发翻译}

- **Updates to the main branch**: When Chinese docs or website copy land on `main`, the workflow uses content hashes to translate changed files.
- **Pre-merge review**: Add the `translate-docs` label to a pull request from the same repository. The translation PR targets that PR’s branch. External forks cannot access the translation key.
- **Manual runs**: Select `main` under **Actions → Translate Documentation → Run workflow**. Use `changed` for changed content, `missing` for missing translations, or `probe_only` to test the API.

Allow Actions to create pull requests in the repository settings. Once validation and the build pass, the workflow opens a PR for maintainers to review and merge.

`all` rechecks all source documentation but still preserves manually edited translations. Documents are translated in batches by paragraph, with at most two segments requested concurrently; code blocks, inline code (including Chinese examples), HTML blocks, and frontmatter use placeholder markers to preserve the original text, and failed segments are retried at most once. Inline code and links in the same paragraph may be reordered to follow English word order, but their content and count must remain the same. Headings, list steps, paragraphs, and table structure must be preserved; new HTML attributes or HTML in callout titles are rejected; translatable body text must not contain leftover Chinese; protected code, HTML blocks, and frontmatter retain the original text and may contain Chinese. If the model returns truncated or incomplete output or changes this content, the script fails and the workflow does not publish the generated PR.

Each run saves validated translations and the hash manifest as the `docs-translations-<运行编号>` artifact, which is retained for 7 days. Even if later document translation fails, you can download previously completed translations from the Actions run page and resume incremental translation after restoring them; the artifact does not contain API configuration or keys.

English source files retain the original links; during the build, the target language is chosen based on which translations actually exist, so batch translation order does not leave links permanently pointing to Chinese. English headings retain the original Chinese anchors, so section links for existing translations open the English page directly.

## Merging and Publishing {#合并与发布}

Before publishing, check `docs/en/` against the Chinese sources, validate the structure, run `npm run docs:build`, and confirm that the Docs Pages workflow on `main` deployed successfully. The GitHub Pages site and the Metapi admin app deploy independently.

## Local Maintenance {#本地维护}

When editing Chinese sources during local preview, rerun `npm run docs:prepare` to refresh the Chinese pages.

The local command reads environment variables with the same names. Do not save keys in repository files or shell history.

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

The website copy is in `docs/.vitepress/theme/locales/zh-CN.json` and `en.json`, and the keys must match; UI error messages and accessibility labels are also provided by the language resources. JSON translation commits only changed keys. `translation-state.json` stores hashes of the source and translated text and preserves manual edits by default when detected; use `--force` when replacement is explicitly required.

After changing Chinese homepage or architecture diagram headings, run `node scripts/brand/generate-heading-fonts.mjs` to update the local font subset. Before submitting, check desktop and mobile layouts, search, language switching, and documentation links in both languages.

For the automation approach, see [All API Hub's translation workflow](https://github.com/qixing-jk/all-api-hub/blob/main/.github/workflows/translate-docs.yml); the implementation keeps Metapi's own VitePress and Node.js toolchain.
