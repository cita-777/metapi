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

## Testing and First Translation {#测试与首次翻译}

To run before a PR is merged, a maintainer adds the `translate-docs` label to a PR from the same repository. The workflow uses that PR's branch for translation, creates the `chore/docs-translations-pr-<编号>` branch, and opens a translation PR against the original PR branch. Removing and re-adding the label reruns it; PRs from external forks do not use the repository translation key.

After the workflow is merged into the default branch, go to **Actions → Translate Documentation → Run workflow** and select `main`. Use the PR label for other branches to avoid overwriting the main branch's translation branch:

1. First check `probe_only` to test JSON translation of two short strings without modifying files.
2. After the test succeeds, uncheck it and select `missing` to fill in documents that do not yet have an English version.
3. After that, when Chinese documentation or website copy is merged into `main`, `changed` mode processes changes by content hash.
4. After the generated content passes structural validation and the website build, the bot creates or updates a translation PR on the `chore/docs-translations` branch; review it before merging.

GitHub must allow Actions to create PRs; the corresponding setting is at **Settings → Actions → General → Workflow permissions → Allow GitHub Actions to create and approve pull requests**. The process only creates PRs and does not merge automatically.

`all` rechecks all source documentation but still preserves manually edited translations. Documents are translated in batches by paragraph, with at most two segments requested concurrently; code blocks, inline code (including Chinese examples), HTML blocks, and frontmatter use placeholder markers to preserve the original text, and failed segments are retried at most once. Inline code and links in the same paragraph may be reordered to follow English word order, but their content and count must remain the same. Headings, list steps, paragraphs, and table structure must be preserved; new HTML attributes or HTML in callout titles are rejected; translatable body text must not contain leftover Chinese; protected code, HTML blocks, and frontmatter retain the original text and may contain Chinese. If the model returns truncated or incomplete output or changes this content, the script fails and the workflow does not publish the generated PR.

Each run saves validated translations and the hash manifest as the `docs-translations-<运行编号>` artifact, which is retained for 7 days. Even if later document translation fails, you can download previously completed translations from the Actions run page and resume incremental translation after restoring them; the artifact does not contain API configuration or keys.

English source files retain the original links; during the build, the target language is chosen based on which translations actually exist, so batch translation order does not leave links permanently pointing to Chinese. English headings retain the original Chinese anchors, so section links for existing translations open the English page directly.

## Merging and Publishing {#合并与发布}

If a translation PR targets the website feature branch, merge the translation PR into that branch first, then merge the website feature branch into `main`. If the website feature branch has already been merged into `main`, open a follow-up PR targeting `main` to bring the translations and their hash manifest into the main branch; merging translations only into the old feature branch does not update the live website.

Before publishing, check that `docs/en/` is in sync with the current Chinese source documents, complete structural validation and `npm run docs:build`, then confirm that the Docs Pages workflow on `main` has deployed successfully. The GitHub Pages website and the Metapi admin app on `cita1` are published separately: deploying the website does not update the admin app, and upgrading the admin app does not publish the website documentation.

## Local Maintenance {#本地维护}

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

After Chinese headings change, run `node scripts/brand/generate-heading-fonts.mjs` to update the local font subset. The script reads heading characters from the language resources and does not parse or strip HTML. Verify desktop and mobile layouts, search, language switching, and documentation links in both languages before committing.

For the automation approach, see [All API Hub's translation workflow](https://github.com/qixing-jk/all-api-hub/blob/main/.github/workflows/translate-docs.yml); the implementation keeps Metapi's own VitePress and Node.js toolchain.
