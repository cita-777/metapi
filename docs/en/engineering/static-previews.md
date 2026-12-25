# Static PR Previews for the Docs, Storybook, and v2g Demo Site {#文档、storybook-与-v2g-演示站的-pr-静态预览}

Once CI passes for a PR from the same repository, the bot maintains a single comment in the PR conversation with three preview links and the head SHA. Each site has its own `workers.dev` root path. VitePress continues to use `/` as its base, and `docs-pages.yml` continues to publish the production site to GitHub Pages.

## Initial Setup {#首次启用}

1. Create a GitHub environment named `preview`. Restrict [Deployment branches and tags](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments#deployment-branches-and-tags) to the default branch `main`. Do not allow PR merge refs, other branches, or tags with the same name as the default branch. Otherwise, a PR from the same repository could modify the workflow to request access to this environment.
2. Store `CLOUDFLARE_API_TOKEN` (with Workers Scripts Write permission for the target account) and `CLOUDFLARE_ACCOUNT_ID` only in this environment. Keep them out of repository-level secrets, configuration files, examples, and logs.
3. Make sure the Workers subdomain is enabled for the account. Before first use, a maintainer must create three dedicated Workers, `metapi-docs-preview`, `metapi-storybook-preview`, and `metapi-demo-preview`, in a trusted environment using **a static placeholder page with no sensitive content**. Enable workers.dev and Version URLs for each Worker. Do not reuse Workers that serve existing applications or add bindings, routes, custom domains, or Worker secrets.
4. Once the workflow has been merged into the default branch, trigger CI for a PR from the same repository. Check the SHA and all three root paths in the comment. Subsequent pushes to the same PR should update the existing aliases and comment in place.

Initialization is required because the pinned version of Wrangler, 4.173.1, [checks whether a script already exists in the default environment](https://github.com/cloudflare/workers-sdk/blob/8ec5f3dd6ed1492198b961ce5ebe51b269fecb86/packages/deploy-helpers/src/deploy/helpers/validate-worker-props.ts#L251) and [refuses to upload a version if it does not](https://github.com/cloudflare/workers-sdk/blob/8ec5f3dd6ed1492198b961ce5ebe51b269fecb86/packages/deploy-helpers/src/deploy/helpers/validate-worker-props.ts#L352). The first PR therefore cannot create the Workers automatically. PR build artifacts must never serve as the default version during initialization. The workflow has no fallback that automatically deploys to production.

## Two Stages and Trust Boundaries {#两阶段与信任边界}

- **Bot accounts** — Static previews are skipped if the PR author, the user who initially triggered CI, or the user who reran it is a bot. Automated dependency updates do not need public previews, and skipping them also prevents upload failures caused by restricted run permissions.
- **PR build** — The `storybook` job in `ci.yml` runs PR code without access to environment secrets. Only PRs from the same repository install dependencies once on a single runner and reuse that installation to build Storybook, the docs, and the demo site once each. The job uploads a single `static-preview` containing `docs/`, `storybook/`, `demo/`, and a `manifest.json` that records only the head SHA and the included components. The artifact is retained for 3 days. PRs from forks still build Storybook and run `docs-build` as needed, but upload nothing.
- **Default branch validation** — `static-preview.yml` listens for [CI’s workflow_run.completed event](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#workflow_run). It accepts only successful CI runs for PRs from the same repository. Canceled or failed runs leave the last successful preview in place. The workflow uses the API to find exactly one open PR for the head branch, verifies the repository and current head SHA, and requires exactly one valid artifact with the expected name for that run. It skips the run if any check fails. Concurrency is scoped to each PR, and newer runs cancel older ones.
- **Before upload** — The workflow retrieves configuration files, scripts, and lockfiles exclusively from the default branch. It disables credential persistence and npm cache restoration, then installs standalone tools with installation scripts disabled before downloading the artifact. It rechecks the PR, downloads the original ZIP by ID, and verifies its SHA-256 digest. It skips parsing the manifest and extracts only regular files from the three directories into a new directory. It rejects paths outside the extraction directory, symbolic links, duplicate paths, hidden files, `_headers`, and `_redirects`, among other entries. It never runs scripts from the archive.
- **Upload and comment** — Only the upload step receives the two Cloudflare secrets. It runs only `wrangler versions upload --preview-alias pr-<N>` and leaves traffic routing unchanged. For each upload, it reads [preview_alias_url](https://github.com/cloudflare/workers-sdk/blob/8ec5f3dd6ed1492198b961ce5ebe51b269fecb86/packages/deploy-helpers/src/deploy/versions-upload.ts#L116) from the [NDJSON](https://developers.cloudflare.com/workers/wrangler/system-environment-variables/) output. All three URLs must use HTTPS and match the subdomain for the current PR and the corresponding Worker. The workflow rechecks the current PR, then uses [pull-requests: write](https://docs.github.com/en/rest/issues/comments) to create or update the Actions bot comment containing `<!-- metapi-static-preview -->`.

## Limits and Taking Previews Down {#限制与下线}

- `workflow_run` runs only from the default branch, so changes to the trusted workflow take effect only after they are merged. Preview content is public, and browsers run the PR’s frontend code. Use only synthetic data. Never include real databases, logs, credentials, or private addresses.
- [Workers Static Assets](https://developers.cloudflare.com/workers/platform/limits/) limits apply per version. The Free plan allows up to 20,000 files and the Paid plan up to 100,000 files, with a 25 MiB limit per file on both plans. This workflow uses the Free plan limits and also caps the ZIP at 128 MiB and the combined extracted size of all three sites at 512 MiB.
- Cloudflare retains only the 1,000 most recently used [version aliases](https://developers.cloudflare.com/workers/versions-and-deployments/version-urls/). Once that limit is exceeded, it evicts the alias that has gone the longest without an update. The alias, separator, and Worker name together must be no more than 63 characters long. [Version retention rules](https://developers.cloudflare.com/workers/versions-and-deployments/#version-retention) can also invalidate older links. Cloudflare deletes versions that are more than 30 days old, fall outside the 100 most recent versions, and serve no traffic.
- Closing a PR leaves its aliases in place. The 3-day GitHub artifact retention period has no effect on public links. Normally, the platform handles eviction. To take an alias down early, a maintainer can upload a trusted placeholder page using the same alias. Direct links to older versions will still work. To disable all version links immediately, turn off Version URLs under Settings → Domains & Routes for all three dedicated Workers. The three uploads are not atomic. If the process fails partway through, fix the issue and rerun CI for the current head SHA.

## v2g Demo Site {#v2g-演示站}

Run `fnm exec --using=v26.15.0 npm run dev:demo` from the repository root (default port 5174). Use `fnm exec --using=v26.15.0 npm run build:demo` to generate a standalone `dist/web-demo/`, then preview it with `fnm exec --using=v26.15.0 npm run preview:demo` (default port 4174). Use a separate origin on localhost, 127.0.0.1, or HTTPS to avoid sharing sessions and Service Workers with the production admin interface.

The demo site registers `mockServiceWorker.js` at the root path and automatically starts a demo session once ready. No real token is required. SPA fallback is enabled only on this site, so you can open deep links directly, including route details. The dashboard, usage logs, routes, sites, and accounts use the same synthetic sample data as Storybook. The browser generates 10,000 log entries the first time it needs them. Write requests return 405 except for routing decision previews. Unimplemented read requests return 501. Refreshing the page regenerates the data.

## Local verification {#本地复核}

Run the checks from the repository root. Have the ZIP file ready and replace the path in the example with the path to your local file. The extractor requires that `deploy/preview/dist` does not already exist to avoid writing to an existing directory or through a symlink.

```sh
fnm exec --using=v26.15.0 npm test -- scripts/preview
python3 -I -B scripts/preview/test_extract_preview.py
fnm exec --using=v26.15.0 node scripts/preview/check-preview-worker-config.mjs
fnm exec --using=v26.15.0 npm ci --prefix tools/preview --ignore-scripts
python3 -I -B scripts/preview/extract-preview.py /path/to/static-preview.zip
for site in docs storybook demo; do
  fnm exec --using=v26.15.0 tools/preview/node_modules/.bin/wrangler versions upload --dry-run \
    --config "deploy/preview/$site.wrangler.jsonc" --preview-alias pr-42
done
```

The [versions upload](https://developers.cloudflare.com/workers/wrangler/commands/workers/#versions-upload) dry run only verifies local packaging. It does not check whether the remote Worker exists or verify permissions, aliases, or comments.
