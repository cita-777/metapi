# 文档、Storybook 与 v2g 演示站的 PR 静态预览

同仓 PR 的 CI 成功后，机器人在 PR 对话中维护一条含三个预览链接和 head SHA 的评论。三个站点各用一个独立的 `workers.dev` 根路径，VitePress 仍以 `/` 为 base，正式站继续由 `docs-pages.yml` 发布到 GitHub Pages。

## 首次启用

1. 在 GitHub 创建 environment `preview`。将 [Deployment branches and tags](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments#deployment-branches-and-tags) 限定为默认分支 `main`，不要允许 PR merge ref、其他分支或同名标签。否则同仓 PR 修改 workflow 后也可能请求这个环境。
2. 只在该环境写入 `CLOUDFLARE_API_TOKEN`（目标账号的 Workers Scripts Write）和 `CLOUDFLARE_ACCOUNT_ID`。不要将它们放入仓库级 secrets、配置、示例或日志。
3. 确保账号已启用 Workers 子域。首次使用前，由维护者在可信环境用**无敏感内容的静态占位页**创建 `metapi-docs-preview`、`metapi-storybook-preview`、`metapi-demo-preview` 三个专用 Worker，开启 workers.dev 和 Version URLs。不要复用业务 Worker，不添加绑定、路由、自定义域或 Worker secrets。
4. 等 workflow 合入默认分支，触发一次同仓 PR 的 CI。检查评论中的 SHA 和三个根路径。往同一 PR 再推送时，别名和评论应原地更新。

为什么要先初始化：锁定版 Wrangler 4.173.1 [检查默认环境是否已有脚本](https://github.com/cloudflare/workers-sdk/blob/8ec5f3dd6ed1492198b961ce5ebe51b269fecb86/packages/deploy-helpers/src/deploy/helpers/validate-worker-props.ts#L251)，[不存在就拒绝上传版本](https://github.com/cloudflare/workers-sdk/blob/8ec5f3dd6ed1492198b961ce5ebe51b269fecb86/packages/deploy-helpers/src/deploy/helpers/validate-worker-props.ts#L352)。因此首次 PR 不会自动创建 Worker；初始化时也不能把 PR 产物当作默认版本。流程没有自动执行正式部署的回退路径。

## 两阶段与信任边界

- **机器人账号**：PR 作者、CI 首次触发者或重跑者为机器人时不生成静态预览，因为自动依赖更新无需公开预览，也可避免因运行权限受限而上传失败。
- **PR 构建**：`ci.yml` 的 `storybook` job 运行 PR 代码，无环境 secret。仅同仓 PR 在同一 runner 复用一次依赖安装，各构建一次 Storybook、文档和演示站。上传一个 `static-preview`，含 `docs/`、`storybook/`、`demo/` 和只记录 head SHA、组成部分的 `manifest.json`，保留 3 天。fork 保留 Storybook 和按需的 `docs-build`，不上传。
- **默认分支校验**：`static-preview.yml` 监听 [CI 的 workflow_run.completed](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#workflow_run)。只接受同仓 PR 的成功 CI；取消或失败时保留上次成功预览。按 head 分支通过 API 查找唯一 open PR，核对仓库和当前 head SHA，并要求该 run 只有一个有效的同名 artifact。未命中则跳过。按 PR 并发，新任务取消旧任务。
- **上传前**：只取默认分支的配置、脚本、锁文件。禁用凭据持久化和 npm 缓存恢复，在下载前安装独立工具，禁用安装脚本。再次检查 PR，按 ID 下载原始 ZIP 并核对 SHA-256。清单不解析；只把三个目录的普通文件解到新目录。拒绝越界、符号链接、重复路径、隐藏文件、`_headers` 和 `_redirects` 等。绝不运行包内脚本。
- **上传与评论**：只有上传步骤注入两个 Cloudflare secret。只执行 `wrangler versions upload --preview-alias pr-<N>`，不切换流量。分别读取 [NDJSON](https://developers.cloudflare.com/workers/wrangler/system-environment-variables/) 的 [preview_alias_url](https://github.com/cloudflare/workers-sdk/blob/8ec5f3dd6ed1492198b961ce5ebe51b269fecb86/packages/deploy-helpers/src/deploy/versions-upload.ts#L116)。三个 URL 必须匹配本 PR 和 Worker 的 HTTPS 子域。重新核对当前 PR，用 [pull-requests: write](https://docs.github.com/en/rest/issues/comments) 创建或更新带 `<!-- metapi-static-preview -->` 的 Actions 机器人评论。

## 限制与下线

- `workflow_run` 只从默认分支运行，修改可信流程必须合并后才生效。预览内容公开，浏览器会运行 PR 前端代码，只能使用合成数据，不得放入真实数据库、日志、凭据或私有地址。
- [Workers 静态资源](https://developers.cloudflare.com/workers/platform/limits/)按每个版本计算：Free 最多 20,000 个文件，Paid 最多 100,000 个，单文件均为 25 MiB。本流程采用 Free 上限，并额外限制 ZIP 为 128 MiB、三个站点展开合计为 512 MiB。
- [版本别名](https://developers.cloudflare.com/workers/versions-and-deployments/version-urls/)只保留最近使用的 1,000 个，超出后淘汰最久未更新者。别名、连接符与 Worker 名合计不超过 63 个字符。[版本保留规则](https://developers.cloudflare.com/workers/versions-and-deployments/#version-retention)也会使旧链接失效：超过 30 天、不是最近 100 个且没有承载流量的版本会被删除。
- 关闭 PR 不清理别名，GitHub artifact 的 3 天保留期不影响公开链接。日常依赖平台淘汰；要提前撤下某个别名，维护者可用同名别名上传可信占位页，这不会撤销旧版本的直接链接。若需立即停用所有版本链接，在三个专用 Worker 的 Settings → Domains & Routes 关闭 Version URLs。三次上传不具备原子性，若中途失败，修正后重跑当前 head 的 CI。

## v2g 演示站

在仓库根目录运行 `fnm exec --using=v26.15.0 npm run dev:demo`（默认端口 5174）。用 `fnm exec --using=v26.15.0 npm run build:demo` 生成独立的 `dist/web-demo/`，再用 `fnm exec --using=v26.15.0 npm run preview:demo` 预览（默认端口 4174）。请使用独立的 localhost、127.0.0.1 或 HTTPS 源，避免与正式管理端共享会话和 Service Worker。

演示站在根路径注册 `mockServiceWorker.js`，就绪后自动进入演示会话，无需输入真实令牌。仅此站点启用 SPA 回退，支持直接打开路由详情等深链接。仪表盘、使用日志、路由、站点及账号使用与 Storybook 共用的合成样本，浏览器首次需要日志时生成 1 万条。除路由决策预览外，写入返回 405，未实现的读取返回 501。刷新后重新生成数据。

## 本地复核

在仓库根目录复核。准备好 ZIP，将示例中的路径替换为本地文件。解压器要求 `deploy/preview/dist` 尚不存在，避免写入已有目录或链接。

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

[versions upload](https://developers.cloudflare.com/workers/wrangler/commands/workers/#versions-upload) 的 dry-run 只验证本地打包；不会检查线上 Worker 是否存在、权限、别名或评论。
