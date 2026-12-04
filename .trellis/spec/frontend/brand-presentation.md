# Pi Brand Presentation and Website

## Scope and ownership

This contract applies to the website theme, pi artwork, generated icons, and status mascots. The website uses `docs/.vitepress/theme/` with the existing VitePress documentation. React pages own management UI orchestration. The shared browser presentation layer, `src/brand/`, must not import server modules or business APIs.

## Public entry points

- `src/brand/pi.ts`: `PI_DEFINITION`, `PI_STATES`, `PiState`, `renderPiSvg(state?, size?)`, `renderPiIcon(size?)`, `getPiStateMark(state)`, and `renderPiStateMark(state)`.
- `src/brand/piDom.ts`: `mountPi(host, options)` returns `update(options)` and `destroy()`. Framework wrappers load it on demand and own cleanup.
- `npm run brand:assets`: synchronizes documentation logos, favicons, web logos, and desktop icons.
- `PiStatus({ state, label, detail, observedAt? })`: always provides a textual explanation; the mascot is supplementary.

## Visual contract

`PiState` is `idle/working/success/warning/error/unknown`. States must remain distinguishable at 64px and with reduced motion. Working uses focused eyes and an ellipsis; warning tilts left with an exclamation mark; error uses lowered horizontal eyes and a cross; unknown tilts right with a question mark. Success retains curved eyes.

Teal, amber, coral, and purple symbols use the same fluffy material and volumetric lighting as pi, without a circular background or outer ring. `getPiStateMark()` owns their models and colors. `mountPi()` creates a separate still renderer, reuses it for the same state, and destroys it on replacement or unmount. `renderPiStateMark()` provides the transparent vector fallback. Symbols never replace the body; text remains the accessible status source.

Pin `open-bot-avatar` to `0.5.2`. Its custom pose API is experimental and requires verification before upgrades. Preserve the approved outline and fluffy material: the desktop hero is 260px and small-screen sizes are 140/165px. Small icons use the clean vector rendering from `renderPiIcon()`. Layout changes must not silently redraw icons, add noise textures, or shrink the hero. Compare clarity at the same viewport, rendered size, and device pixel ratio.

Static SVG and animated characters derive from `PI_DEFINITION`. Regenerate assets after changing it. The black tray template must preserve source alpha; a grayscale PNG is not itself an alpha mask.

## Architecture illustration and fonts

架构图中的具体客户端使用 `docs/.vitepress/theme/icons/` 下的品牌 SVG；来源提交、文件映射和许可证集中记录在该目录。图标由 Vite 本地打包，保留原始轮廓与颜色；仅单色标志随深色主题反转。图标使用空 `alt`，相邻应用名称提供可访问名称。上游类别节点继续使用类别图形。

Vue scoped 样式以 `.dark .组件类名` 选择深色组件，编译后作用域标记落在组件类名上。不要用 `:global(.dark) .组件类名`，该写法会丢失后面的选择器，让滤镜或背景意外作用于整个页面；检查实际构建 CSS 和明暗截图。

`GatewayArchitecture.vue` owns the homepage diagram. Nodes and connections share IDs; links use `withBase()` and anchors must exist in the built documentation. It explains clients connecting through Metapi to three upstream categories without implying live traffic. At widths up to 780px it becomes a vertical layout instead of shrinking labels. Hover and keyboard focus highlight connections. Light and dark themes share existing tokens.

Headings use `--font-display` with locally bundled Source Serif 4 and Noto Serif SC. Body text and diagram labels use `--font`. Font files and SIL OFL licenses live under the theme's `fonts/` directory. After adding heading characters, run `node scripts/brand/generate-heading-fonts.mjs`. Production builds do not require a font CDN.

Browser verification must inspect actual font resource responses and loaded FontFace status. A font-family declaration alone does not prove loading. Check overflow against `documentElement.clientWidth`, including visible wordmark and mascot bounds; `innerWidth` can hide overflow beneath the scrollbar.

## Page motion

`landingMotion.ts` exclusively owns homepage reveals, scroll progress, and cleanup. Content with `data-reveal` is visible by default and becomes pending only after successful mounting. Preserve native scrolling; do not intercept wheel or touch events. Faster scrolling shortens reveal duration and staggering. Animate translation and opacity without blurring characters or screenshots.

Stop decorative motion offscreen, pause while the document is hidden, and remove observers, listeners, and animation frames on unmount. Switching reduced motion on at runtime immediately reveals all content. Keyboard focus-visible may finish a reveal; mouse focus must not move a target between pointerdown and pointerup. Pending elements ignore pointer hits but remain keyboard reachable. Verify the first click after scrolling across sections.

`usePreviewImage.ts` waits for decoding before crossfading. Keep the previous image until the replacement is ready; generation checks prevent stale updates during rapid selection, failure, and unmount. `FaqAccordion.vue` retains native details behavior with progressive animation enhancement. Documentation pages do not inherit homepage motion.

## Status and failure matrix

| Input | Presentation |
| --- | --- |
| Current request or task is active | working with the actual operation |
| Current request explicitly completes | success for about two seconds, then idle |
| Stream contains output without a completion signal | warning explaining the missing signal |
| User stops generation | idle with a stopped label |
| Explicit request failure | error with the reason |
| Dashboard failures in the past 24 hours | warning describing that historical window |
| No calls, missing snapshot, failed read, or snapshot older than 60 seconds | unknown without inferring gateway health |
| Update failure, rollback, or unreadable status | error, warning, or unknown |
| Persisted healthy update result | idle without replaying success |
| No WebGL or renderer initialization failure | simplified material or static SVG, with status text |

Pages supply existing data; renderers never fetch it. Dashboard polling and manual refresh both update the snapshot read-error flag. Clear it only after a successful response. A missing update task is represented by a null task status.

A new request supersedes old success feedback. Timers and late callbacks are constrained by the current request generation. Homepage states are explicitly labeled as demonstrations disconnected from a real instance. Do not interpret disconnection as sleep or RPM as in-flight requests. Background refresh must not hide an unknown or explicit failure.

## Verification

- `src/brand/pi.test.ts`: outline preservation, all state bodies, and dependency boundaries.
- `piDom.test.ts`: exactly-once cleanup, same-state reuse, replacement, and initialization fallback.
- `landingMotion.test.ts`: one-time reveals, keyboard access, first mouse click, offscreen/background handling, reduced motion, and cleanup.
- `usePreviewImage.test.ts`: decoding, selection races, failure recovery, and unmount.
- `useRequestPi.test.tsx`: explicit success, cancellation, retry races, and timers.
- `piStatus.test.ts`: historical windows, missing/stale data, and update phases.
- `dashboard.pi-status.test.tsx`: polling failure and fresh-response recovery.
- `scripts/desktop/generate-icons.test.ts`: transparent openings and black tray assets.
- Browser checks: desktop and 375px, light/dark themes, reduced motion, keyboard, search, and existing documentation routes. Inspect screenshots at the approved mascot size.

VitePress 1.6 does not forward `markdown.container` translations to GFM alerts. The config transforms default uppercase titles after `github-alerts`, preserving custom titles; `config.test.ts` checks rendered Markdown.

Restart `vitepress preview` after rebuilding because it caches the static resource index at startup. Verify the served HTML and actual piDom bundle before accepting a visual result.

The publication workflow watches `docs/**`, `src/brand/**`, and `scripts/brand/**`. The output remains `docs/.vitepress/dist`.

## Patterns to avoid

Do not infer success from `sending=false` or historical messages, replace the approved icon with a noise renderer, or enlarge a small canvas using CSS. Report outcomes in terminal request branches, preserve request identity, share the rendering definition, and size canvases for their display dimensions and device pixel ratio.


## Bilingual website and translation pipeline

- English is the default homepage (`docs/index.md`); Chinese lives at `/zh/`. All homepage, architecture, FAQ, status-demo and error labels are keyed in `theme/locales/en.json` and `zh-CN.json`, with equal key sets. A shared template selects the locale; strings never contain rendered HTML.
- Canonical Chinese documents stay in `docs/`. `docs:prepare` materializes ignored `docs/zh/` files before dev/build so VitePress 1.6 can index them. Do not use virtual dynamic routes for searchable docs: that version reads physical files when building the local search index. Re-run preparation after editing source docs during development.
- English Markdown in `docs/en/` is rewritten to root routes. Old root routes without translations get static redirects preserving query and hash. `resolveDocLink()` owns locale selection and missing-translation fallback; links with historical Chinese fragments resolve to the Chinese document.
- The font generator reads heading strings from the Chinese locale dictionary. Do not strip HTML with regular expressions to discover font characters.
- `scripts/docs/translate.ts` owns incremental source/target hashes, changed JSON keys, manual-edit protection and explicit API probing. Translation output must preserve code, links, HTML, template expressions, frontmatter and heading levels. Generated Markdown receives original heading anchors. No API credentials or raw provider error bodies belong in artifacts or logs.
- `translate-docs.yml` requires a repository secret `DOCS_TRANSLATION_API_KEY` and variables `DOCS_TRANSLATION_BASE_URL` / `DOCS_TRANSLATION_MODEL`. It runs only on main pushes or manual dispatch, validates translations and builds docs before creating a separate translation PR. Missing configuration skips explicitly; failed requests or invalid translations must not publish a PR.

## Review regression contracts

Dashboard manual reads and polling share a request sequence. Only the current response may replace data or its read-error flag; superseded requests still clear their loading state. ModelTester reporters expose current-request identity so late creation results are deleted after clear/stop/unmount, and stale stream/synchronous completions cannot write into a newer request. Stop presentation updates occur before awaiting remote job deletion. A newly queued/running update task takes precedence over persisted failure from an older task. Failed post-save status reads become unknown, while rejected configuration saves alone do not imply a status-read failure.
