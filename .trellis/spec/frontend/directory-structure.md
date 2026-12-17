# 两套管理端的目录与构建边界

根包版本由 `resolveWebRelease` 解析。开发服务和 `npm run build:web` 读取同一个 Vite 配置，每次只选择一套页面，未知主版本会报错（`scripts/release/web-release.mjs:6`、`vite.config.ts:13`、`package.json:34`）。

| 根包主版本 | Vite 根目录 | HTML 引入的模块 | 页面装配 |
| --- | --- | --- | --- |
| 1 | `src/web` | `src/web/index.html:38` → `src/web/main.tsx:7` | `src/web/App.tsx:838`，见 [原版](original.md) |
| 2 | `src/web/v2g` | `src/web/v2g/index.html:11` → `src/web/v2g/src/main.tsx:9` | `src/web/v2g/src/app/AppRoutes.tsx:5`，见 [V2g](v2g.md) |

两套管理端共用公共资源目录，输出到 `dist/web`。构建前清空输出目录，构建时检查模块来源，避免把另一套页面带进产物（`scripts/dev/v2-web-build.test.ts:44`、`vite.config.ts:15`、`vite.config.ts:38`）。跨发行线的请求逻辑放在 [共享请求层](requests-and-state.md)。

两边的顶层页面都负责装配，不能互相导入。第二组复杂弹窗、抽屉或面板出现前，把领域组件和状态拆入页面子目录（`AGENTS.md:67`、`AGENTS.md:72`、`scripts/dev/repo-drift-check.ts:199`、`web-page-to-page-import`）。
