# V2g 管理端（2.x）

## 入口与页面

Vite 将 `src/web/v2g` 设为根目录，仅对这一发行线配置指向其源码目录的 `@` 别名（`scripts/release/web-release.mjs:3`、`vite.config.ts:44`）。`src/web/v2g/index.html:11` 加载模块后，先调用 `normalizeLegacyRoute` 再挂载应用。改导航时同时核对旧路径允许集合和页面加载表（`src/web/v2g/src/main.tsx:7`、`src/web/v2g/src/app/routing.ts:3`、`src/web/v2g/src/app/AppRoutes.tsx:5`）。

## 组件与共享工具

- 基础控件走 `components/ui`，导航、主题和命令面板等跨页面组件放在 `components/shared`。管理表单可组合 `Field`、`Choice` 和 `Editor`（`src/web/v2g/README.md:25`、`src/web/v2g/README.md:27`、`src/web/v2g/src/components/shared/ManagementUi.tsx:168`、`src/web/v2g/src/components/shared/ManagementUi.tsx:189`、`src/web/v2g/src/components/shared/ManagementUi.tsx:264`）。
- 合并样式类用 `cn`。模型品牌查 `resolveBrand`，金额格式沿用共享的 `formatUsd`。图表日期计算可复用 `isoDate` 与 `addDays`（`src/web/v2g/src/lib/utils.ts:8`、`src/web/v2g/src/lib/modelPresentation.ts:13`、`src/web/domain/displayFormat.ts:43`、`src/web/v2g/src/lib/charts.ts:92`、`src/web/v2g/src/lib/charts.ts:97`）。

## 移动端

侧栏由 `SidebarProvider` 订阅最大宽度 767 像素的媒体查询，`useSidebar` 提供 `isNarrow` 和 `mobileOpen`。窄屏使用 `Sheet`，选择导航项后关闭。768 像素时该查询已不匹配（`src/web/v2g/src/components/ui/sidebar.tsx:19`、`src/web/v2g/src/components/ui/sidebar.tsx:49`、`src/web/v2g/src/components/ui/sidebar.tsx:79`、`src/web/v2g/src/app/AppShell.tsx:100`）。

管理列表优先复用 `RecordList`。宽屏表格和窄屏字段共用列渲染函数，增加列时核对两种布局的文本换行和操作入口（`src/web/v2g/src/components/shared/ManagementUi.tsx:405`、`src/web/v2g/src/components/shared/ManagementUi.tsx:504`、`src/web/v2g/src/components/shared/ManagementUi.tsx:537`）。
