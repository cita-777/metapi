# 原版管理端（1.x）

## 入口与页面

`src/web/index.html:38` 加载 `src/web/main.tsx:7`。增加页面时同时检查懒加载声明和路由映射，例如站点页见 `src/web/App.tsx:23` 与 `src/web/App.tsx:840`。原版 Tailwind 扫描排除 V2g，样式变更核对 `src/web/index.css:2` 与 `scripts/dev/v2-web-build.test.ts:83`。

## 共享工具

- 对象收窄和字符串处理查 `src/web/valueHelpers.ts:5`、`src/web/valueHelpers.ts:9`。数值缺失需要区别于零时可给 `toFiniteNumber` 传空值兜底；日期输入用 `formatDateTimeInputValue`（`src/web/numberFormat.ts:2`、`src/web/dateTime.ts:5`）。
- 复制文本用 `copyToClipboard`。行级异步操作用 `useRowLoading` 的 `withRowLoading`，由其在操作结束时清理状态（`src/web/browser.ts:10`、`src/web/components/useRowLoading.ts:6`、`src/web/components/useRowLoading.ts:10`）。重复定义检查见 `web-shared-helper-owner`（`scripts/dev/repo-drift-check.ts:98`）。

## 移动端

`useIsMobile` 默认读取 `MOBILE_BREAKPOINT`。宽度 767 和 768 像素走移动布局，769 像素走桌面布局（`src/web/components/mobileLayout.ts:1`、`src/web/components/useIsMobile.ts:4`、`src/web/components/useIsMobile.test.tsx:86`）。

以账户页为例，筛选用 `ResponsiveFilterPanel`，选择器用 `ModernSelect`，批量操作用 `ResponsiveBatchActionBar`，窄屏记录用 `MobileCard`。对应 `src/web/pages/Accounts.tsx:1391`、`src/web/pages/Accounts.tsx:1403`、`src/web/pages/Accounts.tsx:1534` 和 `src/web/pages/Accounts.tsx:2943`。筛选内容交给 `MobileFilterSheet`，操作区交给 `MobileBatchBar`，页面可复用同一份筛选和选择状态（`src/web/components/ResponsiveFilterPanel.tsx:53`、`src/web/components/ResponsiveBatchActionBar.tsx:33`）。
