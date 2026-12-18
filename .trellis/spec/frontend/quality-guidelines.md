# 前端质量门

界面变更前核对 `design.md` 与当前组件，交付检查用本地合成数据覆盖明暗主题和移动浏览器（`CONTRIBUTING.md:119`）。根据改动补充以下回归。

| 范围 | 验收观察点 | 可执行依据 |
| --- | --- | --- |
| 原版筛选 | 初始没有对话框，触发后在对话框中找到对应标题。检查移动断点两侧。 | `src/web/pages/responsiveFilterPanel.architecture.test.ts:39`、`src/web/components/useIsMobile.test.tsx:86` |
| V2g 控件 | 验证按钮提交次数、取消后焦点恢复、嵌套菜单只关闭当前层。长列表检查全部 470 项可搜索，键盘能提交，重新打开清空查询。 | `src/web/v2g/src/components/ui/migration.test.tsx:129`、`src/web/v2g/src/components/ui/migration.test.tsx:166`、`src/web/v2g/src/components/ui/migration.test.tsx:244`、`src/web/v2g/src/components/ui/migration.test.tsx:366` |
| V2g 样式 | 四套 Corbel 配色覆盖明暗模式，保持无玻璃材质。日期与复选框复用共享控件。 | `src/web/v2g/src/state/theme.ts:4`、`src/web/v2g/README.md:26`、`src/web/v2g/src/architecture.test.ts:103`、`src/web/v2g/src/architecture.test.ts:139` |
| 发行入口 | 两套入口的依赖图互相隔离。核对根目录、公共资源、输出清理、HTML 入口与最终版本标记。 | `src/web/v2g/src/architecture.test.ts:57`、`scripts/dev/v2-web-build.test.ts:43`、`scripts/dev/v2-web-build.test.ts:55`、`scripts/release/web-release.mjs:14` |

类型检查同时覆盖 `typecheck:web` 和 `typecheck:web:test`。变更共享边界运行 `npm run repo:drift-check`，改动构建时按 [发行规范](release-ui-build.md) 分别构建两个主版本（`package.json:39`、`package.json:40`、`AGENTS.md:82`、`.trellis/spec/frontend/release-ui-build.md:5`）。
