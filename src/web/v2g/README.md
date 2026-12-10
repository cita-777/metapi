# Metapi v2 管理工作台

`src/web/v2g` 是新版管理端的正式源码入口，使用 React 19、Corbel 无玻璃材质、Base UI / Animate UI 和 Liquid Charts。当根 `package.json` 的发行主版本为 2 时，Vite 从本目录的 `index.html` 加载 `/src/main.tsx`，`@/` 指向 `src/web/v2g/src`；所有依赖和安装脚本由仓库根目录管理。

## 启动与构建

为 v2.x 稳定版或 `2.Y.Z-dev.N` 准备好项目版本后，使用 Node.js 25 在仓库根目录执行以下命令。

```bash
npm ci
npm run dev
npm run typecheck:web
npm run typecheck:web:test
npm test -- src/web/v2g scripts/dev/v2-web-build.test.ts
npm run build:web
npm run repo:drift-check
```

使用 pnpm 时以 `pnpm install --frozen-lockfile` 完成根安装。不要在本目录创建独立 `package.json`、锁文件或 `node_modules`。

默认开发地址为 <http://127.0.0.1:5173>，前端端口沿用 `FRONTEND_PORT` / `VITE_FRONTEND_PORT`，绑定地址沿用 `VITE_DEV_HOST`。`/api`、`/healthz`、`/monitor-proxy` 和 `/v1` 复用根 Vite 配置中的后端代理，`DEV_PROXY_TARGET` 可指定目标。公共资源来自 `src/web/public`，正式构建只输出 `dist/web`，供现有 Fastify 服务和 Electron 桌面端使用。

## 组件与数据边界

- `components/ui` 拥有 Base UI / Animate UI 交互原语的应用适配；页面通过此边界使用按钮、输入、菜单、选择器和浮层。
- `components/liquid-charts` 保留 Liquid Charts 源码与文件头中的 MIT 许可和上游归属；图表沿用现有适配，不引入玻璃材质。
- `components/shared` 放置导航、主题选择、命令面板、π 交互等跨页面组件。共享品牌实现继续来自 `src/brand`。
- `state/theme.ts` 与主题 CSS 定义 `mono`、`pastel`、`ocean`、`sage` 四套 Corbel 配色，支持浅色与深色。
- 已认证管理请求统一经过 `src/web/api.ts`，会话与安装级偏好分别由 `authSession.ts` 和 `appLocalState.ts` 管理。页面不创建第二套 Bearer client，不持久化业务快照或额外密钥。

## 双发行线维护

v1.x 从 `src/web/index.html` 加载原版管理端，v2.x 从本目录的 `index.html` 加载 V2g。两个系列均在根地址登录，保留各自的深链接和懒加载页面。共用的管理请求、会话和领域逻辑分别在 `src/web/api.ts`、`src/web/authSession.ts` 与 `src/web/domain` 维护。V2g 入口将专属词典传入共享 i18n provider。

`src/architecture.test.ts` 遍历两个入口的运行时依赖，检查各自的仪表盘、站点与设置页，以及 V2g 的真实 API 和无玻璃材质约束。根目录的 `scripts/dev/v2-web-build.test.ts` 检查稳定版与开发版的入口选择、代理和 React 实例。浏览器交互和发行包验收按当前版本的实际产物执行。
