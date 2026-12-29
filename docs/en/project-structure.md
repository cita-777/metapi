# Metapi Project Structure {#metapi-项目结构}

This document describes only the main directories maintained long term in the current repository, helping contributors quickly determine where code, scripts, and documentation should go.

## Top-Level Directories {#顶层目录}

```text
metapi/
├── build/                # 打包静态资源（如 Electron 图标）
├── data/                 # 默认运行时数据目录（SQLite、日志、导出文件）
├── dist/                 # 构建产物（web / server / desktop）
├── docker/               # Dockerfile、Compose 与部署模板
├── docs/                 # VitePress 文档、截图、Logo 与社区规范
├── drizzle/              # Drizzle SQL 迁移与 meta 快照
├── scripts/              # 品牌资源、文档、开发与发布脚本
├── src/
│   ├── brand/            # π 角色定义与渲染
│   ├── desktop/          # Electron 主进程与桌面运行时
│   ├── server/           # Fastify 服务、数据库与代理编排
│   ├── shared/           # 前后端共用的契约和纯函数
│   └── web/              # React 管理后台
├── tmp/                  # 临时调试文件（已 gitignore）
├── restart.bat           # Windows 快捷重启入口，转发到 scripts/dev/restart.bat
├── package.json          # 脚本入口与依赖清单
├── electron-builder.yml  # 桌面打包配置
├── drizzle.config.ts     # Drizzle 配置
├── vite.config.ts        # Web 构建配置
└── tsconfig*.json        # TypeScript 配置
```

## Source Directories {#源码目录}

### `src/server` {#src-server}

```text
src/server/
├── index.ts              # Fastify 启动、运行时初始化、启动摘要输出
├── config.ts             # 环境变量解析与 Fastify 配置
├── desktop.ts            # 桌面模式下的静态资源与公开路由适配
├── nativeModuleGuard.ts  # better-sqlite3 ABI 兼容检查
├── contracts/            # 管理 API 请求载荷的校验与类型
├── trpc/                 # 管理端内部过程、请求上下文与错误映射
├── db/                   # schema、连接、迁移、兼容列修复
├── middleware/           # 认证等通用中间件
├── proxy-core/           # 代理请求编排、重试、运行时与结算
├── routes/
│   ├── api/              # 管理端 API（sites / accounts / tokens / settings ...）
│   └── proxy/            # OpenAI / Claude / Gemini 兼容代理入口
├── services/             # 业务服务、平台适配器、日志 / 文件 / 路由 / 迁移能力
├── shared/               # 服务端内部共享的纯逻辑与兼容 facade
└── transformers/         # 协议转换与共享归一化层
```

- Internal admin operations go in `trpc/` and are called by `src/web/api.ts` through a unified session transport. Runtime validation and pure functions shared by the frontend and backend go in `src/shared/`.
- Admin operations exposed to scripts are registered in `routes/api/adminHttp.ts`; the admin interface uses the same HTTP entry point. Each operation has an isolated successful-request example in `scripts/dev/admin-http-contract.ts`. Run `npm run admin:contract:generate` to generate OpenAPI 3.1 and client types, then use `npm run admin:contract:check` to verify the registrations, generated artifacts, and responses actually sent by Fastify.
- New `/v1/*` routes are registered in `routes/proxy/`, where requests are parsed and delegated to `proxy-core/`. Endpoint fallback is handled by `executeEndpointFlow()` in `src/server/proxy-core/orchestration/endpointFlow.ts`.
- Protocol format conversion or normalization shared across protocols should preferably go in `transformers/`, rather than in route files.

### `src/web` {#src-web}

```text
src/web/
├── v2g/                  # 2.x 唯一的管理端入口
│   ├── index.html
│   └── src/
│       ├── main.tsx      # 挂载应用
│       ├── app/          # 路由、登录、工作台和数据刷新
│       ├── components/   # UI 原语、图表与跨页组件
│       ├── pages/        # 页面、单页组件和页面测试
│       └── demo/         # 演示请求处理与合成数据
├── api.ts                # 管理端 API 客户端
├── apiTransport.ts       # 请求、流式读取与取消
├── authSession.ts        # 登录态管理
├── appLocalState.ts      # 本地安装和界面偏好
├── i18n*.ts*             # 国际化
├── components/           # 与领域逻辑共用的组件和钩子
├── domain/               # 领域契约、业务规则和展示逻辑
└── public/               # Web 和桌面端的静态资源
```

- New pages, controls, and page tests go under `v2g/src/`, following the [V2g Development Guide](https://github.com/cita-777/metapi/tree/main/src/web/v2g).
- Admin requests all go through `api.ts`. Shared modules do not depend on pages, and demo data is not loaded in production builds.

### `src/desktop` {#src-desktop}

```text
src/desktop/
├── main.ts               # Electron 主进程入口
├── runtime.ts            # 桌面运行时端口 / 路径解析
└── runtime.test.ts       # 桌面运行时测试
```

## Scripts and Documentation Directories {#脚本与文档目录}

```text
scripts/
├── brand/                # 生成品牌资源与官网标题字体
├── desktop/              # Electron 打包钩子（afterPack / afterSign）
├── dev/                  # 本地开发脚本（run-server.ts / restart.bat / db-smoke.ts）
├── docs/                 # 准备中文页面、翻译与结构校验
├── release/               # Linux 服务器 Release Bundle 构建
└── runtime/               # Docker 稳定 Runner 与其测试
```

```text
docs/
├── .vitepress/           # 文档站导航与主题配置
├── community/            # 社区贡献规范
├── en/                   # 发布到根路径的英文译文
├── engineering/          # 工程漂移检查与已知技术债
├── logos/                # 文档与 README 使用的 Logo 素材
├── public/               # 文档站公开静态资源
├── screenshots/          # 文档截图
├── zh/                   # 中文首页与构建前生成的中文文档
└── *.md                  # 面向用户和维护者的文档页面
```

## Placement Rules {#放置规则}

- Test files should be in the same directory as the source code under test as much as possible, and named using `*.test.ts` or `*.test.tsx`.
- Runtime data goes in `data/`, and temporary troubleshooting files go in `tmp/`; do not scatter them in the repository root.
- Desktop packaging scripts go uniformly in `scripts/desktop/`; do not write one-off signing or packaging commands into root-level batch files.
- Static assets that are actually publicly accessible on the documentation site go in `docs/public/`; materials that still need editing should remain in `docs/logos/` or `docs/screenshots/`.
