# Metapi Project Structure {#metapi-项目结构}

This document only describes the main directories maintained long term in the current repository, helping contributors quickly determine where code, scripts, and documentation should go.

## Top-level Directories {#顶层目录}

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

- New admin interfaces should preferably go in `routes/api/`.
- Register new `/v1/*` routes in `routes/proxy/`, parse the request there, and delegate orchestration to `proxy-core/`. The `executeEndpointFlow()` function in `src/server/proxy-core/orchestration/endpointFlow.ts` handles endpoint fallback.
- Protocol format conversion or cross-protocol shared normalization should preferably go in `transformers/`, not in route files.

### `src/web` {#src-web}

```text
src/web/
├── main.tsx              # Vite 入口
├── App.tsx               # 路由与页面装配
├── api.ts                # 管理端 API 客户端
├── authSession.ts        # 登录态管理
├── appLocalState.ts      # 本地安装 / UI 状态
├── docsLink.ts           # 文档链接映射
├── i18n*.ts*             # 国际化
├── components/           # 通用组件与图表组件
├── pages/                # 路由页与页面级 helpers
└── public/               # Web 静态资源
```

- Page-level tests and helpers are maintained in the same directory as the page code.
- General display components go in `components/`; pure logic consumed by only a single page should preferably go in `pages/helpers/`.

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
