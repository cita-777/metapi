# Metapi 项目结构

本文档只说明当前仓库里长期维护的主目录，帮助贡献者快速判断代码、脚本和文档应当放在哪里。

## 顶层目录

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

## 源码目录

### `src/server`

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

- 管理端内部操作放在 `trpc/`，由 `src/web/api.ts` 通过统一的会话传输调用。前后端共用的运行时校验和纯函数放在 `src/shared/`。
- 提供给脚本的管理操作在 `routes/api/adminHttp.ts` 登记，管理端也走同一个 HTTP 入口。每个操作在 `scripts/dev/admin-http-contract.ts` 提供隔离的成功请求样例。运行 `npm run admin:contract:generate` 生成 OpenAPI 3.1 和客户端类型，再用 `npm run admin:contract:check` 核对注册、生成物和 Fastify 实际发出的响应。
- 新的 `/v1/*` 路由在 `routes/proxy/` 注册、解析请求并委托给 `proxy-core/`。端点回退由 `src/server/proxy-core/orchestration/endpointFlow.ts` 中的 `executeEndpointFlow()` 负责。
- 协议格式转换或跨协议共享归一化，优先落在 `transformers/` 而不是路由文件里。

### `src/web`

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

- 新页面、控件和页面测试按 [V2g 开发说明](https://github.com/cita-777/metapi/tree/main/src/web/v2g) 放在 `v2g/src/` 下。
- 管理请求统一通过 `api.ts`。公共模块不依赖页面，正式构建不加载演示数据。

### `src/desktop`

```text
src/desktop/
├── main.ts               # Electron 主进程入口
├── runtime.ts            # 桌面运行时端口 / 路径解析
└── runtime.test.ts       # 桌面运行时测试
```

## 脚本与文档目录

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

## 放置规则

- 测试文件尽量与被测源码同目录，命名使用 `*.test.ts` 或 `*.test.tsx`。
- 运行时数据放 `data/`，临时排障文件放 `tmp/`，不要散落在仓库根目录。
- 桌面打包脚本统一放 `scripts/desktop/`，不要把一次性签名或打包命令写进根目录批处理。
- 文档站真正对外可访问的静态资源放 `docs/public/`；仍需继续编辑的素材保留在 `docs/logos/` 或 `docs/screenshots/`。
