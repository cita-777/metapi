# 依赖维护

依赖更新同时维护 `package.json`、`pnpm-workspace.yaml`、`package-lock.json` 和 `pnpm-lock.yaml`。
先集中刷新兼容范围内的直接与间接依赖，再统一安装、构建、审计和评审，避免合并一个安全修复后才逐个处理同一依赖树中的后续告警。

Dependabot 的 npm 更新分为 `npm-security` 和 `npm-updates` 两组，分别处理安全更新与常规版本更新。常规更新通过 `allow.update-types` 限于 minor/patch；按 GitHub 契约，这个 allow 过滤不作用于安全更新。React、TypeScript、Electron 等主版本需要整体迁移，不能靠强制安装解决 peer dependency 冲突。已有显式主版本忽略策略保持有效；不要关闭安全更新来减少 PR 数量。

Docker 的 Node 主版本不由 Dependabot 单独升级。当前发布清单和更新中心要求 Node 26；主版本迁移必须同步 Dockerfile、CI、包引擎要求、构建 target、发布清单、Runner 和更新中心校验，并验证原生依赖。仅替换镜像标签的 PR 不满足此契约。同主版本更新仍允许自动维护。

## 定向 overrides

以下兼容约束在 Node 26 下验证。使用根依赖引用可让 npm 与 pnpm 复用同一版本范围。

| 消费者 | 覆盖依赖 | 原因与验证路径 |
| --- | --- | --- |
| `minimatch@>=7.0.0 <11.0.8` | `$minimatch` | 修复 `@electron/universal` 和 `app-builder-lib` 的旧 minimatch；它们使用的命名导出、`Minimatch.set`、`negate`、`match` 在 11 保留。版本选择器必须保留，避免连带覆盖旧 glob、asar 使用的 minimatch 3/5 函数接口。 |
| `app-builder-lib` | `$tar` | 它通过 `file` 读写归档，兼容 tar 8。仅覆盖这个消费者，避免改变其他工具的流式解包接口。 |
| `@electron/rebuild` | `node-gyp` | 旧版 node-gyp 从网络解包头文件时依赖 tar 7 的流接口。选用原生支持 tar 8 的版本，等上游升级后移除覆盖。 |
| `@esbuild-kit/core-utils` | `$esbuild` | Drizzle 工具链仍通过旧 loader 引入 esbuild 0.18；检查 TypeScript 配置加载与迁移生成使用的转换 API。 |
| `vitepress` | `$vite` | VitePress 1 的默认范围仍引入 Vite 5；使用项目同一条 Vite 6 修复线，验证文档构建和开发服务。 |

npm 的 `package.json.overrides` 与 pnpm 的 `pnpm-workspace.yaml.overrides` 必须同步。上游修复后应重新评估并移除不再需要的 override，避免长期覆盖新的依赖契约。

## 验证桌面原生依赖

已有头文件缓存或预编译模块会跳过解包。修改这条依赖链时，用空缓存验证 Node 和 Electron 头文件的下载、校验与解包，再从源码重建 `better-sqlite3`，用目标 Electron 读写临时数据库。重建会改变原生模块的 ABI，使用独立安装目录，避免影响后续 Node 测试。

## 验证

- 在项目要求的 Node 版本下运行 `npm ci`、`npm run typecheck`、`npm test`、`npm run build`、`npm run docs:build` 和 `npm run repo:drift-check`。
- 分别检查 `npm audit` 与 `npm audit --omit=dev`，区分开发工具链和生产依赖，不把生产审计通过表述为全树无漏洞。
- 重新生成 pnpm 锁文件，执行 frozen lockfile 检查和 `pnpm audit`，核对修复版本与 npm 一致。
- esbuild 或 Electron 打包链升级时，增加服务器入口 bundle、桌面目录打包和原生模块验证。
