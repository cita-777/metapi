# Contributing / 贡献指南

Thank you for your interest in contributing to Metapi! / 感谢您对 Metapi 项目的贡献！

Metapi is a meta-aggregation layer for AI API platforms (New API, One API, OneHub, etc.), providing unified proxy, intelligent routing, and centralized management.

Metapi 是 AI API 聚合平台（New API、One API、OneHub 等）的元聚合层，提供统一代理、智能路由和集中管理。

## Before You Start / 开始之前

- Check existing [Issues](https://github.com/cita-777/metapi/issues) and [Pull Requests](https://github.com/cita-777/metapi/pulls) to avoid duplicates. / 检查现有的 [Issues](https://github.com/cita-777/metapi/issues) 和 [Pull Requests](https://github.com/cita-777/metapi/pulls) 以避免重复。
- For major changes, open an issue first to discuss your proposal. / 对于重大更改，请先开启 issue 讨论您的提案。
- Read our [Code of Conduct](CODE_OF_CONDUCT.md). / 阅读我们的[行为准则](CODE_OF_CONDUCT.md)。

## Local Development Setup / 本地开发环境设置

### Prerequisites / 前置要求

- Node.js 26+ / Node.js 26 或更高版本
- npm or compatible package manager / npm 或兼容的包管理器

### Setup Steps / 设置步骤

1. **Fork and clone the repository** / **Fork 并克隆仓库**

```bash
git clone https://github.com/YOUR_USERNAME/metapi.git
cd metapi
```

2. **Install dependencies** / **安装依赖**

```bash
npm install
```

3. **Create environment file** / **创建环境文件**

```bash
# Windows PowerShell
Copy-Item .env.example .env

# Linux/macOS/Git Bash
cp .env.example .env
```

Edit `.env` and set your tokens / 编辑 `.env` 并设置您的令牌:

```env
AUTH_TOKEN=your-dev-admin-token
PROXY_TOKEN=your-dev-proxy-token
```

4. **Initialize database** / **初始化数据库**

```bash
npm run db:migrate
```

5. **Start development server** / **启动开发服务器**

```bash
npm run dev
```

The app will be available at `http://localhost:4000` (backend) and `http://localhost:5173` (frontend).

应用将在 `http://localhost:4000`（后端）和 `http://localhost:5173`（前端）可用。

## Development Commands / 开发命令

### Web Application / Web 应用

```bash
npm run dev              # Start backend + frontend with hot reload / 启动后端 + 前端热更新
npm run dev:server       # Start backend only / 仅启动后端
npm run build            # Build all (web + server + desktop) / 构建全部
npm run build:web        # Build frontend only / 仅构建前端
npm run build:server     # Build backend only / 仅构建后端
```

### Desktop Application / 桌面应用

```bash
npm run dev:desktop              # Start desktop app in dev mode / 开发模式启动桌面应用
npm run build:desktop            # Build desktop app / 构建桌面应用
npm run dist:desktop             # Package desktop app / 打包桌面应用
npm run dist:desktop:mac:intel   # Package for macOS Intel / 打包 macOS Intel 版本
```

### Documentation / 文档

```bash
npm run docs:dev         # Start VitePress dev server / 启动 VitePress 开发服务器
npm run docs:build       # Build documentation / 构建文档
npm run docs:preview     # Preview built docs / 预览构建的文档
```

### Testing / 测试

本地安装依赖时自动启用 Git hook，也可运行 `npm run prepare`。设置 `METAPI_SKIP_GIT_HOOKS=1` 可临时禁用本次安装，已启用的 hook 仍会生效。各工作树共享 `core.hooksPath`，已有自定义路径会保留。提交时漂移检查读取整个工作树，changelog 片段只检查暂存内容。

Run `npm run setup:worktree` first in a new worktree. It copies a missing `.env` from the main checkout, installs dependencies when needed and checks the native SQLite module. / 新工作树先运行 `npm run setup:worktree`。它从主检出补齐缺失的 `.env`，按需安装依赖，并检查 SQLite 原生模块。

Setup and both scoped test commands check the Node.js major version against `.nvmrc`. On mismatch, switch with `fnm use` or `nvm use`, or run the printed `fnm exec` command, which keeps your original arguments. / 初始化和两个定向测试命令都会核对 `.nvmrc` 要求的 Node.js 主版本。不匹配时用 `fnm use`、`nvm use` 切换，或直接运行提示中的 `fnm exec` 命令（保留原有参数）。

```bash
npm run test:changed     # Since the merge base with origin/main / 按与 origin/main 的合并基点选测
npm run test:related -- src/web/v2g/src/lib/utils.ts  # By source file / 按源文件选测
npm run typecheck:web    # Example: web source changes / 示例：Web 源码改动
npm run test:watch       # Run tests in watch mode / 监听模式运行测试
npm run smoke:db         # Database smoke test (SQLite) / 数据库冒烟测试（SQLite）
npm run smoke:db:mysql   # MySQL smoke test / MySQL 冒烟测试
npm run smoke:db:postgres # PostgreSQL smoke test / PostgreSQL 冒烟测试
```

Vitest chooses the worker count for scoped tests by default. Set `METAPI_TEST_WORKERS` to override. Pass Vitest options after a separate `--`, e.g. `npm run test:related -- src/web/v2g/src/lib/utils.ts -- --reporter=verbose`. / 定向测试默认由 Vitest 决定并行度，可用 `METAPI_TEST_WORKERS` 调整。示例中第二个 `--` 后的参数原样传给 Vitest。

### Database / 数据库

```bash
npm run db:generate      # Generate Drizzle migration files / 生成 Drizzle 迁移文件
npm run db:migrate       # Run database migrations / 运行数据库迁移
npm run schema:generate  # Generate schema artifacts / 生成 schema 构件
```

## 界面设计与组件复用

界面开发只在 2.x（`src/web/v2g`）进行，写法见 [V2g README](./src/web/v2g/README.md)。1.x（`src/web` 下的页面）以安全修复为主，不接收新功能和界面改进。

优先复用现有组件和样式。交付前在浏览器里用本地合成数据检查明暗主题和窄屏。

## Project Structure / 项目结构

[Project structure](docs/en/project-structure.md) / [项目结构与文件放置规则](docs/project-structure.md)

## Pull Request Guidelines / Pull Request 指南

### Before Submitting / 提交之前

1. **Keep PRs focused and small** / **保持 PR 专注且小巧**
   - One feature or fix per PR, including the server, UI, test and doc changes it needs / 每个 PR 一个功能或修复，它需要的服务端、界面、测试和文档改动放在一起
   - Split large changes into multiple PRs / 将大型更改拆分为多个 PR

2. **Write tests** / **编写测试**
   - Update tests for behavior changes / 为行为变更更新测试
   - Add a test when it would catch a real regression that types, lint and existing tests miss. See [AGENTS.md](./AGENTS.md#测试写法). / 新测试要能拦住类型、lint 和已有测试发现不了的真实回归，标准见 [AGENTS.md](./AGENTS.md#测试写法)

3. **Update documentation** / **更新文档**
   - Update README if adding user-facing features / 如果添加面向用户的功能，请更新 README
   - Update docs/ for configuration or API changes / 配置或 API 更改请更新 docs/
   - Comment only what the code cannot show, such as the reason for a constraint / 注释只写代码看不出来的内容，例如约束的原因

4. **Run checks** / **运行检查**
   - In a new worktree, run `npm run setup:worktree` and resolve any Node.js version mismatch first. / 新工作树先运行 `npm run setup:worktree`，按提示解决 Node.js 版本不匹配。
   - Run `npm run test:changed` or `npm run test:related -- <file>` plus the relevant type check. / 运行 `npm run test:changed` 或 `npm run test:related -- <文件>`，并按改动范围运行 `npm run typecheck:web`、`npm run typecheck:web:test`、`npm run typecheck:server` 或 `npm run typecheck:desktop`。
   - Schema changes: use isolated databases for `npm run smoke:db` and the `test:schema:parity`, `test:schema:upgrade` and `test:schema:runtime` scripts. / schema 更改：使用隔离测试库补跑数据库冒烟、结构一致性、升级和运行时初始化检查。
   - Architecture / repo drift changes: `npm run repo:drift-check` / 架构与仓库漂移检查：`npm run repo:drift-check`
   - Leave the full suite and builds to CI. / 全量测试和构建交给 CI。

5. **Follow code style** / **遵循代码风格**
   - Use TypeScript for type safety / 使用 TypeScript 确保类型安全
   - Follow existing code patterns / 遵循现有代码模式
   - Follow repo-level engineering rules in `AGENTS.md` / 遵循仓库根目录 `AGENTS.md` 中的工程规则
   - Keep functions small and focused / 保持函数小而专注

### Describing the PR / 描述 PR

Follow the [template](.github/pull_request_template.md) and delete sections that do not apply. / 按[模板](.github/pull_request_template.md)填写，用不上的小节直接删掉。

- **Problem first.** Say in a sentence or two who hits it and what should happen instead, then how you fixed it. / **先写问题。** 用一两句话说清谁会遇到、应该怎样，再写怎么改。
- **Show that it works.** "Tests pass" is not enough. Say what you did and what you saw. For a bug, show that it reproduces before the fix and not after. / **证明它有效。** 只写“测试通过”不够，要写做了什么、看到了什么。修 bug 时说明修复前能复现，修复后不再出现。
- **UI changes need before and after images,** plus a short video when motion or timing matters. Use synthetic data and upload the files to the PR instead of committing them. / **界面改动附前后对比图，** 涉及动效或时序时附短视频。只用合成数据，直接上传到 PR，不提交到仓库。
- **Say what you did not check.** / **写明没有验证的部分。**
- **Credit AI assistance.** End the PR with a sentence or two naming who wrote or reviewed the change. Include each model, reasoning effort and tool from the session records. Update the credit if others contribute later. / **注明 AI 协助。** 在 PR 正文末尾用一两句话写清谁编写、谁复核。按会话记录写出各自的模型、推理强度和工具。后续有人接手或复核时，更新这句话。

### Commit Messages / 提交信息

PR titles and hand-written commits start with a bracketed type, followed by the change users will see in plain language, not how it was implemented. PRs are squash-merged, so the PR title becomes the commit subject on `main`. Archive and journal commits generated by Trellis scripts keep their own format. / PR 标题和手写的提交以方括号类型开头，后面用大白话写使用者会看到的变化，不写实现方式。PR 使用 squash 合并，标题会成为 `main` 上的提交信息。Trellis 脚本生成的归档和日志提交保持原格式。

Types / 类型: `[feature]`、`[fix]`、`[docs]`、`[refactor]`、`[perf]`、`[test]`、`[ci]`、`[chore]`

```
[fix] 区分目录请求失败和有效空列表
[docs] 更新 Docker 部署说明
```

If AI helped write or edit a change, end each affected commit message with one line per combination of coding tool, provider, model and reasoning effort. Use the actual values from the session. Keep these lines when squashing. / 用 AI 编写或修改内容时，必须在每条相关提交信息末尾署名。按会话记录填写编码工具、供应商、模型和推理强度，每种组合一行。Squash 合并时保留署名。

```text
assisted-by: {agent_name}: {provider}/{model} ({reasoning_effort})
```

Example / 示例

```text
assisted-by: codex: openai/gpt-6.3-astra (max)
```

### What Not to Commit / 不要提交的内容

- Runtime data: `data/`, `tmp/` / 运行时数据：`data/`、`tmp/`
- Environment files: `.env` (only `.env.example` is tracked) / 环境文件：`.env`（仅跟踪 `.env.example`）
- Build artifacts: `dist/`, `node_modules/` / 构建产物：`dist/`、`node_modules/`
- IDE-specific files (unless beneficial to all contributors) / IDE 特定文件（除非对所有贡献者有益）

## 版本与发布维护

开发从 `main` 创建 `feature/`、`fix/` 或 `chore/` 短期分支，经 PR 检查后合入。
1.x 从 `release/1.4.x` 发版，以安全修复为主；`release/1.3.x` 保留给仍需维护的 1.3 系列。
服务端代码同源，安全修复要同时进入 `main` 和受影响的维护分支。
新功能和开发版使用 `main`，不再以长期 `dev` 分支承载另一套历史。

发布前更新 `package.json` 与 `package-lock.json` 的版本，运行质量检查，再对该提交打 tag：

| 类型 | 版本与 tag | GitHub Release | 容器标签 |
| --- | --- | --- | --- |
| 正式版 | `1.4.0` / `v1.4.0` | 正式 Release | `v1.4.0`，最高正式版可更新 `latest` |
| 开发版 | `1.4.1-dev.1` / `v1.4.1-dev.1` | prerelease | `v1.4.1-dev.1` |

`N` 从 1 开始，每次发布递增。发布后的 tag 和资产不改写；修复需使用新版本。
`release.yml` 验证 tag 与包版本一致，并在 AMD64/ARM64 原生 Linux 环境构建、冒烟。
服务器校验清单由 GitHub Actions OIDC 签名，全部资产上传到草稿后才公开。
Release 公开后由 `promote-release.yml` 合并多架构镜像标签，最后更新 Docker `latest` 和 GitHub Latest。
开发版不会标记为 GitHub Latest，也不会推进 Docker `latest`。
应用内双渠道适用于服务器更新；Electron 的自动更新有独立机制。

数据库变化必须同步 Drizzle schema、SQLite migration 与生成的多方言契约。
制品记录结构指纹与迁移 SQL 哈希；历史迁移不得改写。相同契约支持版本双向切换，
新增迁移只允许前进。数据库已升级后，切回旧契约需要运维恢复匹配的数据备份。

## Platform Adapters / 平台适配器

If you're adding support for a new AI API platform / 如果您要添加对新 AI API 平台的支持:

1. Create adapter in `src/server/services/platforms/` / 在 `src/server/services/platforms/` 中创建适配器
2. Implement required interfaces: login, balance, models, proxy / 实现必需接口：登录、余额、模型、代理
3. Add platform tests / 添加平台测试
4. Update documentation with platform details / 更新文档说明平台详情

## Windows Development Notes / Windows 开发注意事项

- Use `restart.bat` to restart dev server (clears port locks) / 使用 `restart.bat` 重启开发服务器（清除端口锁定）
- Use PowerShell `Copy-Item` instead of `cp` / 使用 PowerShell 的 `Copy-Item` 而不是 `cp`
- If Node.js upgrade breaks scripts, run `npm install` again / 如果 Node.js 升级导致脚本损坏，请重新运行 `npm install`

## Getting Help / 获取帮助

- 📖 [Documentation](https://metapi.cita777.me) / [文档](https://metapi.cita777.me)
- 💬 [GitHub Discussions](https://github.com/cita-777/metapi/discussions) / [GitHub 讨论区](https://github.com/cita-777/metapi/discussions)
- 🐛 [Issue Tracker](https://github.com/cita-777/metapi/issues) / [Issue 跟踪](https://github.com/cita-777/metapi/issues)

## License / 许可证

By contributing, you agree that your contributions will be licensed under the [MIT License](LICENSE).

通过贡献，您同意您的贡献将根据 [MIT 许可证](LICENSE) 授权。
