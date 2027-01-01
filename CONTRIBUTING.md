# Contributing / 贡献指南

Thank you for your interest in contributing to Metapi! / 感谢您对 Metapi 项目的贡献！

Metapi is a meta-aggregation layer for AI API platforms (New API, One API, OneHub, etc.), providing unified proxy, intelligent routing, and centralized management.

Metapi 是 AI API 聚合平台（New API、One API、OneHub 等）的元聚合层，提供统一代理、智能路由和集中管理。

## Before You Start / 开始之前

- Search [issues](https://github.com/cita-777/metapi/issues) and [pull requests](https://github.com/cita-777/metapi/pulls) for related work. A short description is enough to start a report. Include your version and steps when you have them. / 可以先搜索相关 Issue 和 PR。反馈问题时先说明遇到了什么，知道版本和复现步骤时再补充。
- Small fixes can go straight to a PR. For larger changes, consider discussing the trade-offs first. / 小修复可以直接开 PR。影响面较大的改动，建议先讨论取舍。
- Keep credentials, deployment addresses and real user data private. Follow [SECURITY.md](SECURITY.md) for private reports. / 请勿公开凭据、部署地址和真实用户数据。安全问题按[安全政策](SECURITY.md)私下报告。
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

本地安装依赖时自动启用 Git hook，也可运行 `npm run prepare`。设置 `METAPI_SKIP_GIT_HOOKS=1` 可跳过本次安装，已启用的 hook 仍会生效。各工作树共享 `core.hooksPath`，已有自定义路径会保留。提交只校验暂存的 changelog 片段，仓库边界由 CI 检查。

Run `npm run setup:worktree` first in a new worktree. It copies a missing `.env` from the main checkout, installs dependencies when needed and checks the native SQLite module. / 新工作树先运行 `npm run setup:worktree`。它从主检出补齐缺失的 `.env`，按需安装依赖，并检查 SQLite 原生模块。

Use `fnm use` or `nvm use` to match CI. The supported Node.js range is in `package.json`. / 用 `fnm use` 或 `nvm use` 可切换到与 CI 一致的 Node.js 版本，支持范围见 `package.json` 的 `engines`。

```bash
npm run test:changed     # Since the merge base with origin/main / 按与 origin/main 的合并基点选测
npm run test:related -- src/web/v2g/src/lib/utils.ts  # By source file / 按源文件选测
npm run typecheck:web          # Web source / Web 源码
npm run typecheck:server:test  # Optional check for server tests and fixtures / 按需检查服务端测试与夹具
npm run test:watch       # Run tests in watch mode / 监听模式运行测试
npm run smoke:db         # Database smoke test (SQLite) / 数据库冒烟测试（SQLite）
npm run smoke:db:mysql   # MySQL smoke test / MySQL 冒烟测试
npm run smoke:db:postgres # PostgreSQL smoke test / PostgreSQL 冒烟测试
```

Vitest chooses the worker count for scoped tests by default. Set `METAPI_TEST_WORKERS` to a positive integer or override it for one run with `npm run test:related -- src/web/v2g/src/lib/utils.ts -- --maxWorkers=2`. / 定向测试默认由 Vitest 决定并行度，可将 `METAPI_TEST_WORKERS` 设为正整数。示例中第二个 `--` 后的参数原样传给 Vitest，显式指定的并行度优先。

### Database / 数据库

```bash
npm run db:generate      # Generate Drizzle migration files / 生成 Drizzle 迁移文件
npm run db:migrate       # Run database migrations / 运行数据库迁移
npm run schema:generate  # Generate schema artifacts / 生成 schema 构件
```

## 界面设计与组件复用

2.x 的开发服务、演示、服务器和桌面包都使用 [V2g](./src/web/v2g/README.md)。构建前会检查根包版本。维护 1.x 时请使用对应的发行分支。

优先复用现有组件和样式。交付前在浏览器里用本地合成数据检查明暗主题和窄屏。

## Project Structure / 项目结构

[Project structure](docs/en/project-structure.md) / [项目结构与文件放置规则](docs/project-structure.md)

## Pull Request Guidelines / Pull Request 指南

### Before Submitting / 提交之前

- Keep related code, tests and docs together. Add regression coverage where the current checks would miss a failure. / 一个 PR 解决一个问题，相关代码、测试和文档一起提交。现有检查会漏掉真实回归时再补测试。
- Update the relevant guide when usage changes. Add a [changelog fragment](changelog.d/README.md) for user-visible changes. / 用法有变化时更新相应文档。用户能感知的变化需要[发布说明片段](changelog.d/README.md)。
- Run the [checks relevant to the change](AGENTS.md#验证) locally. CI handles full tests and builds. / 本地按[改动范围选测](AGENTS.md#验证)，全量测试和构建交给 CI。

### Describing the PR / 描述 PR

Use the [PR template](.github/pull_request_template.md) in Chinese. State who is affected, what changes, what you verified and what remains untested. For fixes, compare the same input before and after. / 按[模板](.github/pull_request_template.md)用中文说明影响、改动、实测结果和未验证的部分。修复问题时用相同输入对照改前和改后。

- For changes to billing, credentials, migrations or upgrades, explain failure and recovery. / 涉及计费、凭据、迁移或升级时，说明失败的影响和恢复办法。
- Show visible UI changes with before and after images. Use a short video for motion or timing. Use synthetic data and attach files to the PR. / 界面外观有变化时附前后对比图，涉及动效或时序时附短视频。只用合成数据，直接附在 PR 中。
- If AI helped, end the PR with the roles, models, reasoning efforts and tools used. Update the credit when others contribute. / 有 AI 参与时，末尾注明分工、模型、推理强度和工具。后续有人接手或复核时更新署名。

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
| 正式版 | `2.0.0` / `v2.0.0` | 正式 Release | `v2.0.0`，最高正式版可更新 `latest` |
| 开发版 | `2.0.1-dev.1` / `v2.0.1-dev.1` | prerelease | `v2.0.1-dev.1` |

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
