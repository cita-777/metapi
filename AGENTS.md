# Metapi

Metapi 是 AI 中转站的中转站。用户把分散在 New API、Sub2API、官方 API 和订阅授权里的账号交给它，换来一个入口、一个 Key，以及自动的模型发现、选路、重试、记账和签到。它由用户自己部署，每天承接真实请求和真实花费。

这几件事不能让步：

- **不重复花钱，不算错账。** 一次尝试只结算一次。会花钱或在上游留下记录的写操作，结果不明时不自动重发。用量未知就写未知，不能写成 0。
- **如实转述上游。** 上游没有明确完成，就不能给客户端补一个成功的结尾。平台不支持的能力不能靠默认实现显得支持。
- **守住凭据。** 上游 Key、会话和令牌不进日志、错误提示、事件和调试记录。
- **能放心升级。** 用户的数据库会跨很多版本。升级失败时数据不能丢，能安全切回就切回，不能就停下说明原因。已发布的迁移、tag 和资产不改写。
- **尊重用户的选择。** 同步、刷新和重建不能改掉用户手动停用、改名或指定的内容。

## 怎么用这份文档

这里写的是默认做法和从代码里不容易看出来的约束，不是必须逐条执行的清单。具体实现以代码、类型和测试为准。

- 用户当前的要求优先。规则和任务冲突时，先说清楚冲突和影响，再由用户决定。
- 先弄清真正的限制，再选能满足它的最简单做法。已有的复杂度不是保留它的理由，也不要为了显得完整增加机制、配置或兜底。
- 改动聚焦在一件事上。修 bug 时查一下同一原因是否还出现在别处，一起修掉；无关的问题在回复里提一句，不顺手改。
- 发现文档和代码不一致，以代码为准，并修正或删掉那段文档。
- 任务直接做。只有用户点名，或工作需要跨会话接续时，才用 [Trellis 任务](.trellis/workflow.md)记录计划和进度。

## 容易造成损失的操作

- **数据库。** 测试和迁移验证只用临时库。不要用开发者的 `data/` 或 `.env` 指向的库跑会写入的脚本。已发布的迁移有 SQL 哈希，只能追加，不能改写。
- **真实数据。** 部署地址、令牌、真实数据库内容和含真实数据的截图，不进入仓库、提交、PR 和 issue。对外的截图只用合成数据；用脱敏副本验收 V2g 时，截图和报告只留在本机临时目录。
- **真实上游。** 自动化测试使用回环 mock。会花钱、签到、建 Key 或删 Key 的真实请求，只在用户明确要求时发出。
- **发布。** 推送 tag、发布 Release 和更新镜像标签由维护者确认后执行。
- **提交检查。** hook 失败时修复原因，不用 `--no-verify`。

## 改到所有受影响的地方

最常见的缺陷是走过的那条路径改对了，其他入口漏了。收尾前对照一遍，和这次改动无关的跳过：

- **管理端只开发 V2g。** 代码在 `src/web/v2g`。`src/web` 下的 1.x 页面以安全修复为主，不加功能、不改界面，也不用跟着 V2g 同步。两套共用服务端和 `src/web/api.ts`，改接口时不能弄坏 1.x 还在用的部分。
- **四种对话协议。** Chat Completions、Responses、Messages、Gemini，各有流式和非流式，Responses 还有 WebSocket。
- **三种数据库。** SQLite、MySQL、PostgreSQL。
- **三种运行方式。** Docker、服务器安装包、Electron 桌面端。
- **两种语言。** 界面文案和 README 都有中英文。
- **反向操作。** 能停用就要能恢复，也要能看出当前状态。
- **发布说明。** 用户能感知的改动在 [`changelog.d/`](changelog.d/README.md) 加一个片段。

## 代码在哪里

| 目录 | 职责 |
| --- | --- |
| `src/server/routes/` | 注册接口、解析请求、委派。协议转换、重试、计费和持久化放在下层 |
| `src/server/proxy-core/` | 一次代理请求的编排：选通道、回退、恢复、流的生命周期、记账 |
| `src/server/transformers/` | 协议之间的纯转换，不知道路由、授权和通道 |
| `src/server/services/` | 业务服务。站点探测和管理能力看 `platforms/` 的适配器，协议、文件和订阅授权各有自己的能力声明 |
| `src/server/db/` | 结构定义、迁移和三种方言的生成产物 |
| `src/shared/` | 服务端和网页共用的契约与纯函数 |
| `src/web/v2g/` | 2.x 管理端，界面开发都在这里 |
| `src/web/` | 两套管理端共用的请求、会话和领域逻辑，以及只做安全修复的 1.x 页面 |
| `src/desktop/` | Electron 主进程 |

分层的目的是让每种行为只有一个负责的地方。`npm run repo:drift-check` 会检查导入方向和重复的工具函数，报错信息里写了应该用哪个实现，不必提前记住。更细的文件放置规则见[项目结构](docs/project-structure.md)。

## 验证

- 新工作树先运行 `npm run setup:worktree`。Node.js 主版本以 `.nvmrc` 为准。
- 改动过程中用 `npm run test:changed` 或 `npm run test:related -- <文件>`，再按范围选 `typecheck:web`、`typecheck:web:test`、`typecheck:server`、`typecheck:desktop`。全量测试和构建由 CI 负责。
- 提交时 hook 会运行漂移检查，它扫描整个工作树，未暂存的改动也算在内。
- 改表结构按[数据库说明](src/server/db/AGENTS.md)补跑结构检查。改代理的跨层行为跑一次[黑盒 E2E](src/server/proxy-core/AGENTS.md)。
- 界面改动在浏览器里实际走一遍，看有数据、长文本、窄屏和深色模式下的样子。
- 回复里说明跑了什么、结果如何、哪些没有验证。

## 测试写法

验证过不等于要留下测试。值得留下的测试能拦住类型、lint 和已有测试发现不了的真实回归，而且用户会遇到这个问题，或者它关系到计费、鉴权、数据迁移、凭据和升级。一个都不加也可以，优先扩充已有用例。

- 纯转换、计费和迁移写单测。从下游请求到日志计费的跨层行为写集成或黑盒 E2E。
- 断言用户或调用方能观察到的结果。UI 测试看文本、角色和可用状态，不看 `className` 和布局。
- 等待用 fake timers、`vi.waitFor` 或事件，不用固定时长，也不靠调大超时修复不稳定的测试。
- 不新增 `react-test-renderer` 用法。

## 文档

大多数代码改动不需要改内部文档，代码自己能说明的不必再写一遍。

- `.trellis/spec/` 只写三类内容：决定和理由、跨模块的约束、从代码里很难发现的坑。动笔前先问：没有这段话，维护者会做错什么？
- 不写函数签名、字段清单、错误矩阵、超时数值、行号和测试文件名，不复述流程，不把 PR 摘要追加进去。这些内容会过期，过期后比没有更误导人。
- 决定变了就改写或删除原文，不在后面追加一段。只影响一处的原因写在代码注释里。
- 开发文档用简体中文，命令、路径、符号和配置字段保持原文。`README.md` 用英文，中文版是 `README_CN.md`。`docs/` 面向使用者，讲怎么完成一件事；`docs/en/` 由[翻译流程](docs/translation.md)生成。
- 计划和调研笔记放 `docs/plans/`，不提交。

## PR 与分支

- 分支用 `feature/`、`fix/`、`chore/` 等前缀，不用工具名。
- 标题是方括号类型加一句大白话，写使用者会看到的变化，内部改动写达到的效果，不写实现方式，例如 `[fix] 事件记录实际发生时间`。类型有 `[fix]`、`[feature]`、`[docs]`、`[refactor]`、`[perf]`、`[test]`、`[ci]`、`[chore]`。使用 squash 合并，PR 标题会成为 `main` 上的提交标题。
- 写 PR 前，查看本分支相对目标分支的改动和本次验证记录，按[模板](.github/pull_request_template.md)用中文写。先说谁在什么情况下遇到问题，再说改完的效果。只保留相关小节，删掉模板提示和示例。
- 对照[受影响的地方](#改到所有受影响的地方)检查相似入口，说明哪些一起改了，哪些不用改及原因。验证时写清做了什么、看到了什么。修 bug 时用相同输入对照改前和改后。只读过代码或没跑过的场景要明说。
- 用 AI 编写或修改内容时，必须在每条相关提交信息和 PR 描述的末尾按 `assisted-by: {agent_name}: {provider}/{model} ({reasoning_effort})` 署名。按会话记录填写工具、供应商、模型和推理强度，每种组合一行。例如 `assisted-by: codex: openai/gpt-6.3-astra (max)`。协作时在 PR 署名前说明谁编写、谁复核。Squash 合并时保留署名。
- 一件事一个 PR，这件事需要的服务端、界面、测试和文档放在一起。没有用户可见变化时，不加 changelog 片段，由 `no-changelog` 标签说明。
- 评审意见先对照代码核实。成立的就修，不成立的写明理由再关闭。

## 先读什么

改动落在下面的领域时先读对应文档。小改动直接看代码即可。

| 领域 | 文档 |
| --- | --- |
| 协议转换、流式输出 | [transformers/AGENTS.md](src/server/transformers/AGENTS.md)、[协议转换](.trellis/spec/backend/transformers.md) |
| 代理编排、重试、模型列表、请求解压 | [proxy-core/AGENTS.md](src/server/proxy-core/AGENTS.md)、[代理编排](.trellis/spec/backend/proxy-runtime.md) |
| 用量、计费、代理日志 | [日志与计费](.trellis/spec/backend/logging-guidelines.md) |
| 平台适配、模型发现、上游 Key | [平台接入](.trellis/spec/backend/platform-integration.md) |
| 账号身份、令牌同步、签到、选路 | [账号与路由](.trellis/spec/backend/account-routing-contracts.md) |
| 表结构、迁移、统计投影 | [db/AGENTS.md](src/server/db/AGENTS.md)、[数据库](.trellis/spec/backend/database-guidelines.md) |
| 应用内更新、回滚 | [更新中心](.trellis/spec/backend/update-center-local-upgrade.md) |
| 发版 | [升级安全](.trellis/spec/backend/release-upgrade-safety.md)、[版本与发布维护](CONTRIBUTING.md#版本与发布维护)、[metapi-release](.agents/skills/metapi-release/SKILL.md) |
| V2g 管理端 | [v2g/AGENTS.md](src/web/v2g/AGENTS.md)、[v2g/README.md](src/web/v2g/README.md) |
| 连接、令牌、路由页的筛选与批量 | [连接与路由筛选](.trellis/spec/frontend/account-route-controls.md) |
| 品牌、官网 | [品牌与官网](.trellis/spec/frontend/brand-presentation.md) |
