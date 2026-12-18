# 平台识别与能力声明

新增平台时一起核对识别、端点偏好、模型发现和管理能力。每项行为都应能追溯到平台声明，避免在多个调用点按名称分支（`AGENTS.md:44`）。

- **别名与识别**。`getAdapter` 先用 `normalizePlatformAlias` 归一化，再查已注册的适配器。别名和 URL 提示见 `src/shared/platformIdentity.js:63`、`src/shared/platformIdentity.js:69`，注册与查找见 `src/server/services/platforms/index.ts:21`、`src/server/services/platforms/index.ts:45`。
- **探测顺序**。`detectPlatform` 优先检查 URL 提示，标题提示只对指定平台有优先权，随后才进入适配器探测。改变顺序时核对未知平台与大小写别名（`src/server/services/platforms/index.ts:67`、`src/server/services/platforms/index.test.ts:47`、`src/server/services/platforms/index.test.ts:52`）。
- **管理能力**。检查继承值是否符合上游行为。例如基类默认关闭签到与签到预设，New API 开启签到，Done Hub 显式关闭。不能据此推断两项能力总是一致（`src/server/services/platforms/base.ts:152`、`src/server/services/platforms/newApi.ts:43`、`src/server/services/platforms/doneHub.ts:6`）。
- **模型发现**。涉及云端模型列表时，先核对注册模块中对应的发现函数，例如 `discoverCodexModelsFromCloud` 和 `discoverClaudeModelsFromCloud`（`src/server/services/platformDiscoveryRegistry.ts:98`、`src/server/services/platformDiscoveryRegistry.ts:130`）。
