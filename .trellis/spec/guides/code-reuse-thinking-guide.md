# 如何判断能否复用

先找到维护同一行为的实现，再比较输入、失败语义和调用层。修改共同行为时检查同一子系统的相邻调用点，避免顺手改动无关功能（`AGENTS.md:9`、`AGENTS.md:11`、`AGENTS.md:14`）。

## 同名需求可能有不同语义

| 场景 | 选择 | 依据 |
| --- | --- | --- |
| 服务端接收数值 | `asFiniteNumber` 只接受有限数值；`parseFiniteNumber` 可解析完整数字字符串；`parseFloatPrefix` 允许数字后有其他字符。 | `src/server/shared/numbers.ts:4`、`src/server/shared/numbers.ts:8`、`src/server/shared/numbers.ts:13`、`src/server/shared/numbers.test.ts:16` |
| 前端表单与指标 | 字符串表单值用 `parseNumberInput`。已解析的指标用 `toFiniteNumber`。同一个数字字符串传给后者会得到兜底值。 | `src/web/numberFormat.test.ts:19`、`scripts/dev/repo-drift-check.ts:104` |
| 请求头读取 | 先区分单值、多值与响应头，查 `getHeaderValue`、`getHeaderValues` 和 `getResponseHeader`。回归覆盖大小写重复键、空值与查找顺序。 | `src/server/shared/headers.ts:30`、`src/server/shared/headers.ts:36`、`src/server/shared/headers.ts:48`、`src/server/shared/headers.test.ts:5` |

## 抽取到哪一层

- 服务端值判断、日期、并发和错误复用 `src/server/shared/` 下的实现，例如 `isRecord`、`asIsoDateTime`、`mapWithConcurrency` 和 `errorMessage`。数据库 SQL 工具留在数据库层（`src/server/shared/values.ts:1`、`src/server/shared/dateTime.ts:1`、`src/server/shared/async.ts:5`、`AGENTS.md:36`）。检查 `server-shared-helper-owner` 与 `web-shared-helper-owner`（`scripts/dev/repo-drift-check.ts:78`、`scripts/dev/repo-drift-check.ts:98`）。
- 跨页面复用先抽领域组件。`src/web/pages/Accounts.tsx:34` 导入 `TokensPanel` 是守卫已登记的历史依赖，新增页面仍遵守顶层页面不能相互导入的规则（`scripts/dev/repo-drift-check.test.ts:62`、`AGENTS.md:67`）。
- 跨层传递同一字段时，先追溯类型和数据投影。参见 [站点视图示例](cross-layer-thinking-guide.md)。
