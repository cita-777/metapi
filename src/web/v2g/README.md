# Metapi v2 管理工作台

`src/web/v2g` 是新版管理端的正式源码入口，使用 React 19、Corbel 无玻璃材质、Base UI / Animate UI 和 Liquid Charts。当根 `package.json` 的发行主版本为 2 时，Vite 从本目录的 `index.html` 加载 `/src/main.tsx`，`@/` 指向 `src/web/v2g/src`；所有依赖和安装脚本由仓库根目录管理。

## 启动与构建

为 v2.x 稳定版或 `2.Y.Z-dev.N` 准备好项目版本后，使用 Node.js 26 在仓库根目录执行以下命令。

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
- `components/liquid-charts` 保留 Liquid Charts 源码、文件头中的许可声明（Liquid Charts Source-Available Licence 1.0，部分内容为 MIT）和上游归属；图表沿用现有适配，不引入玻璃材质。
- `components/shared` 放置跨页面组件，分工见[共享组件](#共享组件)。共享品牌实现继续来自 `src/brand`。
- `state/theme.ts` 与主题 CSS 定义 `mono`、`pastel`、`ocean`、`sage` 四套 Corbel 配色，支持浅色与深色。
- 已认证管理请求统一经过 `src/web/api.ts`，会话与安装级偏好分别由 `authSession.ts` 和 `appLocalState.ts` 管理。页面不创建第二套 Bearer client，不持久化业务快照或额外密钥。

## 页面结构

- 导航和页面标题只在 `components/shared/navigation.ts` 登记。合并或移走页面时，在 `app/routing.ts` 把旧地址和参数转换到新地址；`/accounts` 就是这样转到 `/sites` 或 `/tokens`。
- 页面从上到下是 `PageHeading`、`ResourceFeedback`、最多一块墨色总览（`cb-ink`）、纸面上的列表（`cb-pane`）。墨色总览只放在能帮人一眼看出问题的页面。
- 列表没有表头和分割线。东西（连接、密钥、路由）占两行：名称，下面是几项事实。发生过的事（日志、事件、签到）占一行，依次是时间、图标、名称、来源、说明和结果。
- 点一行或一张卡片只有一个结果：在右边打开它的面板。常用操作直接显示，少用的放进 `RowMenu`、批量操作条或表单的 `FormSection`。
- 仪表盘的“需要处理”只收修好或停用以后就会消失的问题，一样东西一行，同一行给出能修好它的操作。变慢和偶尔失败不进来，也不做“忽略”。
- 图标不垫底框。灯的颜色固定：亮是可用，琥珀是变慢、冷却或警告，红是失败，暗是停用。正常状态不另写文字，但读屏名称或 `title` 里要有。
- 图标的意思也固定：`ExternalLink` 离开应用，`ArrowRight` 去另一页，`ChevronRight` 和 `ChevronLeft` 进出面板的第二层，`ChevronDown` 在原处展开。
- 记录的编辑器用 `useEditorParams` 从地址打开，筛选、搜索和页码用 `address.ts` 里的 hook，刷新、分享和后退时都保持原样。其他页面用链接跳到对应记录，不复制一份编辑器。

## 右边的面板

- 宽屏上面板停在列表旁边，页面给它让出位置，刚才点的那一行留在原处；放不下时盖在页面上。面板写在 `Drawers` 里，换到另一条时外壳不动，只换内容。
- 正在看的那一行放 `OpenMark`，主按钮写 `data-record` 和 `aria-current`。方向键、`RecordSteps` 的上一条和下一条都靠这两个属性找到记录。
- 名称在抬头里原地改，用 `Editor` 的 `name`，不在表单里再放一个名称框。
- 内容再多也只有两层：第一层用 `SectionLink` 进去，第二层用 `InnerHeading` 回来。
- 收起的 `FormSection` 用 `summary` 写出已经设置了什么，没有设置时写 `plain`。

## 共享组件

| 用途 | 组件 |
| --- | --- |
| 一次读完的列表、卡片墙 | `Ledger`、`TileWall`：搜索、分段、批量选择和翻页 |
| 服务器分页的记录 | `Feed` 配合 `useFeedState`，可按天分组 |
| 筛选和排序 | `FacetFilter`：收在一个按钮里，生效的条件显示为可清除的标签 |
| 一条记录的更多操作 | `RowMenu`：带 `confirm` 的操作先确认，排在最后 |
| 列表里的开关 | `useSwitches`：先显示结果再保存，没保存上的弹回去，原因由 `RowFailure` 写在这一行 |
| 底部操作条 | `InkDock`：批量操作、未保存的设置 |
| 状态和总览 | `Lamps` 里的 `LampPanel`、`LampBoard`、`LampMatrix`、`LampMeter`、`LineLamp` |
| 面板里的数值和原始记录 | `Specs` 里的 `SpecFigures`、`FactList`、`RawRecord` |
| 金额、时间 | `Money`、`TimeAgo`，一行一条的记录用 `RowTime`；完整值在 `title` |
| 复制 | `CopyButton`、`copyText` |
| 编辑面板 | `Editor`：传入 `draft` 后，有改动才出现保存按钮，没保存就离开时在原处问要不要保存 |
| 表单项 | `Field`、`Choice`、`Toggle`、`TagPicker`、`ModelPicker`；少用的放进 `FormSection` |

`Field` 默认是 `label` 元素，只包一个输入控件。里面是一组按钮时加 `group`，标签旁的小操作用 `action` 传入，否则点标签文字会触发按钮。`Editor`、`Field` 等表单组件在 `ManagementUi.tsx`。

## 生效方式

- 列表和卡片上的开关立即生效，单条操作不弹成功提示。批量启停显示结果，失败项保持选中并逐条说明原因。
- 批量删除下游密钥、重置用量或修改分组和标签时，`runPicked` 每批最多提交 500 把，收到回执后再发下一批。只有本批 `successIds` 中且未列入 `failedItems` 的密钥才会取消选中。请求中断时停止发送，未提交的密钥保持选中。
- 编辑面板里的改动，包括其中的开关和通道档位，点保存才生效。
- 系统设置的各个分区共用一份草稿，改动后底部出现保存条。新增设置项写进 `pages/operations/settingsCatalog.ts`，不在页面里单独保存。

## 文案

- 用短句，句末不加句号；确认框里的完整句子除外。
- 能从标题、按钮或占位文字看懂的不再解释，提示只留不看就会填错的内容。默认值写进占位文字。
- 量词：连接用“个”，通道用“条”，密钥用“把”。不用“·”拼接，不用“→”表示步骤。
- 出错时说明原因和下一步，不直接显示英文错误或 JSON。
- 新增中文文案时在同目录的 `translations.ts` 补上英文，漏了 `src/i18n.coverage.test.ts` 会失败。带变量的句子写成一个模板字符串，不拆成几个 JSX 片段；词条用 `{0}` 表示变量，用 `{0|site|sites}` 区分单复数。
- 站点名、备注这类数据放进 `translate="no"` 的元素；元素上的 `title`、`aria-label` 是界面文案时先用 `t()` 翻译。

## 页面测试

页面测试用 `src/testing/page.tsx` 模拟浏览器和服务端，用 `src/testing/records.ts` 生成合成记录：

```tsx
// @vitest-environment jsdom
setupPageTests();

it('列表里的开关立即生效', async () => {
  server.on({
    'GET /api/downstream-keys': { success: true, items: [downstreamKey({ id: 3, name: '命令行' })] },
    'PUT /api/downstream-keys/:id': { success: true },
  });
  renderPage(<KeysPage />);
  // 操作界面后，断言可见内容和 server.requests('PUT /api/downstream-keys/:id')[0].body
});
```

- `setupPageTests()` 在文件顶层调用一次。界面请求了 `server.on()` 没有准备的接口时，测试会失败并列出接口。
- 返回错误状态用 `reply(409, { message })`；要按请求内容返回时，把值写成函数。
- `server.requests()` 查看请求内容，`server.writes()` 确认没有多发写请求。
- `renderPage` 的 `path` 设置初始地址，`width` 小于 768 时是手机布局，返回的 `address()` 是当前地址。
- `chooseFromMenu`、`confirmWith`、`chooseOption` 和 `copied` 分别用于更多菜单、确认框、下拉选择和剪贴板。
- 懒加载的编辑器在测试文件顶部直接 `import`，避免首次加载超过等待时间。

完整范例见 `src/pages/KeysPage.test.tsx`。

## 双发行线维护

v1.x 从 `src/web/index.html` 加载原版管理端，v2.x 从本目录的 `index.html` 加载 V2g。两个系列均在根地址登录，保留各自的深链接和懒加载页面。共用的管理请求、会话和领域逻辑分别在 `src/web/api.ts`、`src/web/authSession.ts` 与 `src/web/domain` 维护。V2g 入口将专属词典传入共享 i18n provider。

`src/architecture.test.ts` 遍历两个入口的运行时依赖，检查各自的仪表盘、站点与设置页，以及 V2g 的真实 API 和无玻璃材质约束。根目录的 `scripts/dev/v2-web-build.test.ts` 检查稳定版与开发版的入口选择、代理和 React 实例。浏览器交互和发行包验收按当前版本的实际产物执行。
