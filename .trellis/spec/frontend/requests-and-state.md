# 管理请求、会话与资源刷新

## 共享请求层

两套管理端的已认证请求统一经过 `src/web/api.ts:754`。原版账户页调用 `getAccountsSnapshot`，V2g 工作区通过 `useDomainResource` 给 `getWorkspaceInfo` 传递取消信号（`src/web/pages/Accounts.tsx:221`、`src/web/v2g/src/app/AppShell.tsx:69`）。会话由 `getAuthSession` 读取，安装级偏好由 `clearAppInstallationState` 统一清理；一般管理页面及 V2g 不另存业务快照，例外是原版 `ModelTester` 会将消息和文件持久化到 `localStorage` 并在重新挂载时恢复（`src/web/authSession.ts:106`、`src/web/appLocalState.ts:12`、`src/web/v2g/README.md:29`、`src/web/pages/ModelTester.tsx:726-748`、`src/web/pages/ModelTester.tsx:870-876`）。

| 变化 | 必须保留的行为 |
| --- | --- |
| 调整超时 | `timeoutMs` 默认 30 秒，设为零只禁用业务计时。用户取消仍生效，监听仍要释放（`src/web/apiTransport.ts:76`、`src/web/apiTransport.ts:131`、`src/web/api.test.ts:403`）。 |
| 调整响应体读取 | `withApiResponse` 在结束时清理上下文。文件请求收到响应头后仍要覆盖正文读取超时（`src/web/apiTransport.ts:188`、`src/web/apiTransport.ts:198`、`src/web/api.test.ts:414`）。 |
| 切换会话 | 校验 `isCurrentAuthSession`，阻止旧请求继续提交事件或影响新会话。覆盖退出、事件间切换和延迟失败（`src/web/api.ts:80`、`src/web/api.test.ts:382`、`src/web/api.test.ts:473`、`src/web/api.test.ts:494`）。 |

## 站点原始内容开关

两个站点编辑器共用布尔字段 `preserveOriginalContent`，展示「同协议时保留原始内容」。新版入口位于「代理和请求头」。两端共用 `domain/siteConnection.ts` 的 `originalContentHint` 和英文词条。说明须写明仅普通 API Key 且上下游协议一致时可保留请求和响应，映射后客户端看到上游模型名，不补流结束标记或用量参数，费用可能缺失。[请求](../backend/proxy-runtime.md#同协议保留原始请求)与[响应](../backend/proxy-runtime.md#同协议保留原始响应)分别判定，站点仍只有一个开关。

- `POST /api/sites` 可选，`PUT /api/sites/:id` 省略保留旧值。普通站点接口与 `?view=management` 投影读回同一字段。启用传 `{"preserveOriginalContent":true}`，关闭要显式传 `false`。字符串 `"true"`、数字和 null 返回 400。
- `sites.preserve_original_content` 非空，默认 false。旧库升级和旧备份缺项均为关闭。新备份保留显式布尔值，演示记录和新增表单默认关闭。沿用普通站点写权限，不能通过 OAuth 专用写入修改。
- `managementResources.test.ts` 与 `backupService.test.ts` 验证读写、无效类型和新旧备份。原版 `sites.ordinary-writes.test.tsx` 与新版 `resources.test.tsx` 验证控件、提交与回显。两个界面共用英文词条。

## V2g 资源刷新

用 `useDomainResource` 绑定资源与所属领域。加载函数向 API 传递取消信号，变更后用 `invalidateDomains` 指明刷新范围（`src/web/v2g/src/app/domainResources.ts:40`、`src/web/v2g/src/app/domainResources.ts:72`、`src/web/v2g/src/pages/management/resourceQueries.ts:12`）。

验证资源键改变时丢弃旧结果、退出时清空受保护状态、仅刷新相关领域。轮询不能重叠：页面隐藏时仅跳过轮询并保留 `visibilitychange` 监听，恢复可见时检查资源是否过期；监听和定时器在 effect 清理时移除（`src/web/v2g/src/app/domainResources.test.tsx:86`、`src/web/v2g/src/app/domainResources.test.tsx:106`、`src/web/v2g/src/app/domainResources.test.tsx:136`、`src/web/v2g/src/app/domainResources.test.tsx:310`）。
