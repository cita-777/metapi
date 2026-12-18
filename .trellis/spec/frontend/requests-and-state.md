# 管理请求、会话与资源刷新

## 共享请求层

两套管理端的已认证请求统一经过 `src/web/api.ts:754`。原版账户页调用 `getAccountsSnapshot`，V2g 工作区通过 `useDomainResource` 给 `getWorkspaceInfo` 传递取消信号（`src/web/pages/Accounts.tsx:221`、`src/web/v2g/src/app/AppShell.tsx:69`）。会话由 `getAuthSession` 读取，安装级偏好由 `clearAppInstallationState` 统一清理；一般管理页面及 V2g 不另存业务快照，例外是原版 `ModelTester` 会将消息和文件持久化到 `localStorage` 并在重新挂载时恢复（`src/web/authSession.ts:106`、`src/web/appLocalState.ts:12`、`src/web/v2g/README.md:29`、`src/web/pages/ModelTester.tsx:726-748`、`src/web/pages/ModelTester.tsx:870-876`）。

| 变化 | 必须保留的行为 |
| --- | --- |
| 调整超时 | `timeoutMs` 默认 30 秒，设为零只禁用业务计时。用户取消仍生效，监听仍要释放（`src/web/apiTransport.ts:76`、`src/web/apiTransport.ts:131`、`src/web/api.test.ts:403`）。 |
| 调整响应体读取 | `withApiResponse` 在结束时清理上下文。文件请求收到响应头后仍要覆盖正文读取超时（`src/web/apiTransport.ts:188`、`src/web/apiTransport.ts:198`、`src/web/api.test.ts:414`）。 |
| 切换会话 | 校验 `isCurrentAuthSession`，阻止旧请求继续提交事件或影响新会话。覆盖退出、事件间切换和延迟失败（`src/web/api.ts:80`、`src/web/api.test.ts:382`、`src/web/api.test.ts:473`、`src/web/api.test.ts:494`）。 |

## V2g 资源刷新

用 `useDomainResource` 绑定资源与所属领域。加载函数向 API 传递取消信号，变更后用 `invalidateDomains` 指明刷新范围（`src/web/v2g/src/app/domainResources.ts:40`、`src/web/v2g/src/app/domainResources.ts:72`、`src/web/v2g/src/pages/management/resourceQueries.ts:12`）。

验证资源键改变时丢弃旧结果、退出时清空受保护状态、仅刷新相关领域。轮询不能重叠：页面隐藏时仅跳过轮询并保留 `visibilitychange` 监听，恢复可见时检查资源是否过期；监听和定时器在 effect 清理时移除（`src/web/v2g/src/app/domainResources.test.tsx:86`、`src/web/v2g/src/app/domainResources.test.tsx:106`、`src/web/v2g/src/app/domainResources.test.tsx:136`、`src/web/v2g/src/app/domainResources.test.tsx:310`）。
