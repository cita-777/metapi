# 工程漂移检查

仓库的分层与依赖规则见 [AGENTS.md](https://github.com/cita-777/metapi/blob/main/AGENTS.md)。

## 检查范围

`npm run repo:drift-check` 运行 `scripts/dev/repo-drift-check.ts`，与 CI 使用相同的规则：

- `transformers` 对 `routes/proxy` 的导入。
- `proxy-core/surfaces` 中绕过 `readRuntimeResponseText()` 的 `.text()` 调用。
- `proxy-core` 对 `routes/proxy` 的导入。
- 管理端顶层页面之间的直接导入。

## 已知技术债

后两项检查按文件维护例外名单。名单内命中的依赖记为 `tracked_debt`，仍显示在报告中；其他命中记为 `violation`，使检查失败。Actions 中的 **Harness Drift Report** 定期归档检查结果，供维护者跟踪清理进度。
