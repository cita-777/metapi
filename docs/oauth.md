# 🔐 OAuth 连接（当前不支持）

[返回文档中心](/)

---

## 当前状态

当前版本的 Metapi **不支持通过 OAuth 连接 provider 账号**，包括：

- Codex
- Claude
- Gemini CLI
- Antigravity

管理后台不再提供「OAuth 管理」页面，也没有可用的 OAuth 授权、回调或重绑流程。历史文档里出现的 `/api/oauth/*` 接口同样不再作为当前版本的能力。

## 现在怎么接

- 有 API Key 或兼容端点：按 [上游接入](/upstream-integration) 里的普通站点 / API Key 方式接入。
- 只有 provider 订阅账号、没有可用 API Key：当前版本无法完成这类接入，请等待后续版本恢复 OAuth 能力。

## 相关文档

- [上游接入](/upstream-integration)
- [常见问题 FAQ](/faq)
- [配置说明](/configuration)
