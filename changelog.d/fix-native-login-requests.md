### 修复

- 在「OAuth 管理」按站点开启「原文转发」后，Codex 同账号的 HTTP 和 WebSocket 请求、Antigravity 同项目的原生请求可以保留客户端正文。切换设置不会启用已停用的站点或账号。
- 修复公开 Gemini 和 Antigravity 原生生成命中 Payload 规则后仍未执行改写的问题。
