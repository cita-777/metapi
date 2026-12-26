### 变更

- **升级会永久删除数据**。停止支持 One API、OneHub、DoneHub、Veloera 和 Gemini CLI 上游。首次升级会清除这些上游在 Metapi 中的配置、账号、凭据、通道和相关历史，旧备份无法重新导入这些类型。仅使用上述通道的模型将不再可用。普通 Gemini API、Antigravity 和下游 Gemini CLI 客户端接口保持独立。
- 「站点与连接」只显示普通连接和站点支持的凭据方式。订阅账号统一到「OAuth 管理」，共享站点在普通页面只允许管理单条连接。

### 修复

- 修复 Sub2API 和 New API 令牌列表只取首页、上游状态未确认时误报删除及失效令牌被选为默认项的问题。
- 按 New API 站点声明的额度单位换算余额和签到奖励，补充密码登录受限时的操作提示。
- 支持按游标读取 OpenAI、Claude 和 Gemini 模型目录，并修复自建 Codex 站点使用 API Key 时的模型发现。
