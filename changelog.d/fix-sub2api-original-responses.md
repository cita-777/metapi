### 变更

- Sub2API 站点使用普通 API Key 并开启「同协议时保留原始内容」后，原样转发的 Responses 请求保留客户端的流式和保存选项。省略 `store` 时由上游决定是否保存响应，可显式设置 `store: false`。
