### 修复

- 支持新版 New API（含 AnyRouter）`nap_` 开头的访问令牌，用它更新连接不再超时。
- 新版 New API 的令牌列表只返回打码的 Key，同步时会自动读取完整 Key。
- 把访问令牌填进 API Key 时会说明原因，并可以直接改用站点级访问令牌。
- “Session / Cookie”改名为“站点级访问令牌”，并说明它和 API Key 各能做什么。
