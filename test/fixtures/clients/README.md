# 代理测试请求从哪里来

[采集脚本](../../scripts/e2e/capture-client-requests.mjs)调用官方客户端，把它们发到本机回环端口的 HTTP 请求与 WebSocket 帧存进 [requests.json](requests.json)。脚本只使用固定的合成输入。HTTP 记录保留方法、路径、认证头名称、协议相关的请求头和正文。视频请求只保留表单字段，回放用 FormData 生成新边界。其余样本用 JSON 正文。采集时丢弃凭据值、机器信息和响应。

| 客户端 | 采集内容 | 协议依据 |
| --- | --- | --- |
| OpenAI Node | Chat Completions、Responses、压缩、文本补全、向量、图片、视频表单与 WebSocket | [SDK](https://github.com/openai/openai-node)、[流式响应](https://developers.openai.com/api/docs/guides/streaming-responses)、[WebSocket](https://developers.openai.com/api/docs/guides/websocket-mode) |
| Anthropic TypeScript | Messages、流式消息、工具往返和计数 | [Messages](https://platform.claude.com/docs/en/api/messages/create)、[流式事件](https://platform.claude.com/docs/en/build-with-claude/streaming) |
| Google Gen AI | 普通生成、流式生成、工具往返和计数 | [SDK](https://github.com/googleapis/js-genai)、[生成接口](https://ai.google.dev/api/generate-content)、[计数接口](https://aistudio.google.com/api-reference/tokens/count-tokens) |

Gemini CLI 的订阅接口有独立的[采集脚本](../../scripts/e2e/capture-gemini-cli.mjs)和[样本](gemini-cli.json)。脚本从官方客户端交给 OAuth 传输层的数据里取出路径、方法与正文。计数的资源名和生成的模型名分别在不同层级。

[Codex HTTP](codex.json) 来自 Codex CLI 0.179.0 使用本地测试提供方发出的请求。[Antigravity](antigravity.json) 来自 agy 1.6.7 的原生流式请求。两个文件只摘取测试提示和相关协议字段，去除工具、环境、系统上下文和身份信息，模型、项目与会话等变量用测试值替换。测试用这些摘录检查转发行为，不能用来比较完整客户端请求的长度。

[读取样本](index.mjs)时按用例替换路由模型、临时密钥和多轮会话的变量。搜索与重排分别按 [Perplexity Search](https://docs.perplexity.ai/api-reference/search-post) 和 [Cohere Rerank](https://docs.cohere.com/v1/reference/rerank) 的请求字段走 Metapi 对应入口。Gemini 计数用例还会按 REST 文档把 SDK 生成的正文放进 `generateContentRequest`。原文转发用例会改变空白和等价的 JSON 转义。兼容性和错误处理用例会改动待验证的字段。上传样本记录 SDK 发出的字段、文件名、MIME 类型和文件字节，回放时由 FormData 生成本次请求的边界。

## 回环上游如何回答

[黑盒测试上游](../upstream/mock-upstream.mjs)用 Node.js HTTP 服务按协议生成 JSON 和 SSE。常规成功场景把 `ok ` 与模型名拼成回复，用量取预设值。Chat 流式请求显式要求用量时才会收到用量帧。其他用例可单独控制缺失用量、断流和错误帧。这些回包用于检查转发和结算，不能证明供应商实际支持某个端点或模型。

## 更新样本

从仓库根目录运行。只在临时目录安装客户端，常规测试直接读取已采集的文件，不需要安装 SDK、配置账号或连接供应商。

```bash
tmp=$(mktemp -d)
npm install --prefix "$tmp" --ignore-scripts --save-exact openai@7.83.0 @anthropic-ai/sdk@1.25.0 @google/genai@3.12.0 ws@8.23.4
env -i HOME="$tmp" PATH="$PATH" node test/scripts/e2e/capture-client-requests.mjs "$tmp" > "$tmp/requests.json"
diff -u test/fixtures/clients/requests.json "$tmp/requests.json"

npm install --prefix "$tmp" --ignore-scripts --save-exact @google/gemini-cli-core@0.74.1
env -i HOME="$tmp" PATH="$PATH" node test/scripts/e2e/capture-gemini-cli.mjs "$tmp" > "$tmp/gemini-cli.json"
diff -u test/fixtures/clients/gemini-cli.json "$tmp/gemini-cli.json"
```

升级时先核对差异，尤其是认证方式、版本头、流式查询参数和工具调用的配对关系。确认后用采集结果更新文件。
