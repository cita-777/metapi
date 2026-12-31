# 🔌 客户端接入

本文档说明如何将下游客户端连接到 Metapi 代理网关。

---

## 通用配置

下游客户端通常只需配置代理地址和访问密钥。

| 配置项 | 值 |
|--------|-----|
| **Base URL** | 按客户端字段行为填写：会自动补 `/v1` 的字段填 `https://metapi.example.com`；要求完整 API URL 的字段填 `https://metapi.example.com/v1` |
| **API Key** | 你设置的 `PROXY_TOKEN` 值，或创建的[下游 API Key](./configuration.md#_3-管理后台「下游密钥」) |

`GET /v1/models` 返回当前下游密钥可见的模型。客户端不会自动读取列表时，手动填入与请求协议相符的模型名或路由别名。

> [!TIP]
> 如果不确定客户端是否自动补 `/v1`，先试根域名，报 404 再改成带 `/v1` 的完整路径。

将示例域名换成你的 Metapi 地址。运行本页的 Bash 示例前，在启动客户端的终端执行以下命令。按提示输入下游密钥，输入时不会回显。

```bash
read -rsp 'Metapi API Key: ' METAPI_API_KEY
printf '\n'
export METAPI_API_KEY
```

## 代理接口 {#支持的接口}

| 接口 | 方法 | 说明 |
|------|------|------|
| `/v1/responses` | POST / GET | 提交 Responses 请求；GET 用于 WebSocket 升级，普通 GET 返回 426 |
| `/v1/responses/compact` | POST | 压缩 Responses 上下文 |
| `/v1/chat/completions` | POST | OpenAI Chat Completions |
| `/v1/messages` | POST | Claude Messages |
| `/v1/messages/count_tokens` | POST | 估算 Claude Messages 输入 token 数 |
| `/v1/completions` | POST | OpenAI Completions（Legacy） |
| `/v1/embeddings` | POST | 向量嵌入 |
| `/v1/rerank` | POST | 按相关性重新排序文档 |
| `/v1/search` | POST | 搜索，支持非流式请求 |
| `/v1/files` | POST / GET | 上传文件、列出文件 |
| `/v1/files/:fileId` | GET / DELETE | 读取文件元信息、删除文件 |
| `/v1/files/:fileId/content` | GET | 读取文件内容 |
| `/v1/images/generations` | POST | 生成图像 |
| `/v1/images/edits` | POST | 编辑图像 |
| `/v1/images/variations` | POST | 预留路由，固定返回 HTTP 400（不支持图像变体） |
| `/v1/videos` | POST | 创建视频生成任务 |
| `/v1/videos/:id` | GET / DELETE | 查询或删除视频任务 |
| `/v1/models` | GET | 列出下游可见的模型 |
| `/v1beta/models`, `/gemini/:geminiApiVersion/models` | GET | 列出 Gemini 模型 |
| `/v1beta/models/*`, `/gemini/:geminiApiVersion/models/*` | POST | Gemini 模型操作，如 `generateContent`、`streamGenerateContent`、`countTokens` |
| `/v1internal:generateContent`, `/v1internal:streamGenerateContent`, `/v1internal:countTokens` | POST | Gemini CLI 生成、流式生成和 token 计数 |

兼容别名 `POST /chat/completions`、`POST /responses` 和 `POST /responses/compact` 分别对应上述同名 `/v1` 接口。

### 旧版补全、向量嵌入和搜索

使用 `/v1/completions`、`/v1/embeddings` 和 `/v1/search` 时，站点 API 基础地址请填写无需跳转的最终地址。遇到跳转、连接中断或本地等待首字节超时，网关不会自动重发。上游明确返回 HTTP 错误时，仍按选路策略处理。非流式请求收到 HTTP 成功状态，但正文中断、缺少有效 JSON 或明确报告失败时，网关返回 502。命中补全失败关键词或空内容规则时也不会再次请求。此时上游可能已经计费，请先核对用量。

旧版补全流开始后，HTTP 状态码无法更改。单候选收到有效的 `finish_reason` 或独立的 `[DONE]` 即可确认结束。多候选需要每个候选都结束。上游明确报告失败或缺少结束标记时，网关记录失败，不补发成功标记。补全与嵌入收到上游 HTTP 成功响应后，即使正文或流最终判定失败，网关仍会按已读取的用量结算一次。

### Gemini 模型列表

`GET /v1beta/models` 和 `GET /gemini/:geminiApiVersion/models` 优先从当前密钥可用的 Gemini 原生站点获取列表。即使其他平台的路由排在前面，也会保留原生站点提供的 `supportedGenerationMethods`、`inputTokenLimit` 等模型字段。列表按密钥权限和可用路由过滤，只配置新模型也能列出模型。

没有可用的原生列表通道，或原生通道都失败且仍可重试时，兼容站点和使用内部模型发现接口的账户通道会根据本地目录返回模型名称和显示名称。没有可用通道时返回 HTTP 503。

可以用 `pageSize` 指定每页数量。响应含 `nextPageToken` 时，下一次请求使用同一密钥和 API 版本，把该值作为 `pageToken` 传回。权限过滤可能使某页的 `models` 为空，只要还有 `nextPageToken` 就可以继续翻页。

翻页请求沿用原通道和上游地址。游标只在签发它的 Metapi 进程内有效，最长保留 10 分钟。游标失效时返回 HTTP 400，来源停用时返回 HTTP 503。遇到这两种情况，请去掉 `pageToken` 重新请求第一页。

### 压缩 JSON 请求体

发送 `Content-Type: application/json` 的代理 POST 请求时，可以用 `Content-Encoding` 声明 `gzip`（也接受 `x-gzip`）、`deflate`、`br`、`zstd` 或 `identity`。例如先用 gzip 压缩、再用 Brotli 压缩时，设置 `Content-Encoding: gzip, br`。网关在鉴权通过后逆序解压，按原有规则校验 JSON，再把未压缩的 JSON 发往上游。

最多声明 4 层编码，上传正文和每层解压结果分别不能超过 20 MiB。超限返回 413，未知编码返回 415，压缩数据损坏、截断或解压后 JSON 无效返回 400。这些错误不会消耗下游密钥的请求次数。文件上传和其他 `multipart/form-data` 请求沿用原有处理方式。

带 `Content-Encoding` 的请求通过鉴权后，上传和解压也受已配置的全局并发上限和请求总超时约束。名额已满会在解压前返回 429，上传超时返回 504。解压和后续转发共用一个并发名额，解压完成后不会重新计时。

网关在解析完成后复查密钥。上传期间令牌改归其他密钥或在全局令牌与托管密钥之间切换时，网关返回 401。密钥已停用、过期或额度耗尽时返回 403。这些请求不会转发或扣次。同一密钥的访问策略有更新时，按最新策略处理。

### Gemini 原生请求

生成和计数接口都接受小驼峰和下划线写法，例如 `systemInstruction` 与 `system_instruction`、`generationConfig` 与 `generation_config`、`functionDeclarations` 与 `function_declarations`。原生转发保留客户端使用的写法。同一层同时提供两种写法时，优先使用小驼峰字段的完整值，只发送一次。函数参数的 schema、调用参数和工具返回值中的自定义键名保持原样。

多轮工具调用中，如果模型返回了 `functionCall.id`，请在对应的 `functionResponse.id` 中传回同一个值。转到 Chat、Messages 或 Responses 上游时，缺少 ID 的结果按函数名和调用顺序配对。同一条消息中的工具结果先发送，文字和图片随后按原顺序发送。

使用 Antigravity 账户生成时，Metapi 会将函数声明中的 `parametersJsonSchema` 或 `parameters_json_schema` 改为 `parameters`，并移除 `safetySettings`。模型名含 `claude` 时，工具调用模式固定为 `VALIDATED`，保留输出上限。其他模型会移除 `generationConfig.maxOutputTokens`。这些规则同样适用于下划线写法。使用普通 Gemini API Key 或调用 `countTokens` 时不会执行这些改写。

调用 `POST /v1beta/models/{model}:countTokens` 时，简单提示可直接提交 `contents`。要把系统指令、工具和生成配置一起交给上游计数，请提交完整的 `generateContentRequest`。按 [Gemini 计数接口约定](https://aistudio.google.com/api-reference/tokens/count-tokens)，两种写法应二选一。同时提交时只使用 `generateContentRequest`。

权限和路由以路径中的模型为准。内部入口 `/v1internal:countTokens` 仍需提供外层 `model`。若嵌套的 `model` 与路由不同，Metapi 会将它改为实际选中的上游模型，并保留原有的 `models/` 前缀写法。

转发到原生上游时，`generationConfig.thinkingConfig` 中的动态预算 `-1` 和等级大小写保持原值。上游可能只返回 `promptFeedback` 而没有候选，客户端应先检查反馈，再读取 `candidates`。

当上游只提供流式回复而客户端请求单个 JSON 时，Metapi 按候选合并回复。每个解码位置的概率都保留，包括重复的 token。每个安全类别只保留最近一次评级。

### 图像生成

`POST /v1/images/generations` 遵循 OpenAI Images API 的 JSON 请求格式。`prompt` 为必填字段，`model` 未填写时使用 `gpt-image-1`；其余图像参数（例如 `size`、`quality`、`background` 和 `output_format`）会随请求透传到实际选中的上游模型。

```bash
curl https://metapi.example.com/v1/images/generations \
  -H "Authorization: Bearer $METAPI_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"model":"填你在 Metapi 里配置的图像模型","prompt":"一只戴着太空头盔的橘猫","size":"1024x1024"}'
```

响应保持标准 `{ "created": ..., "data": [...] }` 结构，其中 `data` 数组至少有一项包含非空的 `url` 或 `b64_json`。上游返回成功状态但没有可用图像时，网关返回 502。

生成或编辑图像时，上游可能已完成任务并扣费。遇到重定向、连接中断、超时、上游服务端错误，或成功响应缺少可用图像，网关不会自动重发。请先到上游确认任务和扣费情况。站点 API 地址请填写最终地址。上游明确拒绝请求（例如限流）时，网关仍可按策略尝试其他地址或通道。

## 客户端配置示例

### ChatGPT-Next-Web

| 配置项 | 值 |
|--------|-----|
| Settings → Custom Endpoint | `https://metapi.example.com`（该字段会自动访问 `/v1/*`） |
| API Key | Metapi 下游密钥 |

### Open WebUI

| 配置项 | 值 |
|--------|-----|
| Settings → Connections → OpenAI API URL | `https://metapi.example.com/v1` |
| API Key | Metapi 下游密钥 |

### Cherry Studio

| 配置项 | 值 |
|--------|-----|
| 模型提供商 → OpenAI → API 地址 | `https://metapi.example.com/v1` |
| API Key | Metapi 下游密钥 |

> Cherry Studio、Open WebUI 等客户端可通过 OpenAI `/v1/files` 上传 PDF、Markdown、JSON、图片或音频，再在 `Responses` 或 Chat 请求中引用。使用私有附件协议的客户端需要单独适配。

### Cursor

先检查当前版本的模型设置是否提供 **Override OpenAI Base URL**。有这个选项时，先把地址改为 `https://metapi.example.com/v1`，再填入 Metapi 下游密钥。若无法修改地址，请勿把下游密钥填到其他服务的配置里。

[官方自带密钥说明](https://cursor.com/docs/settings/api-keys)列出的 OpenAI 支持范围是普通非推理对话模型，具体以客户端的模型选择器为准。

### Claude Code

`ANTHROPIC_BASE_URL` 填 Metapi 根地址，不加 `/v1`。Claude Code 会自动拼接 `/v1/messages`。[两种认证变量](https://code.claude.com/docs/en/llm-gateway-connect)只设一个。下面用 `ANTHROPIC_AUTH_TOKEN` 发送 `Authorization: Bearer`。

```bash
export ANTHROPIC_BASE_URL="https://metapi.example.com"
unset ANTHROPIC_API_KEY
export ANTHROPIC_AUTH_TOKEN="$METAPI_API_KEY"
```

如需发送 `x-api-key`，把最后两行换成 `unset ANTHROPIC_AUTH_TOKEN` 和 `export ANTHROPIC_API_KEY="$METAPI_API_KEY"`。也要检查 `~/.claude/settings.json` 的 `env`，避免同时设置两种凭据。

另外两个[客户端开关](https://code.claude.com/docs/en/env-vars)可按需设置。`CLAUDE_CODE_ATTRIBUTION_HEADER=0` 省略系统提示开头的归因信息，`CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1` 减少非必要的网络请求。

### Codex CLI

按[通用配置](#通用配置)设置好 `METAPI_API_KEY`，然后把下列配置合并到 `~/.codex/config.toml`。替换示例域名和 `model` 的值，选择当前密钥可见且支持 Responses 的模型或路由别名。前两项放在第一个表头之前，已有同名项时修改原值。

```toml
model = "填你在 Metapi 里配置的模型"
model_provider = "metapi"

[model_providers.metapi]
name = "Metapi"
base_url = "https://metapi.example.com/v1"
wire_api = "responses"
requires_openai_auth = false
env_key = "METAPI_API_KEY"
```

保存后在该终端启动 `codex`。按 [Codex 网关配置说明](https://learn.chatgpt.com/docs/enterprise/connect-to-a-gateway)，`env_key` 填环境变量名，密钥留在环境变量中，无需修改 `auth.json`。

### Kilo

按 [Kilo 自定义模型指南](https://kilo.ai/docs/code-with-ai/agents/custom-models)添加提供商。使用 Chat Completions 时，选择 **OpenAI Compatible**，填写 `https://metapi.example.com/v1` 和下游密钥，再从列表选择模型或手动填写模型 ID。

### Roo Code（历史客户端）

[Roo Code 仓库](https://github.com/RooCodeInc/Roo-Code)已于 2026 年 5 月 15 日归档。已有安装的配置项以所用版本为准。

### 其他客户端

先确认客户端支持所需的协议，并可以把请求发到 Metapi。

| 你的客户端... | 填法 |
|--------------|------|
| 有 "Base URL" 字段，会自动补 `/v1` | 填 `https://metapi.example.com` |
| 有 "OpenAI API URL" 字段，要求完整路径 | 填 `https://metapi.example.com/v1` |
| 有 "Anthropic" 选项 | 填 `https://metapi.example.com`，Metapi 自动处理 `/v1/messages` |
| 只能填 API Key | 仅当客户端已预设指向 Metapi 时，才能直接填入下游密钥 |

> [!TIP]
> 不确定选哪种？先用 `/v1/models` 测试连通性，再配置模型。

## 下游 API Key 策略

除了全局 `PROXY_TOKEN`，你还可以创建多个项目级下游 Key，每个 Key 可独立配置过期时间、费用/请求上限、模型白名单、路由白名单和站点倍率，适用于多团队/多项目共用一个 Metapi 实例的场景。

详细字段说明见 [配置说明 → 下游 API Key 策略](./configuration.md#_3-管理后台「下游密钥」)。

---

## 快速自检

按[通用配置](#通用配置)设置好 `METAPI_API_KEY`，换掉示例域名。根据第 1 步的结果，将两处对话模型占位文字换成支持 Chat Completions 的模型或路由别名。对话请求可能产生费用，测试上传时请使用不含敏感内容的样例文件。

```bash
# 1. 检查模型列表
curl -sS https://metapi.example.com/v1/models \
  -H "Authorization: Bearer $METAPI_API_KEY"

# 2. 测试对话（非流式）
curl -sS https://metapi.example.com/v1/chat/completions \
  -H "Authorization: Bearer $METAPI_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"model":"填你在 Metapi 里配置的对话模型","messages":[{"role":"user","content":"hi"}]}'

# 3. 测试文件上传
curl -sS https://metapi.example.com/v1/files \
  -H "Authorization: Bearer $METAPI_API_KEY" \
  -F "purpose=assistants" \
  -F "file=@./sample.pdf"

# 4. 测试流式
curl -NsS https://metapi.example.com/v1/chat/completions \
  -H "Authorization: Bearer $METAPI_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"model":"填你在 Metapi 里配置的对话模型","messages":[{"role":"user","content":"hi"}],"stream":true}'
```

## 常见问题

遇到流式响应异常、模型列表为空、客户端提示 401/403 等问题，请参阅 [常见问题 FAQ](./faq.md)。

## 下一步

- [配置说明](./configuration.md) — 环境变量详解与下游 API Key 策略
- [上游接入](./upstream-integration.md) — 添加和管理上游平台
- [运维手册](./operations.md) — 日志排查与健康检查
- [常见问题](./faq.md) — 更多故障排查
