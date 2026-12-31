# 🔌 Client Integration {#🔌-客户端接入}

This document explains how to connect downstream clients to the Metapi proxy gateway.

---

## General Configuration {#通用配置}

Downstream clients usually only need the proxy URL and an access key.

| Configuration Item | Value |
|--------|-----|
| **Base URL** | Fill in according to the client field behavior: for fields that automatically append `/v1`, enter `https://metapi.example.com`; for fields that require a complete API URL, enter `https://metapi.example.com/v1` |
| **API Key** | The `PROXY_TOKEN` value you set, or a created [downstream API Key](./configuration.md#_3-管理后台「下游密钥」) |

`GET /v1/models` returns the models visible to the current downstream key. If the client does not automatically read the list, manually enter a model name or route alias that matches the request protocol.

> [!TIP]
> If you are unsure whether the client automatically appends `/v1`, try the root domain first. If you get a 404, change it to the full path with `/v1`.

Replace the example domain with your Metapi address. Before running the Bash examples on this page, execute the following command in the terminal where you launch the client. Enter the downstream key when prompted; your input will not be echoed.

```bash
read -rsp 'Metapi API Key: ' METAPI_API_KEY
printf '\n'
export METAPI_API_KEY
```

## Proxy Endpoints {#支持的接口}

| Endpoint | Method | Description |
|------|------|------|
| `/v1/responses` | POST / GET | Submit a Responses request. GET is used for a WebSocket upgrade; a regular GET returns 426 |
| `/v1/responses/compact` | POST | Compact a Responses context |
| `/v1/chat/completions` | POST | OpenAI Chat Completions |
| `/v1/messages` | POST | Claude Messages |
| `/v1/messages/count_tokens` | POST | Estimate the number of input tokens for Claude Messages |
| `/v1/completions` | POST | OpenAI Completions (Legacy) |
| `/v1/embeddings` | POST | Generate embeddings |
| `/v1/rerank` | POST | Rerank documents by relevance |
| `/v1/search` | POST | Search with a non-streaming request |
| `/v1/files` | POST / GET | Upload or list files |
| `/v1/files/:fileId` | GET / DELETE | Retrieve file metadata or delete a file |
| `/v1/files/:fileId/content` | GET | Retrieve file content |
| `/v1/images/generations` | POST | Generate images |
| `/v1/images/edits` | POST | Edit images |
| `/v1/images/variations` | POST | Reserved route. Always returns HTTP 400 because image variations are unsupported |
| `/v1/videos` | POST | Create a video generation task |
| `/v1/videos/:id` | GET / DELETE | Retrieve or delete a video task |
| `/v1/models` | GET | List models visible to downstream clients |
| `/v1beta/models`, `/gemini/:geminiApiVersion/models` | GET | List Gemini models |
| `/v1beta/models/*`, `/gemini/:geminiApiVersion/models/*` | POST | Gemini model actions such as `generateContent`, `streamGenerateContent`, and `countTokens` |
| `/v1internal:generateContent`, `/v1internal:streamGenerateContent`, `/v1internal:countTokens` | POST | Gemini CLI generation, streaming generation, and token counting |

The compatibility aliases `POST /chat/completions`, `POST /responses`, and `POST /responses/compact` correspond respectively to the same-named `/v1` endpoints above.

### Legacy completions, embeddings, and search {#旧版补全、向量嵌入和搜索}

For `/v1/completions`, `/v1/embeddings`, and `/v1/search`, configure the site’s final API base URL so requests reach it without a redirect. The gateway does not automatically resend a request after a redirect, a connection failure, or a local timeout waiting for the first byte. If the upstream returns an HTTP error, the routing policy applies. For a non-streaming request, the gateway returns 502 if the upstream sends a successful HTTP status but the body is interrupted, lacks valid JSON, or explicitly reports failure. A completion that matches a failure keyword or the empty-content rule is also not retried. Check usage before trying again. The upstream may already have charged you.

Once a legacy completion stream starts, the HTTP status is fixed. For one candidate, a valid `finish_reason` or a standalone `[DONE]` confirms completion. With multiple candidates, each must finish. If the upstream reports failure or omits the required end markers, the gateway records a failure without adding a success marker. For completions and embeddings, if the upstream sends a successful HTTP status and reports usage, the gateway accounts for the usage it received once, even if the body or stream later fails.

### Gemini Model List {#gemini-模型列表}

`GET /v1beta/models` and `GET /gemini/:geminiApiVersion/models` prioritize fetching the list from Gemini native sites available to the current key. Even if routes from other platforms appear first, model fields such as `supportedGenerationMethods` and `inputTokenLimit` provided by native sites are retained. The list is filtered by key permissions and available routes, so models can be listed even when only new models are configured.

If no native list channel is available, or all native channels fail and can still be retried, compatibility sites and account channels that use the internal model discovery endpoint return model names and display names from the local catalog. If no channel is available, HTTP 503 is returned.

Use `pageSize` to specify the number of results per page. If the response contains `nextPageToken`, use the same key and API version for the next request, passing that value back as `pageToken`. Permission filtering may leave `models` empty on a page; you can continue paging as long as `nextPageToken` is present.

Paginated requests use the same channel and upstream address as the original request. A cursor is valid only within the Metapi process that issued it and is retained for up to 10 minutes. An invalid cursor returns HTTP 400; a disabled source returns HTTP 503. In either case, remove `pageToken` and request the first page again.

### Compacting JSON Request Bodies {#压缩-json-请求体}

When sending a proxy POST request to `Content-Type: application/json`, use `Content-Encoding` to declare `gzip` (also accepts `x-gzip`), `deflate`, `br`, `zstd`, or `identity`. For example, when compressing with gzip first and then Brotli, set `Content-Encoding: gzip, br`. After authentication succeeds, the gateway decompresses the data in reverse order, validates the JSON using the existing rules, and sends the uncompressed JSON upstream.

You can declare up to 4 encoding layers. Neither the uploaded body nor the decompressed result at any layer can exceed 20 MiB. Exceeding these limits returns 413; an unknown encoding returns 415; corrupted or truncated compressed data, or invalid JSON after decompression, returns 400. These errors do not consume request quota for the downstream key. File uploads and other `multipart/form-data` requests continue to use the existing handling.

For requests containing `Content-Encoding`, uploads and decompression are subject to the configured global concurrency limit and total request timeout after authentication succeeds. If no slots are available, the gateway returns 429 before decompression; an upload timeout returns 504. Decompression and subsequent forwarding share one concurrency slot. The timeout is not reset after decompression completes.

After parsing is complete, the gateway rechecks the key. If the token is reassigned to another key during upload or switches between a global token and a managed key, the gateway returns 401. If the key has been disabled, expired, or exhausted its quota, the gateway returns 403. These requests are not forwarded and do not consume quota. When the access policy for a key is updated, the latest policy applies.

### Native Gemini Requests {#gemini-原生请求}

Both the generation and count endpoints accept lower camel case and snake case forms, such as `systemInstruction` and `system_instruction`, `generationConfig` and `generation_config`, and `functionDeclarations` and `function_declarations`. Native forwarding preserves the form used by the client. If both forms are provided at the same level, the complete value of the lower camel case field takes precedence, and it is sent only once. Custom key names in function parameter schemas, call arguments, and tool return values are preserved as-is.

In multi-turn tool calls, if the model returns `functionCall.id`, pass the same value back in the corresponding `functionResponse.id`. When routing to Chat, Messages, or Responses upstreams, results without IDs are paired by function name and call order. Tool results in the same message are sent first, followed by text and images in their original order.

When generating with an Antigravity account, Metapi changes `parametersJsonSchema` or `parameters_json_schema` in function declarations to `parameters`, and removes `safetySettings`. For model names containing `claude`, the tool call mode is fixed to `VALIDATED`, and the output limit is preserved. For other models, `generationConfig.maxOutputTokens` is removed. These rules also apply to the snake case form. These transformations are not performed when using a regular Gemini API Key or calling `countTokens`.

When calling `POST /v1beta/models/{model}:countTokens`, simple prompts can be submitted directly as `contents`. To send system instructions, tools, and generation settings to the upstream for counting, submit the complete `generateContentRequest`. According to the [Gemini count endpoint conventions](https://aistudio.google.com/api-reference/tokens/count-tokens), choose one of these two forms. If both are submitted, only `generateContentRequest` is used.

Permissions and routing are determined by the model in the path. The internal endpoint `/v1internal:countTokens` still requires the outer `model`. If the nested `model` differs from the routed model, Metapi changes it to the actual selected upstream model while preserving the original `models/` prefix form.

When forwarding to a native upstream, the dynamic budget `-1` and the capitalization of the level in `generationConfig.thinkingConfig` are preserved as-is. The upstream may return `promptFeedback` without candidates. Clients should check the feedback first, then read `candidates`.

When the upstream only provides streaming responses but the client requests a single JSON response, Metapi merges the replies by candidate. Probabilities at every decoded position are preserved, including duplicate tokens. For each safety category, only the most recent rating is kept.

### Image Generation {#图像生成}

`POST /v1/images/generations` follows the JSON request format of the OpenAI Images API. `prompt` is a required field; if `model` is not provided, `gpt-image-1` is used. The remaining image parameters (such as `size`, `quality`, `background`, and `output_format`) are passed through with the request to the actual selected upstream model.

```bash
curl https://metapi.example.com/v1/images/generations \
  -H "Authorization: Bearer $METAPI_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"model":"填你在 Metapi 里配置的图像模型","prompt":"一只戴着太空头盔的橘猫","size":"1024x1024"}'
```

The response uses the standard `{ "created": ..., "data": [...] }` structure. At least one item in the `data` array must have a nonempty `url` or `b64_json`. If the upstream reports success but returns no usable image, the gateway returns 502.

When generating or editing an image, check the task and charges with the upstream before trying again. The upstream may already have completed the task and charged you. The gateway does not automatically resend these requests after a redirect, a connection failure, a timeout, a server error, or a successful response with no usable image. Set the site’s API base URL to the final destination. If the upstream explicitly rejects the request, for example because of rate limiting, the gateway may try another address or channel according to the routing policy.

## Client Configuration Examples {#客户端配置示例}

### ChatGPT-Next-Web {#chatgpt-next-web}

| Configuration Item | Value |
|--------|-----|
| Settings → Custom Endpoint | `https://metapi.example.com` (this field automatically accesses `/v1/*`) |
| API Key | Metapi downstream key |

### Open WebUI {#open-webui}

| Configuration Item | Value |
|--------|-----|
| Settings → Connections → OpenAI API URL | `https://metapi.example.com/v1` |
| API Key | Metapi downstream key |

### Cherry Studio {#cherry-studio}

| Configuration item | Value |
|--------|-----|
| Model Provider → OpenAI → API Address | `https://metapi.example.com/v1` |
| API Key | Metapi downstream key |

> Cherry Studio, Open WebUI, and other clients can upload PDFs, Markdown, JSON, images, or audio through the OpenAI `/v1/files`, then reference them in `Responses` or Chat requests. Clients that use private attachment protocols require separate adaptation.

### Cursor {#cursor}

First check whether the model settings in your current version provide **Override OpenAI Base URL**. If this option is available, change the address to `https://metapi.example.com/v1`, then enter the Metapi downstream key. If you cannot change the address, do not enter the downstream key in the configuration for another service.

The [official built-in key documentation](https://cursor.com/docs/settings/api-keys) lists OpenAI support for standard, non-reasoning chat models. Refer to the model selector in the client for the specific available models.

### Claude Code {#claude-code}

Set `ANTHROPIC_BASE_URL` to the Metapi root address, without `/v1`. Claude Code automatically appends `/v1/messages`. Set only one of the [two authentication variables](https://code.claude.com/docs/en/llm-gateway-connect). The example below uses `ANTHROPIC_AUTH_TOKEN` to send `Authorization: Bearer`.

```bash
export ANTHROPIC_BASE_URL="https://metapi.example.com"
unset ANTHROPIC_API_KEY
export ANTHROPIC_AUTH_TOKEN="$METAPI_API_KEY"
```

To send `x-api-key`, replace the last two lines with `unset ANTHROPIC_AUTH_TOKEN` and `export ANTHROPIC_API_KEY="$METAPI_API_KEY"`. Also check `env` in `~/.claude/settings.json` to avoid setting both credentials at once.

The other two [client switches](https://code.claude.com/docs/en/env-vars) can be set as needed. `CLAUDE_CODE_ATTRIBUTION_HEADER=0` omits attribution information at the start of the system prompt, while `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1` reduces unnecessary network requests.

### Codex CLI {#codex-cli}

Set up `METAPI_API_KEY` according to the [general configuration](#通用配置), then merge the following configuration into `~/.codex/config.toml`. Replace the example domain and the value of `model`. Choose a model or route alias visible to the current key that supports Responses. Put the first two items before the first table header; if an item with the same name already exists, change its value.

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

After saving, start `codex` in that terminal. According to the [Codex gateway configuration guide](https://learn.chatgpt.com/docs/enterprise/connect-to-a-gateway), set `env_key` to the environment variable name and keep the key in the environment variable; there is no need to modify `auth.json`.

### Kilo {#kilo}

Add a provider according to the [Kilo custom models guide](https://kilo.ai/docs/code-with-ai/agents/custom-models). When using Chat Completions, select **OpenAI Compatible**, enter `https://metapi.example.com/v1` and the downstream key, then select a model from the list or enter a model ID manually.

### Roo Code (Legacy Client) {#roo-code-历史客户端}

The [Roo Code repository](https://github.com/RooCodeInc/Roo-Code) was archived on May 15, 2026. For existing installations, configuration options depend on the version in use.

### Other Clients {#其他客户端}

First confirm that the client supports the required protocol and can send requests to Metapi.

| Your client... | How to configure |
|--------------|------|
| Has a "Base URL" field and automatically appends `/v1` | Enter `https://metapi.example.com` |
| Has an "OpenAI API URL" field and requires the full path | Enter `https://metapi.example.com/v1` |
| Has an "Anthropic" option | Enter `https://metapi.example.com`; Metapi automatically handles `/v1/messages` |
| Can only enter an API Key | Enter the downstream key directly only if the client is already preset to point to Metapi |

> [!TIP]
> Not sure which one to choose? First use `/v1/models` to test connectivity, then configure the model.

## Downstream API Key Strategy {#下游-api-key-策略}

In addition to the global `PROXY_TOKEN`, you can create multiple project-level downstream Keys. Each Key can independently configure an expiration time, cost/request limits, a model allowlist, a route allowlist, and a site multiplier, making this suitable for multiple teams or projects sharing a single Metapi instance.

For detailed field descriptions, see [Configuration → Downstream API Key Strategy](./configuration.md#_3-管理后台「下游密钥」).

---

## Quick Self-Check {#快速自检}

Set up `METAPI_API_KEY` according to the [general configuration](#通用配置) and replace the example domain. Based on the result of Step 1, replace the two chat model placeholders with a model or route alias that supports Chat Completions. Chat requests may incur charges; when testing uploads, use sample files that contain no sensitive content.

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

## FAQ {#常见问题}

For issues such as abnormal streaming responses, an empty model list, or the client displaying 401/403 errors, see [FAQ](./faq.md).

## Next Steps {#下一步}

- [Configuration](./configuration.md) — Detailed environment variable reference and Downstream API Key Strategy
- [Upstream Integration](./upstream-integration.md) — Add and manage upstream platforms
- [Operations Manual](./operations.md) — Log troubleshooting and health checks
- [FAQ](./faq.md) — More troubleshooting
