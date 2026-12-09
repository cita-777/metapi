# 🔌 Client Integration {#🔌-客户端接入}

This document explains how to connect downstream clients to the Metapi proxy gateway.

---

## General Configuration {#通用配置}

Most downstream clients need only the proxy URL and an access key.

| Configuration Item | Value |
|--------|-----|
| **Base URL** | Fill in according to the client field behavior: for fields that automatically append `/v1`, enter `https://your-domain.com`; for fields that require a complete API URL, enter `https://your-domain.com/v1` |
| **API Key** | The `PROXY_TOKEN` value you set, or a created [downstream API Key](./configuration.md#_3-管理后台「下游密钥」) |

The model list is automatically fetched from `GET /v1/models`, with no manual configuration required.

> [!TIP]
> If you are unsure whether the client automatically appends `/v1`, try the root domain first, and if you get a 404, change it to the full path with `/v1`.

## Proxy endpoints {#支持的接口}

| Endpoint | Method | Description |
|------|------|------|
| `/v1/responses` | POST / GET | Submit a Responses request. GET requires a WebSocket upgrade and otherwise returns 426 |
| `/v1/responses/compact` | POST | Compact a Responses context |
| `/v1/chat/completions` | POST | OpenAI Chat Completions |
| `/v1/messages` | POST | Claude Messages |
| `/v1/messages/count_tokens` | POST | Count input tokens for Claude Messages |
| `/v1/completions` | POST | OpenAI Completions (legacy) |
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
| `/v1/models` | GET | List models visible to the client |
| `/v1beta/models`, `/gemini/:geminiApiVersion/models` | GET | List Gemini models |
| `/v1beta/models/*`, `/gemini/:geminiApiVersion/models/*` | POST | Gemini model actions such as `generateContent`, `streamGenerateContent`, and `countTokens` |
| `/v1internal:generateContent`, `/v1internal:streamGenerateContent`, `/v1internal:countTokens` | POST | Gemini CLI generation, streaming, and token counting |

The compatibility aliases `POST /chat/completions`, `POST /responses`, and `POST /responses/compact` map to their corresponding `/v1` endpoints.

### Image Generation {#图像生成}

`POST /v1/images/generations` follows the JSON request format of the OpenAI Images API. `prompt` is a required field; if `model` is not provided, `gpt-image-1` is used. The remaining image parameters (such as `size`, `quality`, `background`, and `output_format`) are passed through with the request to the actual selected upstream model.

```bash
curl https://your-domain.com/v1/images/generations \
  -H "Authorization: Bearer $PROXY_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"model":"gpt-image-1","prompt":"一只戴着太空头盔的橘猫","size":"1024x1024"}'
```

The response maintains the standard `{ "created": ..., "data": [...] }` structure, in which at least one item in the `data` array contains a non-empty `url` or `b64_json`. If the upstream returns a success status but has no image data, the gateway treats it as an anomaly and retries according to the channel policy, preventing the client from receiving an unusable empty result.

## Verified Compatible Clients {#已验证兼容的客户端}

### ChatGPT-Next-Web {#chatgpt-next-web}

| Configuration Item | Value |
|--------|-----|
| Settings → Custom Endpoint | `https://your-domain.com` (this field automatically accesses `/v1/*`) |
| API Key | `PROXY_TOKEN` |

### Open WebUI {#open-webui}

| Configuration Item | Value |
|--------|-----|
| Settings → Connections → OpenAI API URL | `https://your-domain.com/v1` |
| API Key | `PROXY_TOKEN` |

### Cherry Studio {#cherry-studio}

| Configuration Item | Value |
|--------|-----|
| Model Provider → OpenAI → API Address | `https://your-domain.com/v1` |
| API Key | `PROXY_TOKEN` |

> Clients such as Cherry Studio and Open WebUI can upload PDFs, Markdown, JSON, images, or audio through OpenAI `/v1/files` and reference them in `Responses` or Chat requests. Clients with private attachment protocols require a separate integration.

### Cursor {#cursor}

| Configuration Item | Value |
|--------|-----|
| Settings → Models → OpenAI API Key | `PROXY_TOKEN` |
| Override OpenAI Base URL | `https://your-domain.com/v1` |

### Claude Code {#claude-code}

Configure in `~/.claude/settings.json`:

```json
{
  "env": {
    "ANTHROPIC_BASE_URL": "https://your-domain.com",
    "ANTHROPIC_API_KEY": "your-proxy-sk-token",
    "ANTHROPIC_AUTH_TOKEN": "your-proxy-sk-token",
    "CLAUDE_CODE_ATTRIBUTION_HEADER": "0",
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1"
  }
}
```

**Environment Variable Description:**

| Variable | Purpose |
|------|------|
| `ANTHROPIC_BASE_URL` | Points to the root domain of Metapi; Claude Code will automatically append `/v1/messages` |
| `ANTHROPIC_API_KEY` | Authentication token; enter the value of `PROXY_TOKEN` |
| `ANTHROPIC_AUTH_TOKEN` | Some versions read this variable instead of `ANTHROPIC_API_KEY`; it is recommended to set both |
| `CLAUDE_CODE_ATTRIBUTION_HEADER` | Set to `0` to disable the Attribution header, avoiding errors caused by some upstreams not supporting this header |
| `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` | Set to `1` to reduce unnecessary requests (telemetry, etc.) and lower Token consumption |

> [!IMPORTANT]
> For `ANTHROPIC_BASE_URL`, just enter the root domain; **do not** manually concatenate `/v1`.
> The above variables are read by the Claude Code client and are client-side behavior switches; the Metapi server can only process requests that have already been sent.

### Codex CLI {#codex-cli}

`~/.codex/config.toml`

```toml
model = "gpt-5"
model_provider = "metapi"

[model_providers.metapi]
name = "metapi"
base_url = "https://your-domain.com/v1"
```

`~/.codex/auth.json`

```json
{
  "OPENAI_API_KEY": "your-proxy-sk-token"
}
```

> Tip: `model` must be a model name visible to you in Metapi `GET /v1/models`.

### Roo Code / Kilo Code {#roo-code-kilo-code}

Configuration is similar to Cursor; enter `https://your-domain.com/v1` and the API Key in the settings.

### Other Clients {#其他客户端}

All clients that support the OpenAI API format can connect; you just need to find where to configure the Base URL and API Key:

| Your client... | What to enter |
|--------------|------|
| Has a "Base URL" field and will automatically append `/v1` | Enter `https://your-domain.com` |
| Has an "OpenAI API URL" field and requires the full path | Enter `https://your-domain.com/v1` |
| Has an "Anthropic" option | Enter `https://your-domain.com`; Metapi automatically handles `/v1/messages` |
| Can only enter an API Key | Enter the value of `PROXY_TOKEN` |

> [!TIP]
> Not sure which one to choose? First use `/v1/models` to test connectivity, then configure the model.

## Downstream API Key Strategy {#下游-api-key-策略}

In addition to the global `PROXY_TOKEN`, you can create multiple project-level downstream Keys. Each Key can independently configure expiration time, cost/request limits, model allowlist, route allowlist, and site multiplier, making it suitable for scenarios where multiple teams/projects share a single Metapi instance.

For detailed field descriptions, see [Configuration → Downstream API Key Strategy](./configuration.md#_3-管理后台「下游密钥」).

---

## Quick Self-Check {#快速自检}

After deployment is complete, use the following command to verify the end-to-end link:

```bash
# 1. 检查模型列表
curl -sS https://your-domain.com/v1/models \
  -H "Authorization: Bearer <PROXY_TOKEN>" | head -50

# 2. 测试对话（非流式）
curl -sS https://your-domain.com/v1/chat/completions \
  -H "Authorization: Bearer <PROXY_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}'

# 3. 测试文件上传
curl -sS https://your-domain.com/v1/files \
  -H "Authorization: Bearer <PROXY_TOKEN>" \
  -F "purpose=assistants" \
  -F "file=@./sample.pdf"

# 4. 测试流式
curl -sS https://your-domain.com/v1/chat/completions \
  -H "Authorization: Bearer <PROXY_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}],"stream":true}'
```

## FAQ {#常见问题}

If you encounter issues such as abnormal streaming responses, an empty model list, or the client showing 401/403, see [FAQ](./faq.md).

## Next Steps {#下一步}

- [Configuration](./configuration.md) — Detailed environment variable reference and Downstream API Key Strategy
- [Upstream Integration](./upstream-integration.md) — Add and manage upstream platforms
- [Operations Manual](./operations.md) — Log troubleshooting and health checks
- [FAQ](./faq.md) — More troubleshooting
