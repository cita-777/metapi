# 上游录制样例

这个目录存放 Fake 上游回放用的录制文件（cassette）。

- 录制器 `test/scripts/e2e/record-upstream.mjs` 负责写入；
- `test/fixtures/upstream/mock-upstream.mjs` 的回放模式负责读取；
- `src/server/proxy-core/conformance/replay.integration.test.ts` 让录制经由真实的 metapi 路由回放，核对内容、用量、计费和回放报告。

## 安全要求

- **只用合成提示词录制**，例如 `Reply with a short greeting.`。
- **禁止从真实数据库、真实用户流量或生产日志录制**，也不要把正在服务用户的 metapi 实例接到录制器上。
- **上游 key 只从环境变量读取。** 变量名由 `--key-env` 指定，默认 `RECORD_UPSTREAM_KEY`。不要把 key 写进命令行参数、文件或仓库。
  - 录制器读到 key 后，清掉其他环境变量，改用临时 HOME。
  - 它不会读取 `OPENAI_API_KEY` 这类默认凭据。
- **默认只接受回环地址的上游。** 录制真实上游必须显式加 `--allow-remote-upstream`，并使用额度很小、可随时吊销的测试 key。
- **提交前必须通过守卫测试：**

  ```bash
  fnm exec --using=v26.15.0 npx vitest run test/fixtures/upstream/cassette-guard.test.ts
  ```

  守卫会检查四件事：
  - 文件命名；
  - 不允许出现 `.failed`；
  - 每个文件都扫描凭据、邮箱、账号 ID 和长随机串；
  - 录制再脱敏一次必须保持不变。

## 命名与格式

文件名为 `<协议>--<场景>.jsonl`，例如：
- `openai-chat--stream-text.jsonl`；
- `anthropic-messages--stream-text.jsonl`；
- `openai-chat--stream-midstream-error.jsonl`。

每行是一次请求/响应交换，`seq` 从 0 开始连续编号：

```json
{"v":1,"seq":0,
 "request":{"method":"POST","path":"/v1/chat/completions","query":{},"headers":{"content-type":"application/json"},"body":{}},
 "response":{"status":200,"headers":{"content-type":"text/event-stream"},"stream":[{"t":0,"data":{}},{"t":3,"data":"[DONE]"}]}}
```

响应的内容放在 `body` 或 `stream` 中，二者只取其一：
- 普通响应写 `body`，JSON 解析失败时保存为原始字符串。
- SSE 响应写 `stream`，按事件记录，每个事件可以有以下字段：

| 字段 | 含义 |
| --- | --- |
| `t` | 事件收全时距响应开始的毫秒数 |
| `event` / `id` / `retry` / `comment` | 原样保留的 SSE 字段 |
| `data` | 对象或数组时保存解析后的 JSON，否则保存原始字符串（如 `[DONE]`） |
| `unterminated` | 流结束时最后一个事件没有空行收尾 |

只录 POST 推理请求。GET 照常转发但不录，回放时由 Fake 的内置处理返回模型、价格和用量查询。

## 脱敏规则

写入前统一脱敏：

- **请求头**：只保留 `accept`、`anthropic-beta`、`anthropic-version`、`content-type`、`openai-beta`。
- **响应头**：只保留 `content-type`、`retry-after`。
- **查询参数**：`key`、`api_key`、`access_token`、`token` 等凭据参数写成 `[REDACTED]`。
- **请求体**：默认全部替换。
  - 枚举类字段原样保留，包括 `model`、`role`、`type`、`stream`、数字和布尔值等。
  - 其余字符串一律换成 `[REDACTED:len<=N]`。N 是不小于原长度的 2 的幂（最小 8），用来保留结构和长度级别。
  - 名字像凭据的字段（如 `api_key`、`password`）写成 `[REDACTED:secret]`。
- **唯一 ID**：`id`、`*_id`、`*Id`、`system_fingerprint` 和路径里的资源 ID，按首次出现顺序换成 `chatcmpl-cassette1`、`msg_cassette2` 这样的稳定占位符。保留前缀，请求和响应之间的引用仍然对得上。
- **响应**：
  - 账号字段（`user`、`organization`、`project` 等）写成 `[REDACTED:account]`。
  - 回显的 `instructions`、`metadata` 按提示词处理。
  - `signature`、`encrypted_content`、`thoughtSignature` 等不透明字段写成 `[REDACTED:opaque]`。
  - 正文中的邮箱和 `org-`、`proj_`、`acct_`、`user-` 账号 ID 会被替换。

响应正文的其他文本原样保留，回放断言要用到它们。

## 写入前检查与 `.failed`

脱敏后、写入前，录制器扫描结构中的每个值和键，再扫描即将写入的全文，规则如下：

| 规则 | 命中条件 |
| --- | --- |
| `secret:exact` | 出现完整的已知 key。已知 key 包括 `--key-env` 传入的 key 和客户端发来的凭据。 |
| `secret:fragment` | 出现已知 key 中任意连续 8 个字符，用来捕获截断或拼接后的 key。 |
| `secret:base64` | 出现已知 key 的 base64 形式。 |
| `pattern:*` | 出现通用的凭据形状：`sk-` 前缀、`AIza` 前缀、Bearer 令牌、邮箱、私钥、GitHub/Slack/AWS 令牌、JWT，以及 32 位以上的长随机串。 |

任何命中都**不写录制**，只在目标旁边写 `<目标>.failed`。它是一份 JSON 报告：
- 只含状态、目标文件名、说明和 `findings`；
- `findings` 列出规则名和 JSON 路径，例如 `$[0].request.headers["openai-beta"]`；
- 报告里没有任何原文。可疑的键名在路径里写成 `[<key>]`。

处理方式：
1. 按路径找到来源，通常是 key 出现在白名单字段、上游回显了 key，或者提示词不是合成的。
2. 修正后重新录制。录制成功会自动删除旧的 `.failed`。
3. 不打算重录时手动删除 `.failed`。

`.failed` 不能提交，守卫测试会因此失败。

## 本地录制（对 Fake 上游）

每一步都在仓库根目录、Node v26.15.0 下执行。

1. 启动 Fake 上游，第一行输出就是它的地址：

   ```bash
   fnm exec --using=v26.15.0 node test/fixtures/upstream/mock-upstream.mjs --port 0
   ```

2. 在另一个终端启动录制器。key 用合成值，至少 8 个字符；第一行输出是录制器地址：

   ```bash
   export RECORD_UPSTREAM_KEY="synthetic-$(openssl rand -hex 16)"
   fnm exec --using=v26.15.0 node test/scripts/e2e/record-upstream.mjs \
     --upstream http://127.0.0.1:<Fake 端口> \
     --out test/fixtures/upstream/cassettes/openai-chat--stream-text.jsonl \
     --max-exchanges 1
   ```

3. 向录制器回放 [OpenAI SDK 的请求](../../clients/README.md)。把端口换成上一步输出的录制器端口。客户端凭据临时生成，录制器会替换它。

   ```bash
   node --input-type=module - <<'JS'
   import { clientRequest } from './test/fixtures/clients/index.mjs';
   const { path, body, ...init } = clientRequest('chatStream', 'cassette-chat', crypto.randomUUID());
   const response = await fetch('http://127.0.0.1:<录制器端口>' + path, { ...init, body: JSON.stringify(body) });
   console.log(response.status, (await response.text()).length);
   JS
   ```

4. 录制器结束时的输出：
   - 收满 `--max-exchanges` 条交换，或收到 Ctrl-C，就脱敏、检查并写入，输出 `wrote N exchange(s) to …`。
   - 检查失败时退出码为 1，只留下 `.failed`。
   - 一条都没录到也以 1 退出，不写文件。

5. 跑守卫测试和回放端到端测试：

   ```bash
   fnm exec --using=v26.15.0 npx vitest run test/fixtures/upstream/cassette-guard.test.ts src/server/proxy-core/conformance/replay.integration.test.ts
   ```

## 录制真实上游（仅维护者本地）

只在必要时做，例如确认真实上游的流式事件形状。

1. 准备专用测试 key：额度最小、可吊销，不与任何生产凭据共用。
2. 用不进历史记录的方式设置变量：

   ```bash
   read -s RECORD_UPSTREAM_KEY && export RECORD_UPSTREAM_KEY
   ```

3. 录到仓库外的临时目录：

   ```bash
   fnm exec --using=v26.15.0 node test/scripts/e2e/record-upstream.mjs \
     --upstream https://<上游主机> --allow-remote-upstream \
     --out /tmp/metapi-cassettes/<协议>--<场景>.jsonl --max-exchanges 1
   ```

   - `--upstream` 只写协议、主机和端口，不带路径、查询参数或凭据。请求路径按客户端发来的原样转发。
4. 按本地录制的第 3 步回放合成输入。不要让 metapi 实例或真实用户流量经过录制器。
5. 结束后执行 `unset RECORD_UPSTREAM_KEY`，然后人工检查生成的文件。
   - 留意响应正文中的模型输出、上游回显内容。
   - 确认没有内部主机名或其他不该公开的信息。
6. 确认无误后再复制到本目录，跑守卫测试和回放测试，最后提交。
   - 不要提交 `.failed`、临时目录或终端日志。

## 回放与匹配

用法：
- 测试中写 `startMockUpstream({ replay: loadCassette(file) })`，结束时调用 `assertReplayComplete(upstream.replayReport())`。
- 命令行用 `node test/fixtures/upstream/mock-upstream.mjs --replay <file> [--replay-speed 1]`。
  - 收到 SIGINT/SIGTERM 时输出 `replay report: …`。
  - 回放不完整时以 1 退出。
- `--replay-speed 0`（默认）不等待；`1` 按录制的 `t` 节奏回放。

匹配键：
- 匹配键由以下部分组成：
  - 方法、路径、非凭据查询参数；
  - 模型（请求体的 `model`，Gemini 取路径中的模型）；
  - 是否流式；
  - 对话角色序列（`system`/`instructions`/`systemInstruction` 记为 `system`，再按顺序列出消息角色）；
  - 工具数量。
- 这些字段决定上游返回什么。提示词正文已经脱敏，采样参数和请求头可能被 metapi 补默认值或改写，所以都不参与匹配。

匹配顺序与失败处理：
- 按录制顺序严格逐条匹配，重试和故障转移产生的相同请求也能靠顺序区分。
- 匹配失败时：
  - 匹配不上的请求返回 500 `cassette_unmatched`；
  - 缺少凭据的请求返回 401；
  - 两者都记入 `unmatched`，并且不消耗录制。
- 结束时 `unmatched` 和 `unconsumed` 任一非空，回放即为失败。
