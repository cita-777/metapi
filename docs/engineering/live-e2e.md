# 正式版打 tag 前的本地 Live E2E

在准备打 tag 的提交上运行。脚本会启动一次性 Metapi 实例，通过本机代理发出最多 5 次下游推理请求。
只有维护者手动执行时才使用显式提供的上游配置。`npm test`、CI 和 `release:preflight` 都不运行 Live E2E。

## 首次运行

1. 为每个上游准备专门的测试账号，设置低额度上限，创建只供本次验证使用的测试 key。选择可在 16 个输出 token 内回答短文本的模型，避免需要长推理的模型。不要用生产账号或代理管理令牌。
2. 在仓库根目录按 `.nvmrc` 准备 Node 和项目依赖。切换候选提交后重新构建服务端，避免测到旧的 `dist`。先用回环 Fake 完成自测。
3. 在仓库外创建只有自己能读写的文件（例如权限 `0600`），按下表填入配置。也可直接设置进程环境变量。
4. 显式指定文件，运行真实检查，逐项查看报告。在本机记录结论后撤销不再使用的测试 key。

```sh
fnm exec --using=v26.15.0 npm run build:server
fnm exec --using=v26.15.0 npm run e2e:live -- --self-test
# 下一条会使用真实的测试账号，请替换文件路径
METAPI_LIVE_ENV_FILE=/path/to/private-test.env fnm exec --using=v26.15.0 npm run e2e:live
```

## 配置

| 协议 | 站点根地址 | 测试 key | 模型 ID |
| --- | --- | --- | --- |
| OpenAI Chat | `METAPI_LIVE_CHAT_BASE_URL` | `METAPI_LIVE_CHAT_API_KEY` | `METAPI_LIVE_CHAT_MODEL` |
| OpenAI Responses | `METAPI_LIVE_RESPONSES_BASE_URL` | `METAPI_LIVE_RESPONSES_API_KEY` | `METAPI_LIVE_RESPONSES_MODEL` |
| Anthropic Messages | `METAPI_LIVE_ANTHROPIC_BASE_URL` | `METAPI_LIVE_ANTHROPIC_API_KEY` | `METAPI_LIVE_ANTHROPIC_MODEL` |
| Gemini generateContent | `METAPI_LIVE_GEMINI_BASE_URL` | `METAPI_LIVE_GEMINI_API_KEY` | `METAPI_LIVE_GEMINI_MODEL` |

站点填写可信的 HTTPS 根地址，不带协议端点、查询参数、片段或凭据。HTTP 只允许回环地址。Gemini 填裸模型 ID，省略 `models/`。
各组独立配置，即使 Chat 和 Responses 共用上游也要分别填写。每个协议独立启动服务、创建临时 SQLite、注册一个账户和指定模型，完成后停止进程并移除临时目录。全新实例已预置 OpenAI、Claude、Gemini 官方站点，填写官方地址时脚本把账户挂到对应的预置站点下。Chat 采用 `new-api` 平台优先走 Chat，其他三组依次使用 `openai`、`claude`、`gemini`。

脚本不搜索默认凭据文件。只读取 `METAPI_LIVE_ENV_FILE` 指定的单行赋值文件，环境变量优先，显式空值视为缺失。文件只放 `METAPI_LIVE_*` 变量，支持 `export`、单双引号和 `#` 注释。含 `#` 的值需加引号，不做 shell 展开。以下是单组格式示意，全部为合成值。

```dotenv
METAPI_LIVE_CHAT_BASE_URL=http://127.0.0.1:9999
METAPI_LIVE_CHAT_API_KEY='synthetic-example'
METAPI_LIVE_CHAT_MODEL=mock-chat
```

## 阅读结果

终端显示摘要，报告写入已被 Git 忽略的 `tmp/live-e2e/<时间戳>/report.json`。
**报告不得上传到 GitHub、CI 产物、公开工单或任何公开位置。** 不要共享原始终端日志、配置文件或临时数据库。
脚本丢弃服务端输出，错误正文仅提取白名单内的标准错误码（最多 80 个字符），另记录固定错误类别、状态码、缺失变量名等，不记录 URL、模型名、请求头、原始响应或异常文本。

- `pass`：Chat 非流式和流式各一次、Responses 非流式一次、Messages 流式一次、Gemini 非流式一次。每次 HTTP 200，正文有文本。流必须收到 Chat 的 `[DONE]` 或 Messages 的 `message_stop`，并在 60 秒内读完。按唯一客户端标识核对本次成功日志、模型和流式标记，要求 `totalTokens > 0` 且 `estimatedCost` 为非负有限数，允许明确写入的零费用。
- `needs a human`：缺少或无效的协议配置、上游限流或额度不足、输出 token 用尽。检查对应变量、额度和账户状态后重测。若下游为 503，脚本也会查本次代理日志中的上游状态。
  - 渠道仍在冷却：Chat 的第一条请求被上游 429 限流后，唯一的渠道进入冷却，第二条请求会直接返回 503。只有上一条确认为 429、本次没有代理日志且返回固定的无渠道文案时才归入这里，其他 503 仍是 `stop`。
  - 输出 token 用尽：响应因达到 16 个 token 上限而结束，且没有正文。Responses 只看 `incomplete` 和 `max_output_tokens`，带部分正文时也归入这里。多半是模型先推理用光了输出，请换用不推理的模型。
- `stop`：其他错误，包括文件损坏、启动失败、转换异常、超时、缺失日志、用量或计费。修复后再打 tag。

总结果取最差一档。只有 `stop` 退出 1，另外两档均退出 0，所以要读结论。`needs a human` 不算通过，处理后复测到 `pass` 才打 tag。`release:preflight` 在正式版始终提示手动确认，不自动信任历史报告。

## 费用估算

提示词为 `Reply only OK`。假设每次含消息格式开销约 20 个输入 token、最多 16 个输出 token，五次合计约 100 个输入和最多 80 个输出。以假设单价每百万输入 1 美元、输出 4 美元举例，约为 `(100 × 1 + 80 × 4) / 1,000,000 = 0.00042` 美元。实际按各模型分别计价，代理可能进行价格查询、重试或端点回退，另有最低收费或推理开销。该估算不构成费用上限，日志金额也不能代替上游账单。

## 只用回环 Fake 验证判定

自测忽略真实环境和文件，核对 Fake 收到的模型、端点、流式标记及成功请求次数。以下命令依次预期全部通过、站点已预置时全部通过、缺少 Responses key、Responses 上游限流、Chat 限流后渠道冷却、Responses 缺少用量。最后一条应退出 1。

```sh
fnm exec --using=v26.15.0 npm run e2e:live -- --self-test
fnm exec --using=v26.15.0 npm run e2e:live -- --self-test --scenario=preset-site
fnm exec --using=v26.15.0 npm run e2e:live -- --self-test --scenario=missing
fnm exec --using=v26.15.0 npm run e2e:live -- --self-test --scenario=quota
fnm exec --using=v26.15.0 npm run e2e:live -- --self-test --scenario=cooldown
fnm exec --using=v26.15.0 npm run e2e:live -- --self-test --scenario=no-usage
```

自测只验证本地链路。正式版仍需使用真实测试账号运行一次。
