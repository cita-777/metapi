# Local Live E2E Before Tagging a Stable Release {#正式版打-tag-前的本地-live-e2e}

Run the checks on the commit you plan to tag. The script starts a disposable Metapi instance and sends up to 5 downstream inference requests through the local proxy.
It uses explicitly supplied upstream configurations only when a maintainer runs it manually. `npm test`, CI, and `release:preflight` do not run Live E2E.

## First Run {#首次运行}

1. Set up a dedicated test account for each upstream provider, set a low spending limit, and create a test key exclusively for this verification run. Choose models that can provide a short text response within 16 output tokens. Avoid models that require extensive reasoning. Do not use production accounts or proxy management tokens.
2. Follow `.nvmrc` to set up Node and project dependencies in the repository root. After checking out the candidate commit, rebuild the server to avoid testing an outdated `dist`. Run the self-test with the loopback Fake first.
3. Create a file outside the repository that only you can read and write (for example, with permissions `0600`). Populate it with the configuration shown in the table below. You can also set the process environment variables directly.
4. Explicitly specify the file, run the live checks, and review each item in the report. Record your conclusions locally, then revoke any test keys you no longer need.

```sh
fnm exec --using=v26.15.0 npm run build:server
fnm exec --using=v26.15.0 npm run e2e:live -- --self-test
# 下一条会使用真实的测试账号，请替换文件路径
METAPI_LIVE_ENV_FILE=/path/to/private-test.env fnm exec --using=v26.15.0 npm run e2e:live
```

## Configuration {#配置}

| Protocol | Site Base URL | Test Key | Model ID |
| --- | --- | --- | --- |
| OpenAI Chat | `METAPI_LIVE_CHAT_BASE_URL` | `METAPI_LIVE_CHAT_API_KEY` | `METAPI_LIVE_CHAT_MODEL` |
| OpenAI Responses | `METAPI_LIVE_RESPONSES_BASE_URL` | `METAPI_LIVE_RESPONSES_API_KEY` | `METAPI_LIVE_RESPONSES_MODEL` |
| Anthropic Messages | `METAPI_LIVE_ANTHROPIC_BASE_URL` | `METAPI_LIVE_ANTHROPIC_API_KEY` | `METAPI_LIVE_ANTHROPIC_MODEL` |
| Gemini generateContent | `METAPI_LIVE_GEMINI_BASE_URL` | `METAPI_LIVE_GEMINI_API_KEY` | `METAPI_LIVE_GEMINI_MODEL` |

Enter a trusted HTTPS base URL for each site, without protocol-specific endpoints, query parameters, fragments, or credentials. HTTP is allowed only for loopback addresses. For Gemini, enter the bare model ID, omitting `models/`.
Configure each group independently, even if Chat and Responses share the same upstream provider. For each protocol, the script starts a separate server, creates a temporary SQLite database, registers one account and the specified model, then stops the process and removes the temporary directory when finished. Fresh instances come preconfigured with the official OpenAI, Claude, and Gemini sites. When you enter an official URL, the script associates the account with the corresponding preconfigured site. Chat uses the `new-api` platform to prioritize Chat routing. The other three groups use `openai`, `claude`, and `gemini`, respectively.

The script does not search for default credential files. It reads only the file specified by `METAPI_LIVE_ENV_FILE`, with one assignment per line. Environment variables take precedence, and explicitly empty values are treated as missing. Include only `METAPI_LIVE_*` variables in the file. The file supports `export`, single and double quotes, and `#` comments. Values containing `#` must be quoted. No shell expansion is performed. The following example illustrates the format for a single group using entirely synthetic values.

```dotenv
METAPI_LIVE_CHAT_BASE_URL=http://127.0.0.1:9999
METAPI_LIVE_CHAT_API_KEY='synthetic-example'
METAPI_LIVE_CHAT_MODEL=mock-chat
```

## Reading the Results {#阅读结果}

The terminal displays a summary, and the report is written to `tmp/live-e2e/<时间戳>/report.json`, which Git already ignores.
**Never upload the report to GitHub, CI artifacts, public issues, or any public location.** Do not share raw terminal logs, configuration files, or temporary databases.
The script discards server output and extracts only allowlisted standard error codes (up to 80 characters) from error response bodies. It also records predefined error categories, status codes, names of missing variables, and similar metadata. It does not record URLs, model names, request headers, raw responses, or exception text.

- `pass`: One non-streaming and one streaming Chat request, one non-streaming Responses request, one streaming Messages request, and one non-streaming Gemini request. Each request must return HTTP 200 with text in the response body. Streams must receive `[DONE]` for Chat or `message_stop` for Messages and finish reading within 60 seconds. The script uses a unique client identifier to verify the success logs, model, and streaming flag for this run. It requires `totalTokens > 0` and a finite, nonnegative value for `estimatedCost`. An explicitly recorded cost of zero is acceptable.
- `needs a human`: Missing or invalid protocol configuration, upstream rate limiting or insufficient quota, or exhausted output tokens. Check the relevant variables, quota, and account status, then rerun the checks. If the downstream response is 503, the script also checks the upstream status in the proxy logs for this run.
  - Channel still in cooldown: If the upstream provider rate-limits the first Chat request with a 429, the only available channel enters cooldown, and the second request immediately returns 503. The script assigns this category only if the previous request was confirmed to have returned 429, the current request has no proxy log entry, and the response contains the predefined message indicating that no channel is available. All other 503 responses remain classified as `stop`.
  - Output tokens exhausted: The response ended because it reached the 16-token limit and contained no body text. For Responses, the script checks only `incomplete` and `max_output_tokens` and assigns this category even if the body contains partial text. The model most likely used up its output budget on reasoning. Switch to a non-reasoning model.
- `stop`: Other errors, including file corruption, startup failures, conversion errors, timeouts, or missing logs, usage data, or billing information. Fix these issues before tagging the release.

The overall result reflects the worst individual result. Only `stop` exits with code 1. The other two categories both exit with code 0, so make sure to read the conclusion. `needs a human` does not count as a pass. Resolve the issue and rerun the checks until you get `pass` before tagging the release. For stable releases, `release:preflight` always prompts for manual confirmation and never automatically trusts previous reports.

## Cost Estimate {#费用估算}

The prompt is `Reply only OK`. Assuming approximately 20 input tokens per request, including message formatting overhead, and up to 16 output tokens, the five requests total approximately 100 input tokens and up to 80 output tokens. At hypothetical rates of $1 per million input tokens and $4 per million output tokens, the estimated cost is approximately `(100 × 1 + 80 × 4) / 1,000,000 = 0.00042` USD. Actual rates vary by model. The proxy may perform pricing lookups, retry requests, or fall back to other endpoints. Minimum charges or reasoning overhead may also apply. This estimate does not constitute a spending cap, and the amounts recorded in the logs are no substitute for the upstream provider's bill.

## Verifying Result Classification Using Only the Loopback Fake {#只用回环-fake-验证判定}

The self-test ignores the actual environment and files. It checks the model, endpoint, and streaming flag received by the fake, along with the number of successful requests. The expected results for the following commands, in order, are that all tests pass, all tests pass with the site already configured, the Responses key is missing, the Responses upstream rate limit is reached, the channel enters cooldown after Chat is rate-limited, and Responses usage data is missing. The last command should exit with code 1.

```sh
fnm exec --using=v26.15.0 npm run e2e:live -- --self-test
fnm exec --using=v26.15.0 npm run e2e:live -- --self-test --scenario=preset-site
fnm exec --using=v26.15.0 npm run e2e:live -- --self-test --scenario=missing
fnm exec --using=v26.15.0 npm run e2e:live -- --self-test --scenario=quota
fnm exec --using=v26.15.0 npm run e2e:live -- --self-test --scenario=cooldown
fnm exec --using=v26.15.0 npm run e2e:live -- --self-test --scenario=no-usage
```

The self-test verifies only the local request flow. The production release still requires one run with a real test account.
