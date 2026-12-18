---
name: metapi-box-e2e
description: "在本地构建并运行 Metapi 代理黑盒 E2E（e2e:proxy）、阅读报告、排查代理跨层失败，以及按需运行四协议一致性矩阵和上游录制回放用例时触发。"
---

# Metapi 本地代理黑盒 E2E

用于验证「下游请求 → 路由 → 上游 → 流式响应 → 日志 → 计费」的端到端代理行为。分层边界与测试原则见 `src/server/proxy-core/AGENTS.md` 与 `docs/engineering/ci-required-gate.md`。

## 执行步骤

1. **构建服务端与前端产物**（`e2e:proxy` 启动前会校验 `dist/server/index.js` 和 `dist/web/index.html`）：

   ```bash
   npm run build:server
   npm run build:web
   ```

2. **运行代理黑盒 E2E**：

   ```bash
   npm run e2e:proxy
   ```

   - 默认执行 `test/scripts/e2e/run-proxy-e2e.mjs`，使用 `test/fixtures/e2e/cases.json` 中标记为 `smoke,auth,proxy,stream,billing` 的用例，并将 JSON 报告输出到 `tmp/e2e-proxy/report.json`。
   - 需要指定报告路径或外部用例集时传入参数：

     ```bash
     npm run e2e:proxy -- --report <报告路径> [--cases <用例文件>]
     ```

3. **阅读报告**：
   - 检查 `tmp/e2e-proxy/report.json` 中的总计结果，定位非通过用例的 `id`、HTTP 状态码、失败断言与耗时。

4. **常见失败排查路径**：
   - **构建产物缺失或过旧**：先重跑 `npm run build:server` 与 `npm run build:web`。
   - **Node 版本不匹配**：核对 `.nvmrc` 并切换到匹配版本后重跑。
   - **本地端口或监听受限**：确认仅使用回环地址（见 `test/scripts/e2e/loopback-only.mjs`），排查是否残留上次未退出的测试进程。
   - **鉴权、路由、流式终止或计费断言失败**：依次排查 `test/scripts/e2e/run-proxy-e2e.mjs`、`test/scripts/e2e/box-staging-runner.mjs`、`test/fixtures/upstream/mock-upstream.mjs`，以及代理编排核心 `src/server/proxy-core/surfaces/sharedSurface.ts` 与 `src/server/proxy-core/proxyAccounting.ts`。

5. **按需补跑一致性矩阵与录制回放**：
   - 四协议一致性矩阵：

     ```bash
     npx vitest run src/server/proxy-core/conformance/protocol.integration.test.ts
     ```

   - 上游录制回放端到端回归：

     ```bash
     npx vitest run src/server/proxy-core/conformance/replay.integration.test.ts
     ```

   - 如需补充新录制样例，按 `test/fixtures/upstream/cassettes/README.md` 使用 `test/scripts/e2e/record-upstream.mjs`（仅使用合成提示词），提交前必跑脱敏守卫：

     ```bash
     npx vitest run test/fixtures/upstream/cassette-guard.test.ts
     ```
