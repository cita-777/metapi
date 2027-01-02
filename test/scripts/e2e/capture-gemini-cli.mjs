// npm install --ignore-scripts --prefix "$tmp" @google/gemini-cli-core@0.74.1
// env -i HOME="$tmp" PATH="$PATH" node test/scripts/e2e/capture-gemini-cli.mjs "$tmp" > test/fixtures/clients/gemini-cli.json
import { createRequire } from 'node:module';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const sdk = createRequire(resolve(process.argv[2], 'package.json'));
const modulePath = sdk.resolve('@google/gemini-cli-core/dist/src/code_assist/server.js');
const { CodeAssistServer } = await import(pathToFileURL(modulePath).href);
const requests = {};
// https://github.com/google-gemini/gemini-cli/blob/v0.74.1/packages/core/src/code_assist/converter.ts#L105-L114
// 在官方客户端完成序列化、调用 OAuth 传输层时取出请求，无需登录或访问网络。
const server = new CodeAssistServer({
  async request({ method, url, params, body }) {
    const path = new URL(url).pathname + (params ? '?' + new URLSearchParams(params) : '');
    requests[path] = { method, body: JSON.parse(body) };
    return { data: params ? [] : { totalTokens: 0 } };
  },
});
// 路由别名中的冒号不能成为上游操作名的一部分。
const input = { model: 'team:default', contents: 'Reply only OK' };
await server.countTokens(input);
await server.generateContent(input, 'turn-1');
await server.generateContentStream(input, 'turn-1');
console.log(JSON.stringify(requests, null, 2));
