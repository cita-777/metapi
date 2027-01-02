// 单独安装官方客户端后离线运行，见 test/fixtures/clients/README.md。只采集本脚本发出的固定输入。
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { json } from 'node:stream/consumers';
import { createRequire } from 'node:module';
import { resolve } from 'node:path';

// 采集工具单独装在临时目录，不进入应用依赖或 CI。
const sdk = createRequire(resolve(process.argv[2], 'package.json'));
const { Anthropic } = sdk('@anthropic-ai/sdk');
const { GoogleGenAI, createPartFromFunctionCall, createPartFromFunctionResponse } = sdk('@google/genai');
const { OpenAI } = sdk('openai');
const { ResponsesWS } = sdk('openai/resources/responses/ws');
const { WebSocketServer } = sdk('ws');

const apiKey = 'loopback-only';
const input = 'Reply only OK';
const messages = [{ role: 'user', content: input }];
const samples = {};
const received = [];
const server = createServer(async (req, res) => {
  const { headers, method, url: path } = req;
  const form = headers['content-type']?.startsWith('multipart/form-data;');
  const body = form ? Object.fromEntries(await new Response(req, { headers }).formData()) : await json(req);
  if (form) {
    for (const [key, file] of Object.entries(body)) {
      if (file instanceof File) {
        body[key] = { name: file.name, type: file.type, base64: Buffer.from(await file.arrayBuffer()).toString('base64') };
      }
    }
  }
  const auth = ['authorization', 'x-api-key', 'x-goog-api-key'].find(key => headers[key]);
  assert(auth && headers[auth] === (auth === 'authorization' ? 'Bearer ' + apiKey : apiKey), 'Unexpected SDK auth');
  const safe = Object.fromEntries(['accept', 'content-type', 'anthropic-version']
    .filter(key => headers[key]).map(key => [key, headers[key]]));
  // multipart 的随机边界属于本次传输。回放时让 fetch 和 FormData 一起生成新边界。
  if (form) safe['content-type'] = 'multipart/form-data';
  received.push({ method, path, auth, headers: safe, body });
  // 这里只取到达服务器的请求，响应不参与录制。
  if (body.stream || path.endsWith('?alt=sse')) res.writeHead(200, { 'content-type': 'text/event-stream' }).end();
  else res.writeHead(200, { 'content-type': 'application/json' }).end('{}');
});
async function capture(name, result) {
  await result;
  assert.equal(received.length, 1, name);
  samples[name] = received.pop();
  assert(!JSON.stringify(samples[name]).includes(apiKey));
}

server.listen(0, '127.0.0.1');
await once(server, 'listening');
const baseURL = 'http://127.0.0.1:' + server.address().port;
const openai = new OpenAI({ apiKey, organization: null, project: null, baseURL: baseURL + '/v1', maxRetries: 0 });
const anthropic = new Anthropic({ apiKey, authToken: null, baseURL, maxRetries: 0 });
const googleOptions = { apiKey, vertexai: false, httpOptions: { baseUrl: baseURL, apiVersion: 'v1beta' } };
const google = new GoogleGenAI(googleOptions);
const model = 'gpt-4.1';
const chat = { model, max_tokens: 16, messages };
const claude = { model: 'claude-sonnet-4-6', messages };
const gemini = { model: 'gemini-2.5-flash', contents: input };
const generation = { ...gemini, config: { maxOutputTokens: 16 } };
try {
  for (const stream of [false, true]) {
    const suffix = stream ? 'Stream' : '';
    await capture('chat' + suffix, openai.chat.completions.create({ ...chat, stream }).asResponse());
    await capture('responses' + suffix, openai.responses.create({ model, input, max_output_tokens: 16, stream }).asResponse());
    await capture('messages' + suffix, anthropic.messages.create({ ...claude, max_tokens: 16, stream }).asResponse());
    await capture('gemini' + suffix, stream
      ? google.models.generateContentStream(gemini) : google.models.generateContent(gemini));
    await capture('completions' + suffix, openai.completions.create({ model: 'gpt-3.5-turbo-instruct', prompt: input, stream }).asResponse());
  }
  // 路由测试需要区分可选参数缺省和显式设置，尤其是流开关与输出长度。
  const text = 'hello';
  const simple = [{ role: 'user', content: text }];
  for (const stream of [undefined, true]) {
    const suffix = stream ? 'TextStream' : 'Text';
    await capture('chat' + suffix, openai.chat.completions.create({ model, messages: simple, stream }).asResponse());
    await capture('responses' + suffix, openai.responses.create({ model, input: text, stream }).asResponse());
    await capture('messages' + suffix, anthropic.messages.create({
      model: claude.model, messages: simple, max_tokens: 256, stream,
    }).asResponse());
  }
  await capture('compactText', openai.responses.compact({ model, input: text }).asResponse());
  await capture('chatUsage', openai.chat.completions.create({
    ...chat, stream: true, stream_options: { include_usage: true },
  }).asResponse());
  await capture('embeddings', openai.embeddings.create({ model: 'text-embedding-3-small', input, encoding_format: 'float' }).asResponse());
  await capture('images', openai.images.generate({ model: 'gpt-image-1', prompt: 'A pelican.' }).asResponse());
  const png = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=', 'base64');
  const image = new File([png], 'pixel.png', { type: 'image/png' });
  const imageUrl = 'data:' + image.type + ';base64,' + png.toString('base64');
  await capture('chatFile', openai.chat.completions.create({
    model, messages: [{ role: 'user', content: [
      { type: 'file', file: { filename: image.name, file_data: imageUrl } },
    ] }],
  }).asResponse());
  const edit = { model: 'gpt-image-1', prompt: 'Draw a pelican.' };
  await capture('imageEdit', openai.images.edit({ ...edit, images: [{ file_id: 'file-abc123' }] }).asResponse());
  await capture('imageUpload', openai.images.edit({ ...edit, image }).asResponse());
  await capture('variation', openai.images.createVariation({ model: 'dall-e-2', image }).asResponse());
  await capture('videos', openai.videos.create({ model: 'sora-2', prompt: 'A pelican flying.' }).asResponse());
  await capture('videoUpload', openai.videos.create({
    model: 'sora-2', prompt: 'A pelican flying.', input_reference: image,
  }).asResponse());
  await capture('compact', openai.responses.compact({
    model, input: [{ role: 'user', content: [{ type: 'input_text', text: input }], type: 'message' }],
  }).asResponse());
  await capture('countMessages', anthropic.messages.countTokens(claude).asResponse());
  await capture('countMessagesTool', anthropic.messages.countTokens({
    model: claude.model,
    tools: [{ name: 'lookup', input_schema: { type: 'object' } }],
    messages: [{ role: 'user', content: [{ type: 'text', text: 'count these tokens' }] }],
  }).asResponse());
  await capture('geminiLimited', google.models.generateContent(generation));
  await capture('countGemini', google.models.countTokens(gemini));

  // 兼容入口接受的 OpenAI 扩展，Google SDK 默认不会添加。
  const extended = new GoogleGenAI({
    ...googleOptions, httpOptions: { ...googleOptions.httpOptions, extraBody: { reasoning_effort: 'high' } },
  });
  await capture('geminiReasoning', extended.models.generateContent({ ...gemini, model: 'gemini-3-pro' }));

  // 工具调用和对应的结果必须成对。保留多轮输入，覆盖转到 Gemini 原生端点的路径。
  const call = { name: 'read', arguments: '{}' };
  const id = 'call_1';
  await capture('chatHistory', openai.chat.completions.create({ ...chat, messages: [
    ...messages, { role: 'assistant', tool_calls: [{ id, type: 'function', function: call }] },
    { role: 'tool', tool_call_id: id, content: 'ok' }, ...messages,
  ] }).asResponse());
  await capture('responsesHistory', openai.responses.create({ model, input: [
    ...messages, { type: 'function_call', call_id: id, ...call },
    { type: 'function_call_output', call_id: id, output: 'ok' }, ...messages,
  ] }).asResponse());
  await capture('messagesHistory', anthropic.messages.create({ ...claude, max_tokens: 16, messages: [
    ...messages, { role: 'assistant', content: [{ type: 'tool_use', id, name: call.name, input: {} }] },
    { role: 'user', content: [{ type: 'tool_result', tool_use_id: id, content: 'ok' }, { type: 'text', text: input }] },
  ] }).asResponse());
  await capture('messagesThinking', anthropic.messages.create({
    ...claude, max_tokens: 4096,
    thinking: { type: 'adaptive', display: 'omitted' }, output_config: { effort: 'low' },
    system: [{ type: 'text', text: 'Answer briefly.', cache_control: { type: 'ephemeral' } }],
  }).asResponse());
  await capture('responsesCustomHistory', openai.responses.create({
    model: 'gpt-5', tools: [{ type: 'custom', name: call.name, format: { type: 'text' } }],
    input: [
      ...messages, { type: 'custom_tool_call', call_id: id, name: call.name, input: image.name },
      { type: 'custom_tool_call_output', call_id: id, output: [{ type: 'input_image', image_url: imageUrl, detail: 'auto' }] },
    ],
  }).asResponse());
  const geminiCall = createPartFromFunctionCall(call.name, {});
  geminiCall.functionCall.id = id;
  await capture('geminiHistory', google.models.generateContent({
    ...gemini,
    contents: [
      { role: 'user', parts: [{ text: input }, { inlineData: { mimeType: image.type, data: png.toString('base64') } }] },
      { role: 'model', parts: [geminiCall] },
      { role: 'user', parts: [createPartFromFunctionResponse(id, call.name, { output: 'ok' })] },
    ],
    config: { tools: [{ functionDeclarations: [{ name: call.name }] }], thinkingConfig: { thinkingBudget: 1024 } },
  }));

  const ws = new WebSocketServer({ server });
  const connected = once(ws, 'connection');
  const client = new ResponsesWS(openai);
  const [socket] = await connected;
  for (const [name, turn] of [
    ['websocket', { input: messages }],
    ['preview', { generate: false, input: [] }],
    ['websocketFile', { input: [{ role: 'user', content: [
      { type: 'input_file', file_id: 'file-metapi-deleted' }, { type: 'input_text', text: input },
    ] }] }],
    ['websocketPriority', { input: messages, service_tier: 'priority' }],
    ['websocketToolResult', { input: [{ type: 'function_call_output', call_id: id, output: 'ok' }] }],
  ]) {
    const frame = once(socket, 'message');
    client.send({ type: 'response.create', model, ...turn });
    samples[name] = JSON.parse(String((await frame)[0]));
  }
  client.close();
  ws.close();
} finally {
  server.closeAllConnections();
  server.close();
}

// 一行一个请求，便于逐项比较 SDK 更新前后的差异。
const lines = Object.entries(samples).map(([key, value]) => '  "' + key + '": ' + JSON.stringify(value));
console.log('{\n' + lines.join(',\n') + '\n}');
