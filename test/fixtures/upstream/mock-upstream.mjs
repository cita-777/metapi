import { setTimeout as delay } from 'node:timers/promises';
import { createServer } from 'node:http';
import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';
import { createReplay, loadCassette, queryObject, renderSseFrame, requestKey } from './cassette.mjs';

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1']);

export const MOCK_MODEL = 'mock-chat';
export const MOCK_FALLBACK_503_MODEL = 'mock-503-fallback-404';

// 正常文本分两帧，便于验证增量和取消。固定用量用于核对记账，故障和缺字段场景单独注入。
const data = (payload) => `data: ${JSON.stringify(payload)}\n\n`;
const event = (type, payload = {}) => `event: ${type}\n${data({ type, ...payload })}`;
const error = { type: 'server_error', code: 'server_error', message: 'mock stream interrupted' };

function chat({ model, text, parts, usage, failed, hold, includeUsage }) {
  const base = { id: 'chatcmpl-mock', model, created: 1706000000 };
  // https://developers.openai.com/api/reference/resources/chat/subresources/completions/streaming-events
  const chunk = (delta, finish_reason = null) => data({
    ...base, object: 'chat.completion.chunk', choices: [{ index: 0, delta, finish_reason, logprobs: null }],
    usage: includeUsage && usage ? null : undefined,
  });
  return {
    body: {
      ...base, object: 'chat.completion',
      choices: [{ index: 0, message: { role: 'assistant', content: text }, finish_reason: 'stop', logprobs: null }],
      usage,
    },
    frames: hold
      ? [chunk({ role: 'assistant' }), chunk({ content: parts[0] })]
      : [
        chunk({ role: 'assistant' }),
        ...parts.map((content) => chunk({ content })),
        ...(failed
          ? [data(model === 'mock-500-midstream-untyped' ? { error } : { type: 'error', error })]
          : [
            chunk({}, 'stop'),
            ...(includeUsage && usage ? [data({ ...base, object: 'chat.completion.chunk', choices: [], usage })] : []),
            'data: [DONE]\n\n',
          ]),
      ],
  };
}

function responses({ model, text, parts, usage, failed, hold }) {
  const part = { type: 'output_text', text, annotations: [], logprobs: [] };
  const item = { type: 'message', role: 'assistant', id: 'msg_mock', status: 'completed', content: [part] };
  const active = { ...item, status: 'in_progress', content: [] };
  // https://github.com/openai/openai-openapi （Response、ResponseUsage、ResponseStreamEvent）
  const start = {
    object: 'response', id: 'resp_mock', created_at: 1706000000, model,
    status: 'in_progress', output: [], error: null, incomplete_details: null,
    access_programs: null, instructions: null, metadata: {}, temperature: 1, top_p: 1,
    parallel_tool_calls: true, tools: [], tool_choice: 'auto',
  };
  const body = {
    ...start, status: 'completed', output: [item],
    usage: usage && {
      input_tokens: usage.prompt_tokens, output_tokens: usage.completion_tokens, total_tokens: usage.total_tokens,
      input_tokens_details: { cached_tokens: 0, cache_write_tokens: 0 },
      output_tokens_details: { reasoning_tokens: 0 },
    },
  };
  const index = { item_id: item.id, output_index: 0, content_index: 0 };
  let sequence_number = 0;
  const frame = (type, fields) => event(type, { ...fields, sequence_number: sequence_number++ });
  const prefix = [
    frame('response.created', { response: start }),
    frame('response.in_progress', { response: start }),
  ];
  if (model === 'mock-skill') {
    const call = { type: 'function_call', id: 'fc_skill', call_id: 'call_skill', name: 'Skill' };
    const position = { item_id: call.id, output_index: 0 };
    const fragments = ['{"skill":', '"demo:review"}'];
    const completed = { ...call, status: 'completed', arguments: fragments.join('') };
    const result = { ...body, output: [completed] };
    return {
      body: result,
      frames: [
        ...prefix,
        frame('response.output_item.added', {
          output_index: 0, item: { ...call, status: 'in_progress', arguments: '' },
        }),
        ...fragments.map((delta) => frame('response.function_call_arguments.delta', { ...position, delta })),
        frame('response.function_call_arguments.done', { ...position, name: call.name, arguments: completed.arguments }),
        frame('response.output_item.done', { output_index: 0, item: completed }),
        frame('response.completed', { response: result }),
      ],
    };
  }
  prefix.push(
    frame('response.output_item.added', { output_index: 0, item: active }),
    frame('response.content_part.added', { ...index, part: { ...part, text: '' } }),
  );
  return {
    body,
    frames: hold
      ? [...prefix, frame('response.output_text.delta', { ...index, delta: parts[0], logprobs: [] })]
      : [
        ...prefix,
        ...parts.map((delta) => frame('response.output_text.delta', { ...index, delta, logprobs: [] })),
        ...(failed ? [frame('response.failed', { response: { ...start, status: 'failed', error } })] : [
          frame('response.output_text.done', { ...index, text, logprobs: [] }),
          frame('response.content_part.done', { ...index, part }),
          frame('response.output_item.done', { output_index: 0, item }),
          frame('response.completed', { response: body }),
        ]),
      ],
  };
}

// https://platform.claude.com/docs/en/build-with-claude/streaming
function messages({ model, text, parts, usage, failed, hold }) {
  const start = {
    id: 'msg_mock', model, type: 'message', role: 'assistant', content: [],
    stop_reason: null, stop_sequence: null, usage: usage && { input_tokens: 3, output_tokens: 0 },
  };
  const prefix = [
    event('message_start', { message: start }),
    event('content_block_start', { index: 0, content_block: { type: 'text', text: '' } }),
  ];
  return {
    body: {
      ...start, content: [{ type: 'text', text }], stop_reason: 'end_turn',
      usage: usage && { input_tokens: 3, output_tokens: 1 },
    },
    frames: hold
      ? [...prefix, event('content_block_delta', { index: 0, delta: { type: 'text_delta', text: parts[0] } })]
      : [
        ...prefix,
        ...parts.map((text) => event('content_block_delta', { index: 0, delta: { type: 'text_delta', text } })),
        ...(failed ? [event('error', { error: { type: 'api_error', message: error.message } })] : [
          event('content_block_stop', { index: 0 }),
          event('message_delta', {
            delta: { stop_reason: 'end_turn', stop_sequence: null }, usage: usage && { output_tokens: 1 },
          }),
          event('message_stop'),
        ]),
      ],
  };
}

// https://ai.google.dev/api/generate-content
function gemini({ model, text, parts, usage, failed, hold }) {
  const chunk = (text, final) => ({
    modelVersion: model,
    candidates: [{
      index: 0, content: { role: 'model', parts: [{ text }] }, finishReason: final ? 'STOP' : undefined,
    }],
    usageMetadata: final && usage ? { promptTokenCount: 3, candidatesTokenCount: 1, totalTokenCount: 4 } : undefined,
  });
  return {
    body: chunk(text, true),
    frames: hold
      ? [data(chunk(parts[0], false))]
      : [
        ...parts.map((part, i) => data(chunk(part, !failed && i === parts.length - 1))),
        ...(failed ? [data({ error: { code: 500, status: 'INTERNAL', message: error.message } })] : []),
      ],
  };
}

function scenario(protocol, model, includeUsage = false) {
  const failed = model === 'mock-500-midstream' || model === 'mock-500-midstream-untyped';
  const hold = model === 'mock-hold';
  const parts = failed ? ['partial', ' answer'] : ['ok ', model];
  return protocol({
    model, text: parts.join(''), parts, failed, hold, includeUsage,
    usage: model === 'mock-no-usage' ? undefined : { prompt_tokens: 3, completion_tokens: 1, total_tokens: 4 },
  });
}

export function chatCompletionBody(model = MOCK_MODEL) {
  return scenario(chat, model).body;
}

export function chatStreamChunks(model = MOCK_MODEL) {
  return scenario(chat, model).frames.join('');
}

function hasToken(request, url) {
  return /^Bearer\s+\S+/i.test(request.headers.authorization ?? '')
    || request.headers['x-api-key']?.trim() || request.headers['x-goog-api-key']?.trim()
    || url.searchParams.get('key')?.trim();
}

async function readText(request) {
  const chunks = [];
  for await (const chunk of request) chunks.push(chunk);
  return Buffer.concat(chunks).toString('utf8');
}

/**
 * 回放模式：推理请求（非 GET）按录制顺序逐条匹配，返回录制的状态、白名单响应头和正文或 SSE 帧序列。
 * 匹配不上的请求不消耗录制，返回 500 cassette_unmatched 并记入报告；GET 仍走内置的健康、模型和计费查询。
 * replaySpeed 为 0 时不等待，1 按录制的相对时间回放。
 */
function createReplayHandler({ exchanges, replaySpeed, requests }) {
  const player = createReplay(exchanges);
  async function handle(request, response, url, json) {
    const text = await readText(request);
    let body = null;
    if (text) {
      try {
        body = JSON.parse(text);
      } catch {
        body = text;
      }
    }
    const live = { method: request.method, path: url.pathname, query: queryObject(url.searchParams), body };
    const authorized = Boolean(hasToken(request, url));
    const exchange = player.take(live, authorized ? undefined : 'missing-token');
    const { model, stream } = requestKey(live);
    const status = exchange ? exchange.response.status : authorized ? 500 : 401;
    const entry = { path: url.pathname, model, stream, status, aborted: false };
    requests.push(entry);
    if (!exchange) {
      return json(status, {
        error: authorized
          ? { type: 'cassette_unmatched', message: 'request does not match the next cassette exchange' }
          : { message: 'missing token' },
      });
    }
    const recorded = exchange.response;
    if (!recorded.stream) {
      response.writeHead(recorded.status, { 'content-type': 'application/json; charset=utf-8', ...recorded.headers });
      response.end(typeof recorded.body === 'string' ? recorded.body : JSON.stringify(recorded.body));
      return;
    }
    const controller = new AbortController();
    response.once('close', () => {
      entry.aborted = !response.writableFinished;
      controller.abort();
    });
    response.writeHead(recorded.status, { 'content-type': 'text/event-stream; charset=utf-8', ...recorded.headers });
    let previous = 0;
    for (const frame of recorded.stream) {
      if (replaySpeed > 0 && frame.t > previous) {
        await delay((frame.t - previous) / replaySpeed, undefined, { signal: controller.signal }).catch(() => {});
      }
      previous = Math.max(previous, frame.t);
      if (response.destroyed) return;
      response.write(renderSseFrame(frame));
    }
    response.end();
  }
  return { handle, report: () => player.report() };
}

/**
 * @typedef {{ path: string, model: string | null, stream: boolean, status: number, aborted: boolean }} MockRequest
 * @param {object} [options]
 * @param {string} [options.host]
 * @param {number} [options.port]
 * @param {number} [options.delayMs]
 * @param {string[]} [options.models]
 * @param {Record<string, unknown>} [options.openRouterPricing]
 * @param {import('./cassette.mjs').ReplayExchange[]} [options.replay]
 * @param {number} [options.replaySpeed]
 * @param {(text: string, headers: import('node:http').IncomingHttpHeaders) => void} [options.onJsonBody]
 * @returns {Promise<{
 *   host: string, port: number, url: string, requests: MockRequest[],
 *   replayReport: () => ReturnType<ReturnType<typeof createReplay>['report']> | undefined,
 *   close: () => Promise<void>
 * }>}
 */
export function startMockUpstream({
  host = '127.0.0.1', port = 0, delayMs = 100, models, openRouterPricing, replay, replaySpeed = 0, onJsonBody,
} = {}) {
  if (!LOOPBACK_HOSTS.has(host)) throw new Error('mock upstream only binds to loopback');
  /** @type {MockRequest[]} */
  const requests = [];
  const replayer = replay ? createReplayHandler({ exchanges: replay, replaySpeed, requests }) : undefined;
  // 回放时默认只报录制里出现过的模型，计费查询才能按真实模型名命中价格。
  const served = models ?? (replay
    ? [...new Set(replay.map((exchange) => requestKey(exchange.request).model).filter(Boolean))]
    : [MOCK_MODEL]);
  const server = createServer(async (request, response) => {
    const url = new URL(request.url || '/', 'http://127.0.0.1');
    const path = url.pathname;
    const json = (status, payload) => {
      response.writeHead(status, { 'content-type': 'application/json; charset=utf-8' });
      response.end(JSON.stringify(payload));
    };
    if (request.method === 'GET') {
      if (path === '/healthz') return json(200, { ok: true });
      if (path === '/v1/models' || path === '/models') {
        if (!hasToken(request, url)) return json(401, { error: { message: 'missing token' } });
        return json(200, { object: 'list', data: served.map((id) => ({ id, object: 'model' })) });
      }
      // Gemini 原生模型列表：gemini 平台先查这里，key 放在查询参数里。
      if (path === '/v1beta/models') {
        if (!hasToken(request, url)) return json(401, { error: { message: 'missing token' } });
        return json(200, { models: served.map((id) => ({ name: `models/${id}` })) });
      }
      if (path === '/api/v1/models/user' || path === '/models/user') {
        return json(200, { data: served.map((id) => ({
          id, architecture: { modality: 'text->text' }, pricing: openRouterPricing ?? { prompt: '0.000002', completion: '0.000002' },
        })) });
      }
      if (path === '/api/pricing') {
        return json(200, { data: served.map((model_name) => ({ model_name, model_ratio: 1, completion_ratio: 1 })) });
      }
      if (path === '/api/available_model') {
        const price = { type: 'tokens', input: 2, output: 2 };
        return json(200, { data: Object.fromEntries(served.map((model) => [model, { price }])) });
      }
      if (path === '/api/user_group_map') return json(200, { data: { default: { ratio: 1 } } });
      if (path === '/api/log/self' || path === '/api/v1/usage') return json(200, { data: [] });
    }
    if (replayer && request.method !== 'GET') return replayer.handle(request, response, url, json);
    const native = /^\/v1(?:beta)?\/models\/([^/]+):(generateContent|streamGenerateContent)$/.exec(path);
    const protocol = native ? gemini : {
      '/chat/completions': chat, '/responses': responses, '/messages': messages,
    }[path.replace(/^\/(?:api\/v1|v1|v1beta\/openai)(?=\/)/, '')];
    if (request.method !== 'POST' || !protocol) return json(404, { error: 'not found' });

    let model, stream, includeUsage;
    try {
      const text = await readText(request);
      onJsonBody?.(text, request.headers);
      const body = JSON.parse(text || '{}');
      includeUsage = body.stream_options?.include_usage === true;
      model = native ? decodeURIComponent(native[1]) : body.model || MOCK_MODEL;
      stream = native ? native[2] === 'streamGenerateContent' : body.stream === true;
      if (typeof model !== 'string') return json(400, { error: 'invalid model' });
    } catch {
      return json(400, { error: 'invalid request' });
    }

    const fallback503PrimaryPath = model === MOCK_FALLBACK_503_MODEL
      ? '/v1/responses'
      : model === 'mock-chat-503-fallback-404'
        ? '/v1/chat/completions'
        : null;
    if (fallback503PrimaryPath) {
      const status = !hasToken(request, url) ? 401 : path === fallback503PrimaryPath ? 503 : 404;
      const entry = { path, model, stream, status, aborted: false };
      requests.push(entry);
      if (status === 401) return json(401, { error: { message: 'mock HTTP 401' } });
      if (status === 503) return json(503, { error: { message: '当前分组上游负载已饱和' } });
      return json(404, { error: { message: '404 page not found' } });
    }

    const status = !hasToken(request, url) || model === 'mock-auth-fail' ? 401
      : model === 'mock-429' ? 429 : model === 'mock-500' ? 500 : 200;
    // 只记录推理请求，不存原始 URL（Gemini key）、请求头或正文。
    const entry = { path, model, stream, status, aborted: false };
    requests.push(entry);
    if (status !== 200) return json(status, { error: { message: `mock HTTP ${status}` } });
    const { body, frames } = scenario(protocol, model, includeUsage);
    if (!stream) return json(200, body);

    const controller = new AbortController();
    response.once('close', () => {
      entry.aborted = !response.writableFinished;
      controller.abort();
    });
    response.writeHead(200, { 'content-type': 'text/event-stream; charset=utf-8' });
    for (const [index, frame] of frames.entries()) {
      if (model === 'mock-slow' && index > 0) {
        await delay(delayMs, undefined, { signal: controller.signal }).catch(() => {});
      }
      if (response.destroyed) return;
      response.write(frame);
    }
    if (model === 'mock-hold') {
      await new Promise((resolveHold) => {
        if (controller.signal.aborted) return resolveHold(undefined);
        controller.signal.addEventListener('abort', () => resolveHold(undefined), { once: true });
      });
      if (response.destroyed) return;
    }
    response.end();
  });

  return new Promise((resolveListen, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      const address = server.address();
      const boundPort = typeof address === 'object' && address ? address.port : port;
      const urlHost = host === '::1' ? '[::1]' : host;
      resolveListen({
        host, requests,
        port: boundPort,
        replayReport: () => replayer?.report(),
        url: `http://${urlHost}:${boundPort}`,
        close: () => new Promise((done, fail) => {
          server.close((error) => (error ? fail(error) : done()));
          server.closeAllConnections();
        }),
      });
    });
  });
}

const isMain = process.argv[1]
  && resolve(fileURLToPath(import.meta.url)) === resolve(process.argv[1]);

if (isMain) {
  const flag = (name) => {
    const index = process.argv.indexOf(name);
    return index >= 0 ? process.argv[index + 1] : undefined;
  };
  const port = Number(flag('--port') ?? 0);
  const delayMs = Number(flag('--delay-ms') ?? 100);
  const replayFile = flag('--replay');
  const replaySpeed = Number(flag('--replay-speed') ?? 0);
  Promise.resolve().then(() => startMockUpstream({
    port, delayMs, replaySpeed, replay: replayFile ? loadCassette(replayFile) : undefined,
  })).then((started) => {
    console.log(started.url);
    if (!replayFile) return;
    // 回放模式收到 SIGINT/SIGTERM 时输出报告；有未匹配请求或未消费录制则以 1 退出。
    const finish = async () => {
      await started.close();
      const report = started.replayReport();
      console.log(`replay report: ${JSON.stringify(report)}`);
      process.exitCode = report.unmatched.length || report.unconsumed.length ? 1 : 0;
    };
    process.once('SIGINT', finish);
    process.once('SIGTERM', finish);
  }).catch((error) => {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  });
}
