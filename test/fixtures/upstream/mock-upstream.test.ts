import { clientRequest, sendClient } from '../clients/index.mjs';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { redactExchanges, serializeCassette } from './cassette.mjs';
import { MOCK_FALLBACK_503_MODEL, MOCK_MODEL, startMockUpstream } from './mock-upstream.mjs';

let server: Awaited<ReturnType<typeof startMockUpstream>>;
beforeAll(async () => { server = await startMockUpstream({ delayMs: 1000 }); });
afterAll(() => server.close());

it('only binds to loopback and serves health and authenticated models', async () => {
  expect(() => startMockUpstream({ host: '0.0.0.0' })).toThrow(/loopback/);
  expect(server.host).toBe('127.0.0.1');
  expect(await (await fetch(server.url + '/healthz')).json()).toEqual({ ok: true });
  const models = server.url + '/v1/models';
  expect((await fetch(models)).status).toBe(401);
  const result = await fetch(models, { headers: { authorization: 'Bearer fake' } });
  expect(await result.json()).toMatchObject({ data: [{ id: MOCK_MODEL }] });
  const native = server.url + '/v1beta/models';
  expect((await fetch(native)).status).toBe(401);
  expect(await (await fetch(native + '?key=fake')).json()).toEqual({ models: [{ name: `models/${MOCK_MODEL}` }] });
});

it('serves the pricing and usage lookups that billing queries', async () => {
  const get = async (path: string) => (await fetch(server.url + path)).json();
  expect(await get('/api/pricing')).toEqual({ data: [{ model_name: MOCK_MODEL, model_ratio: 1, completion_ratio: 1 }] });
  expect(await get('/api/available_model')).toEqual({
    data: { [MOCK_MODEL]: { price: { type: 'tokens', input: 2, output: 2 } } },
  });
  expect(await get('/api/user_group_map')).toEqual({ data: { default: { ratio: 1 } } });
  for (const path of ['/api/log/self', '/api/v1/usage']) expect(await get(path)).toEqual({ data: [] });
});

it('waits the configured delay between mock-slow frames', async () => {
  // 下界大于默认 100ms 时的总耗时，才能证明用的是传入的 delayMs。
  const delayMs = 120;
  const slow = await startMockUpstream({ delayMs });
  try {
    const started = performance.now();
    const response = await sendClient(slow.url, clientRequest('chatStream', 'mock-slow', 'fake'));
    const frames = (await response.text()).trimEnd().split('\n\n');
    expect(frames.at(-1)).toBe('data: [DONE]');
    expect(performance.now() - started).toBeGreaterThanOrEqual((frames.length - 1) * (delayMs - 2));
  } finally {
    await slow.close();
  }
});

it('Chat 未请求流式用量时不额外发送用量', async () => {
  const response = await sendClient(server.url, clientRequest('chatStream', 'sample', 'fixture-secret'));
  const stream = await response.text();
  expect(stream).toContain('[DONE]');
  expect(stream).not.toContain('"usage"');
});

describe.each(['chat', 'responses', 'messages', 'gemini'])('%s', (protocol) => {
  function send(model: string, stream: boolean, token = 'fixture-secret') {
    const sample = protocol === 'chat' ? 'chatUsage' : protocol + 'Stream';
    return sendClient(server.url, clientRequest(stream ? sample : protocol, model, token));
  }

  it('returns model-specific content and framed usage', async () => {
    const body = await (await send('sample', false)).text();
    expect(body).toContain('ok sample');
    expect(body).toContain('usage');
    const response = await send('sample', true);
    expect(response.headers.get('content-type')).toContain('text/event-stream');
    const text = await response.text();
    const frames = text.trimEnd().split('\n\n');
    expect(frames.length).toBeGreaterThan(1);
    expect(text).toContain('usage');
    expect(text).toContain('sample');
    if (protocol === 'chat') {
      expect(frames.pop()).toBe('data: [DONE]');
      const chunks = frames.map((frame) => JSON.parse(frame.slice(6)));
      expect(chunks.pop()).toMatchObject({ choices: [], usage: { total_tokens: 4 } });
      expect(chunks.every((chunk) => chunk.usage === null)).toBe(true);
    }
    if (protocol === 'responses' || protocol === 'messages') {
      const events = frames.map((frame, i) => {
        const [name, data] = frame.split('\n');
        const payload = JSON.parse(data.slice(6));
        expect(name).toBe('event: ' + payload.type);
        if (protocol === 'responses') expect(payload.sequence_number).toBe(i);
        return payload.type;
      });
      expect(events).toEqual(protocol === 'messages' ? [
        'message_start', 'content_block_start', 'content_block_delta', 'content_block_delta',
        'content_block_stop', 'message_delta', 'message_stop',
      ] : [
        'response.created', 'response.in_progress', 'response.output_item.added', 'response.content_part.added',
        'response.output_text.delta', 'response.output_text.delta', 'response.output_text.done',
        'response.content_part.done', 'response.output_item.done', 'response.completed',
      ]);
    }
  });

  it.each([['mock-429', 429], ['mock-500', 500], ['mock-auth-fail', 401]] as const)(
    'returns the selected status for %s', async (model, status) => {
      expect((await send(model, true)).status).toBe(status);
    },
  );

  it('模拟主端点 503 饱和而回退端点返回路径 404', async () => {
    const response = await send(MOCK_FALLBACK_503_MODEL, false);
    const body = await response.json();
    if (protocol === 'responses') {
      expect(response.status).toBe(503);
      expect(body).toMatchObject({ error: { message: '当前分组上游负载已饱和' } });
    } else {
      expect(response.status).toBe(404);
      expect(body).toMatchObject({ error: { message: '404 page not found' } });
    }
  });

  it('requires a token and never captures credentials', async () => {
    expect((await send('sample', false, '')).status).toBe(401);
    expect(JSON.stringify(server.requests)).not.toContain('fixture-secret');
  });

  it('omits usage from every payload on request', async () => {
    for (const stream of [false, true]) {
      const text = await (await send('mock-no-usage', stream)).text();
      expect(text).toContain('mock-no-usage');
      expect(text).not.toContain('"usage');
    }
  });

  it('fails after delivering partial content', async () => {
    const text = await (await send('mock-500-midstream', true)).text();
    expect(text).toMatch(/partial[\s\S]+mock stream interrupted/);
    expect(text).not.toMatch(/response.completed|message_stop|\[DONE\]|"STOP"/);
  });

  it('observes cancellation of a slow stream', async () => {
    const response = await send('mock-slow', true);
    const reader = response.body!.getReader();
    expect((await reader.read()).done).toBe(false);
    await reader.cancel();
    await vi.waitFor(() => expect(server.requests.at(-1)).toMatchObject({ model: 'mock-slow', aborted: true }));
  });
});

describe('replay mode', () => {
  const ask = (stream: boolean) => clientRequest(stream ? 'chatStream' : 'chat', 'cassette-chat').body;
  const cassette = redactExchanges([
    {
      request: { method: 'POST', path: '/v1/chat/completions', query: {}, headers: {}, body: ask(true) },
      response: {
        status: 200, headers: { 'content-type': 'text/event-stream' },
        stream: [{ t: 0, data: { id: 'chatcmpl-1a2b3c4d', choices: [{ delta: { content: 'hi' } }] } }, { t: 150, data: '[DONE]' }],
      },
    },
    {
      request: { method: 'POST', path: '/v1/chat/completions', query: {}, headers: {}, body: ask(false) },
      response: { status: 429, headers: { 'content-type': 'application/json', 'retry-after': '3' }, body: { error: { message: 'slow down' } } },
    },
  ]);
  const post = (url: string, body: unknown, headers: Record<string, string> = { authorization: 'Bearer fake' }) => fetch(
    url + '/v1/chat/completions',
    { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(body) },
  );

  it('serves recorded exchanges in order with their status, headers and frames', async () => {
    const replay = await startMockUpstream({ replay: cassette });
    try {
      const streamed = await post(replay.url, { ...ask(true), max_tokens: 8 });
      expect(streamed.headers.get('content-type')).toBe('text/event-stream');
      expect(await streamed.text()).toBe('data: {"id":"chatcmpl-cassette1","choices":[{"delta":{"content":"hi"}}]}\n\ndata: [DONE]\n\n');
      const limited = await post(replay.url, ask(false));
      expect(limited.status).toBe(429);
      expect(limited.headers.get('retry-after')).toBe('3');
      expect(await limited.json()).toEqual({ error: { message: 'slow down' } });
      // 计费查询仍由内置处理，默认按录制里的模型名报价。
      expect(await (await fetch(replay.url + '/api/pricing')).json()).toEqual({
        data: [{ model_name: 'cassette-chat', model_ratio: 1, completion_ratio: 1 }],
      });
      expect(replay.requests).toMatchObject([{ model: 'cassette-chat', stream: true, status: 200 }, { stream: false, status: 429 }]);
      expect(replay.replayReport()).toEqual({ unmatched: [], unconsumed: [] });
    } finally {
      await replay.close();
    }
  });

  it('reports unmatched and unauthenticated requests without consuming the cassette', async () => {
    const replay = await startMockUpstream({ replay: cassette });
    try {
      const wrong = await post(replay.url, { ...ask(true), model: 'other' });
      expect(wrong.status).toBe(500);
      expect(await wrong.json()).toMatchObject({ error: { type: 'cassette_unmatched' } });
      expect((await post(replay.url, ask(true), {})).status).toBe(401);
      expect((await post(replay.url, ask(true))).status).toBe(200);
      const report = replay.replayReport();
      expect(report.unmatched).toMatchObject([
        { request: { model: 'other' }, expected: { seq: 0 } },
        { reason: 'missing-token', expected: { seq: 0 } },
      ]);
      expect(report.unconsumed).toMatchObject([{ seq: 1, request: { stream: false } }]);
    } finally {
      await replay.close();
    }
  });

  it('paces frames by the recorded timing when asked', async () => {
    const replay = await startMockUpstream({ replay: cassette.slice(0, 1), replaySpeed: 1 });
    try {
      const started = performance.now();
      await (await post(replay.url, ask(true))).text();
      expect(performance.now() - started).toBeGreaterThanOrEqual(140);
    } finally {
      await replay.close();
    }
  });

  it('prints the report and exits non-zero when a command-line replay is incomplete', async () => {
    const directory = mkdtempSync(join(tmpdir(), 'metapi-replay-cli-'));
    try {
      const file = join(directory, 'openai-chat--cli.jsonl');
      writeFileSync(file, serializeCassette(cassette));
      const child = spawn(process.execPath, [fileURLToPath(new URL('./mock-upstream.mjs', import.meta.url)), '--replay', file], {
        env: { PATH: process.env.PATH ?? '' }, stdio: ['ignore', 'pipe', 'pipe'],
      });
      let stdout = '';
      const { promise: url, resolve: gotUrl } = Promise.withResolvers<string>();
      child.stdout.setEncoding('utf8').on('data', (chunk: string) => {
        stdout += chunk;
        if (stdout.includes('\n')) gotUrl(stdout.slice(0, stdout.indexOf('\n')));
      });
      const closed = once(child, 'close');
      expect((await post(await url, ask(true))).status).toBe(200);
      child.kill('SIGTERM');
      const [code] = await closed;
      expect(code).toBe(1);
      const report = JSON.parse(stdout.split('replay report: ')[1]);
      expect(report).toMatchObject({ unmatched: [], unconsumed: [{ seq: 1 }] });
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });
});
