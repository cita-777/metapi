import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { MOCK_MODEL, startMockUpstream } from './mock-upstream.mjs';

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
    const response = await fetch(slow.url + '/v1/chat/completions', {
      method: 'POST',
      headers: { authorization: 'Bearer fake', 'content-type': 'application/json' },
      body: JSON.stringify({ model: 'mock-slow', stream: true }),
    });
    const frames = (await response.text()).trimEnd().split('\n\n');
    expect(frames.at(-1)).toBe('data: [DONE]');
    expect(performance.now() - started).toBeGreaterThanOrEqual((frames.length - 1) * (delayMs - 2));
  } finally {
    await slow.close();
  }
});

describe.each(['chat/completions', 'responses', 'messages', 'gemini'])('%s', (protocol) => {
  function send(model: string, stream: boolean, token = 'fixture-secret') {
    const path = protocol === 'gemini'
      ? `/v1beta/models/${model}:${stream ? 'streamGenerateContent?alt=sse&' : 'generateContent?'}key=${token}`
      : '/v1/' + protocol;
    const headers = new Headers({ 'content-type': 'application/json' });
    if (token && protocol !== 'gemini') {
      if (protocol === 'messages') headers.set('x-api-key', token);
      else headers.set('authorization', 'Bearer ' + token);
    }
    return fetch(server.url + path, { method: 'POST', headers, body: JSON.stringify({ model, stream }) });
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
