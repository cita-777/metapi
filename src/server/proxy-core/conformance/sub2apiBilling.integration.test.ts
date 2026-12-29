import { sseData, useProxyConformance } from '../../test-fixtures/proxyConformance.js';
import Fastify from 'fastify';
import { eq } from 'drizzle-orm';
import { afterEach, expect, it, vi } from 'vitest';
import { parseProxyLogMessageMeta } from '../../services/proxyLogMessage.js';

const harness = useProxyConformance();
afterEach(() => { vi.useRealTimers(); });

it.each([
  { actualCost: 0.001904835, multiplier: 0.03, delayed: false },
  { actualCost: 0, multiplier: 0, delayed: true },
])('Sub2API 流结束后按实际费用 $actualCost 结算一次（延迟入账 $delayed）', async ({
  actualCost, multiplier, delayed,
}) => {
  const model = 'gpt-5.4';
  const usage = { input_tokens: 215101, output_tokens: 466, total_tokens: 215567 };
  const upstream = Fastify({ forceCloseConnections: true });
  let lookups = 0;
  // 补查必须在客户端可读完 SSE 后才能成功，防止延迟写入拖住下游。
  let finishReading!: () => void;
  const downstreamFinished = new Promise<void>((resolve) => { finishReading = resolve; });
  upstream.post('/v1/responses', (_request, reply) => {
    vi.setSystemTime(Date.now() + 64_000);
    const response = { id: 'resp_fixture', object: 'response', model, status: 'completed', output: [], usage };
    return reply.type('text/event-stream').send(
      `event: response.completed\ndata: ${JSON.stringify({ type: 'response.completed', response })}\n\n`,
    );
  });
  upstream.get('/api/pricing', () => ({ data: [{ model_name: model, model_ratio: 1, completion_ratio: 1 }] }));
  upstream.get('/api/v1/usage', async () => {
    lookups++;
    if (delayed && lookups > 1) await downstreamFinished;
    const items = delayed && lookups === 1 ? [] : [{
      id: 1, model, api_key: { key: 'fake' }, duration_ms: 14764, created_at: new Date(Date.now() - 4000),
      input_tokens: 1213, output_tokens: 466, cache_read_tokens: 213888, cache_creation_tokens: 0,
      input_cost: 0.0030325, output_cost: 0.00699, cache_read_cost: 0.053472, cache_creation_cost: 0,
      total_cost: 0.0634945, actual_cost: actualCost, rate_multiplier: multiplier,
    }];
    return { code: 0, data: { items } };
  });
  try {
    const url = await upstream.listen({ host: '127.0.0.1', port: 0 });
    const created = await harness.fixture('sub2api', [{ url, sourceModel: model }]);
    vi.useFakeTimers({ toFake: ['Date'] });
    const response = await harness.send('responses', created.model, created.key.key, true);
    const raw = await response.text();
    finishReading();
    expect(response.status, raw).toBe(200);
    expect(sseData(raw)).toContainEqual(expect.objectContaining({
      type: 'response.completed', response: expect.objectContaining({ usage: expect.objectContaining(usage) }),
    }));

    await vi.waitFor(async () => expect(await created.logs()).toHaveLength(1));
    const [log] = await created.logs();
    expect(log).toMatchObject({
      status: 'success', isStream: true, latencyMs: 64_000, estimatedCost: actualCost,
      promptTokens: 215101, completionTokens: 466, totalTokens: 215567,
    });
    expect(lookups).toBe(delayed ? 2 : 1);
    expect(parseProxyLogMessageMeta(log.errorMessage ?? '').usageSource).toBe('self-log');
    expect(JSON.parse(log.billingDetails!)).toMatchObject({
      usage: { billablePromptTokens: 1213, cacheReadTokens: 213888, cacheCreationTokens: 0 },
      pricing: { groupRatio: multiplier },
      breakdown: {
        inputPerMillion: actualCost ? 0.075 : 0, outputPerMillion: actualCost ? 0.45 : 0,
        cacheReadPerMillion: actualCost ? 0.0075 : 0, totalCost: actualCost,
      },
    });
    const { db, schema } = await import('../../db/index.js');
    expect(await db.select().from(schema.routeChannels).all()).toMatchObject([
      { id: created.channelIds[0], successCount: 1, totalCost: actualCost },
    ]);
    const key = await db.select().from(schema.downstreamApiKeys).where(eq(schema.downstreamApiKeys.id, created.key.id)).get();
    expect(key).toMatchObject({ usedRequests: 1, usedCost: actualCost });
    if (actualCost > 0) {
      const { tokenRouter } = await import('../../services/tokenRouter.js');
      const decision = await tokenRouter.explainSelection(created.model);
      expect(decision.candidates[0].reason).toContain('成本=实测:0.001905');
    }
  } finally {
    finishReading();
    await upstream.close();
  }
});

it('两个同用量的并发流按请求标识分别入账，免费请求也计入实测均价', async () => {
  const model = 'gpt-5.4';
  const upstream = Fastify({ forceCloseConnections: true });
  const usage = { input_tokens: 100, output_tokens: 5 };
  const arrived = new Set<string>();
  const bothArrived = Promise.withResolvers<void>();
  type Input = { content: { text: string }[] }[];
  upstream.post<{ Body: { input: Input } }>('/v1/responses', async (request, reply) => {
    const id = request.body.input[0].content[0].text;
    // 两个不同请求都到达后再返回，标识只取自请求内容。
    arrived.add(id);
    if (arrived.size === 2) bothArrived.resolve();
    await bothArrived.promise;
    const response = { id: 'resp_' + id, object: 'response', model, status: 'completed', output: [], usage };
    return reply.header('x-client-request-id', id).type('text/event-stream').send(
      `event: response.completed\ndata: ${JSON.stringify({ type: 'response.completed', response })}\n\n`,
    );
  });
  upstream.get('/api/pricing', () => ({ data: [{ model_name: model, model_ratio: 1, completion_ratio: 1 }] }));
  upstream.get('/api/v1/usage', () => ({
    code: 0, data: { items: [0, 0.004].map((actual_cost, i) => ({
      ...usage, model, id: i + 1, request_id: 'client:' + (i + 1), api_key: { key: 'fake' },
      created_at: Date.now(), duration_ms: 20, actual_cost,
    })) },
  }));
  try {
    const url = await upstream.listen({ host: '127.0.0.1', port: 0 });
    const created = await harness.fixture('sub2api', [{ url, sourceModel: model }]);
    const { db, schema } = await import('../../db/index.js');
    const { insertAndGetById } = await import('../../db/insertHelpers.js');
    const paidKey = await insertAndGetById<typeof created.key>({
      table: schema.downstreamApiKeys, idColumn: schema.downstreamApiKeys.id,
      values: { name: 'paid', key: created.key.key + '-paid', supportedModels: JSON.stringify([created.model]) },
      insertErrorMessage: '无法创建第二把下游密钥',
    });
    const requests = [
      { id: '1', key: created.key, cost: 0 },
      { id: '2', key: paidKey, cost: 0.004 },
    ];
    await Promise.all(requests.map(async ({ id, key }) => {
      const input = [{ type: 'message', role: 'user', content: [{ type: 'input_text', text: id }] }];
      const response = await harness.send('responses', created.model, key.key, true, { body: { input } });
      const raw = await response.text();
      expect(response.status, raw).toBe(200);
      expect(sseData(raw).find((event) => event.type === 'response.completed')?.response)
        .toMatchObject({ id: 'resp_' + id, usage });
    }));
    await vi.waitFor(async () => {
      const logs = await created.logs();
      expect(logs).toHaveLength(2);
      for (const { id, key, cost } of requests) {
        const log = logs.find((entry) => entry.downstreamApiKeyId === key.id);
        const saved = await db.select().from(schema.downstreamApiKeys).where(eq(schema.downstreamApiKeys.id, key.id)).get();
        expect(log, '请求 ' + id).toMatchObject({
          status: 'success', promptTokens: 100, completionTokens: 5, estimatedCost: cost,
        });
        expect(parseProxyLogMessageMeta(log?.errorMessage ?? '').usageSource).toBe('self-log');
        expect(saved, '请求 ' + id).toMatchObject({ usedRequests: 1, usedCost: cost });
      }
    });
    expect(await db.select().from(schema.routeChannels).all()).toMatchObject([{ successCount: 2, totalCost: 0.004 }]);
    const { tokenRouter } = await import('../../services/tokenRouter.js');
    expect((await tokenRouter.explainSelection(created.model)).candidates[0].reason).toContain('成本=实测:0.002000');
  } finally {
    bothArrived.resolve();
    await upstream.close();
  }
});

const directRequests = [
  ['completions', false], ['completions', true], ['embeddings', false],
] as const;

it.each(directRequests)('%s (stream=%s) 按上游响应头区分两条用量相同的账单', async (format, stream) => {
  const upstream = Fastify({ forceCloseConnections: true });
  const model = 'fixture-' + format;
  const output = format === 'completions' ? 1_000_000 : 0;
  const usage = { prompt_tokens: 1_000_000, completion_tokens: output, total_tokens: 1_000_000 + output };
  upstream.post('/v1/' + format, (_request, reply) => {
    reply.header('X-Client-Request-ID', 'second');
    const payload = format === 'completions' ? { choices: [{ text: 'ok' }], usage } : { data: [{ embedding: [1] }], usage };
    return stream ? reply.type('text/event-stream').send(`data: ${JSON.stringify(payload)}\n\ndata: [DONE]\n\n`) : payload;
  });
  let lookups = 0;
  upstream.get('/api/v1/usage', () => {
    lookups++;
    return { code: 0, data: { items: ['first', 'second'].map((id, i) => ({
      model, id: i + 1, request_id: 'client:' + id, api_key: { key: 'fake' },
      input_tokens: usage.prompt_tokens, output_tokens: output, created_at: Date.now(), duration_ms: 20,
      input_cost: output ? 0 : 1, output_cost: output ? 1 : 0, actual_cost: i ? 1 : 3, rate_multiplier: 1,
    })) } };
  });
  upstream.get('/api/pricing', () => ({ data: [] }));
  try {
    const url = await upstream.listen({ host: '127.0.0.1', port: 0 });
    const created = await harness.fixture('sub2api', [{ url, sourceModel: model }]);
    const response = await harness.send(format, created.model, created.key.key, stream);
    const body = await response.text();
    expect(response.status, body).toBe(200);
    expect(body).toContain(stream ? '[DONE]' : 'usage');
    await vi.waitFor(async () => expect(await created.logs()).toHaveLength(1));
    const [log] = await created.logs();
    expect(log.estimatedCost).toBe(1);
    expect(parseProxyLogMessageMeta(log.errorMessage ?? '').usageSource).toBe('self-log');
    expect(lookups).toBe(1);
    if (format === 'completions') {
      expect(JSON.parse(log.billingDetails!).breakdown).toMatchObject({
        inputPerMillion: 0, inputCost: 0, outputPerMillion: 1, outputCost: 1, totalCost: 1,
      });
    }
  } finally {
    await upstream.close();
  }
});

it.each([...directRequests, ['rerank', false]] as const)('%s (stream=%s) 显式零用量不认领同时完成的非零账单', async (format, stream) => {
  const upstream = Fastify({ forceCloseConnections: true });
  const model = 'fixture-zero-' + format;
  const usage = { prompt_tokens: 0, completion_tokens: 0, total_tokens: 0 };
  upstream.post('/v1/' + format, (_request, reply) => {
    const payload = format === 'completions' ? { choices: [{ text: 'ok' }], usage }
      : format === 'embeddings' ? { data: [{ embedding: [1] }], usage } : { results: [], usage };
    return stream ? reply.type('text/event-stream').send(`data: ${JSON.stringify(payload)}\n\ndata: [DONE]\n\n`) : payload;
  });
  upstream.get('/api/v1/usage', () => ({
    code: 0, data: { items: [{
      id: 1, model, api_key: { key: 'fake' }, created_at: Date.now(), duration_ms: 1,
      input_tokens: 100, output_tokens: 5, actual_cost: 1,
    }] },
  }));
  upstream.get('/api/pricing', () => ({ data: [{ model_name: model, model_ratio: 1, completion_ratio: 1 }] }));
  try {
    const url = await upstream.listen({ host: '127.0.0.1', port: 0 });
    const created = await harness.fixture('sub2api', [{ url, sourceModel: model }]);
    const response = await harness.send(format, created.model, created.key.key, stream);
    expect(response.status, await response.text()).toBe(200);
    await vi.waitFor(async () => expect(await created.logs()).toHaveLength(1));
    const [log] = await created.logs();
    expect(log).toMatchObject({ status: 'success', promptTokens: 0, completionTokens: 0, totalTokens: 0, estimatedCost: 0 });
    expect(parseProxyLogMessageMeta(log.errorMessage ?? '').usageSource).toBe('upstream');
    const { db, schema } = await import('../../db/index.js');
    expect(await db.select().from(schema.routeChannels).all()).toMatchObject([{ successCount: 1, totalCost: 0 }]);
  } finally {
    await upstream.close();
  }
});

it.each(directRequests)('%s (stream=%s) 未报告且补查无记录时，统计不增加已知用量样本', async (format, stream) => {
  const upstream = Fastify({ forceCloseConnections: true });
  const payload = format === 'completions' ? { choices: [{ text: 'ok' }] } : { data: [{ embedding: [1] }] };
  upstream.post('/v1/' + format, (_request, reply) => stream
    ? reply.type('text/event-stream').send(`data: ${JSON.stringify(payload)}\n\ndata: [DONE]\n\n`)
    : payload);
  upstream.get('/api/v1/usage', () => ({ code: 0, data: { items: [] } }));
  upstream.get('/api/pricing', () => ({ data: [] }));
  try {
    const url = await upstream.listen({ host: '127.0.0.1', port: 0 });
    const { model, key, logs } = await harness.fixture('sub2api', [{ url, sourceModel: 'fixture-missing-' + format }]);
    const response = await harness.send(format, model, key.key, stream);
    expect(response.status, await response.text()).toBe(200);
    await vi.waitFor(async () => expect(await logs()).toHaveLength(1));
    const [log] = await logs();
    expect(parseProxyLogMessageMeta(log.errorMessage ?? '').usageSource).toBe('unknown');
    const { summarizeUsageLogs } = await import('../../services/proxyLogQueryService.js');
    const { summary } = await summarizeUsageLogs({ downstreamApiKeyId: key.id });
    expect(summary).toMatchObject({
      totalCount: 1, tokenSamples: 0, unknownTokenCount: 1, knownTokens: null, totalTokens: null,
      costSamples: 0, unknownCostCount: 1, estimatedCost: null,
    });
  } finally {
    await upstream.close();
  }
});

it('Chat 流只有用量没有内容时，发送 502 之前仅查一次账单', async () => {
  const { config } = await import('../../config.js');
  const previous = config.proxyEmptyContentFailEnabled;
  const upstream = Fastify({ forceCloseConnections: true });
  const model = 'fixture-empty-chat';
  const usage = { prompt_tokens: 100, completion_tokens: 5, total_tokens: 105 };
  upstream.post('/v1/chat/completions', (_request, reply) => reply.type('text/event-stream').send(
    `data: ${JSON.stringify({ choices: [], usage })}\n\ndata: [DONE]\n\n`,
  ));
  let lookups = 0;
  upstream.get('/api/v1/usage', () => {
    lookups++;
    return { code: 0, data: { items: [] } };
  });
  upstream.get('/api/pricing', () => ({ data: [{ model_name: model, model_ratio: 1, completion_ratio: 1 }] }));
  try {
    config.proxyEmptyContentFailEnabled = true;
    const url = await upstream.listen({ host: '127.0.0.1', port: 0 });
    const created = await harness.fixture('sub2api', [{ url, sourceModel: model }]);
    const response = await harness.send('chat', created.model, created.key.key, true);
    const raw = await response.text();
    expect(response.status, raw).toBe(502);
    expect(raw).toContain('empty content');
    expect(lookups).toBe(1);
    expect(await created.logs()).toMatchObject([{ status: 'failed', promptTokens: 100, completionTokens: 5 }]);
  } finally {
    config.proxyEmptyContentFailEnabled = previous;
    await upstream.close();
  }
});
