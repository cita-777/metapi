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
  let requests = 0;
  const usage = { input_tokens: 100, output_tokens: 5 };
  upstream.post('/v1/responses', (_request, reply) => {
    const id = String(++requests);
    const response = { id: 'resp_' + id, object: 'response', model, status: 'completed', output: [], usage };
    return reply.header('x-client-request-id', id).type('text/event-stream').send(
      `event: response.completed\ndata: ${JSON.stringify({ type: 'response.completed', response })}\n\n`,
    );
  });
  upstream.get('/api/v1/usage', () => ({
    code: 0, data: { items: [0, 0.004].map((actual_cost, i) => ({
      ...usage, model, id: i + 1, request_id: 'client:' + (i + 1), api_key: { key: 'fake' },
      created_at: Date.now(), duration_ms: 20, actual_cost,
    })) },
  }));
  try {
    const url = await upstream.listen({ host: '127.0.0.1', port: 0 });
    const created = await harness.fixture('sub2api', [{ url, sourceModel: model }]);
    await Promise.all([1, 2].map(async () => {
      const response = await harness.send('responses', created.model, created.key.key, true);
      expect(await response.text()).toContain('response.completed');
    }));
    await vi.waitFor(async () => expect(await created.logs()).toHaveLength(2));
    expect((await created.logs()).map((log) => log.estimatedCost).sort()).toEqual([0, 0.004]);
    const { db, schema } = await import('../../db/index.js');
    expect(await db.select().from(schema.routeChannels).all()).toMatchObject([{ successCount: 2, totalCost: 0.004 }]);
    const { tokenRouter } = await import('../../services/tokenRouter.js');
    expect((await tokenRouter.explainSelection(created.model)).candidates[0].reason).toContain('成本=实测:0.002000');
  } finally {
    await upstream.close();
  }
});
