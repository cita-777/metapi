import { useProxyConformance } from '../../test-fixtures/proxyConformance.js';
import { eq } from 'drizzle-orm';
import Fastify from 'fastify';
import { expect, it, vi } from 'vitest';

const harness = useProxyConformance();

it.each([307, 502, '断连'] as const)('图像写入遇到 %s 不跟随跳转、轮换地址或换通道', async (failure) => {
  await using upstream = Fastify({ forceCloseConnections: true });
  const requests: string[] = [];
  upstream.all('/*', async (request, reply) => {
    requests.push(request.method + ' ' + request.url);
    if (requests.length > 1) return { data: [{ b64_json: 'aW1n' }] };
    if (failure === 307) return reply.redirect('/again', failure);
    if (failure === 502) return reply.code(failure).send({ error: 'gateway error' });
    reply.hijack();
    reply.raw.destroy();
  });
  const url = await upstream.listen({ host: '127.0.0.1', port: 0 });
  const channel = { url, sourceModel: 'image' };
  const { model, key, logs } = await harness.fixture('openai', [channel, { ...channel, url: url + '/backup' }]);
  const { db, schema } = await import('../../db/index.js');
  const [site] = await db.select().from(schema.sites).where(eq(schema.sites.url, url)).all();
  await db.insert(schema.siteApiEndpoints).values([0, 1].map(sortOrder => ({
    siteId: site.id, url: url + '/api-' + sortOrder, sortOrder,
  }))).run();

  const response = await fetch(harness.address + '/v1/images/generations', {
    method: 'POST', headers: { authorization: 'Bearer ' + key.key, 'content-type': 'application/json' },
    body: JSON.stringify({ model, prompt: 'fixture' }),
  });
  expect(response.status, await response.text()).toBe(502);
  expect(requests).toEqual(['POST /api-0/v1/images/generations']);
  await vi.waitFor(async () => expect(await logs()).toMatchObject([{
    status: 'failed', retryCount: 0, totalTokens: null, estimatedCost: null,
  }]));
});
