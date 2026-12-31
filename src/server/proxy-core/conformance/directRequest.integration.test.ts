import { useProxyConformance } from '../../test-fixtures/proxyConformance.js';
import { eq } from 'drizzle-orm';
import Fastify from 'fastify';
import { expect, it, vi } from 'vitest';

const harness = useProxyConformance();

it.each([
  ['images/generations', 307], ['images/generations', 502], ['images/generations', '断连'],
  ['embeddings', '正文中断'], ['search', '正文中断'], ['completions', '首帧前中断'],
  ['embeddings', 308], ['search', 307], ['completions', 307],
] as const)('%s 遇到 %s 不跟随跳转、轮换地址或换通道', async (path, failure) => {
  await using upstream = Fastify({ forceCloseConnections: true });
  const requests: string[] = [];
  upstream.all('/*', async (request, reply) => {
    requests.push(request.method + ' ' + request.url);
    if (requests.length > 1) return { data: [{ b64_json: 'aW1n' }] };
    if (failure === 307 || failure === 308) return reply.redirect('/again', failure);
    if (failure === 502) return reply.code(failure).send({ error: 'gateway error' });
    reply.hijack();
    if (failure === '断连') return reply.raw.destroy();
    reply.raw.writeHead(200, { 'content-type': 'application/json', 'content-length': 100, connection: 'close' });
    reply.raw.end(failure === '正文中断' ? '{"data":[' : '');
  });
  const url = await upstream.listen({ host: '127.0.0.1', port: 0 });
  const channel = { url, sourceModel: 'fixture' };
  const { model, key, logs } = await harness.fixture('openai', [channel, { ...channel, url: url + '/backup' }]);
  const { db, schema } = await import('../../db/index.js');
  const [site] = await db.select().from(schema.sites).where(eq(schema.sites.url, url)).all();
  await db.insert(schema.siteApiEndpoints).values([0, 1].map(sortOrder => ({
    siteId: site.id, url: url + '/api-' + sortOrder, sortOrder,
  }))).run();

  const response = await fetch(harness.address + '/v1/' + path, {
    method: 'POST', headers: { authorization: 'Bearer ' + key.key, 'content-type': 'application/json' },
    body: JSON.stringify({ model, prompt: 'fixture', input: 'fixture', query: 'fixture' }),
  });
  expect(response.status, await response.text()).toBe(502);
  expect(requests).toEqual(['POST /api-0/v1/' + path]);
  await vi.waitFor(async () => expect(await logs()).toMatchObject([{
    status: 'failed', retryCount: 0, totalTokens: null, estimatedCost: null,
  }]));
});
