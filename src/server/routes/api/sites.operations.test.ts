import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import { beforeAll, beforeEach, expect, it, vi } from 'vitest';
import { createAdminAuthHook } from '../../middleware/apiPath.js';
import { isPublicApiRoute } from '../../desktop.js';
import type { FastifyInstance } from 'fastify';

const probe = vi.hoisted(() => vi.fn());
vi.mock('../../services/runtimeModelProbe.js', () => ({ probeRuntimeModel: probe }));
let app: FastifyInstance;
let database: typeof import('../../db/index.js');
const headers = { authorization: 'Bearer local-admin' };
const input = { siteScope: 'ordinary', scope: 'single', accountId: 1, modelName: 'test-model' };
const stream = '/api/sites/1/probes/stream';

beforeAll(async () => {
  database = await migrateTestDb();
  const { config } = await import('../../config.js');
  config.authToken = 'local-admin';
  const { authMiddleware } = await import('../../middleware/auth.js');
  const { adminHttpRoutes } = await import('./adminHttp.js');
  const { registerAdminRpc } = await import('../../trpc/index.js');
  app = await createRouteApp(async (server) => {
    server.addHook('onRequest', createAdminAuthHook(authMiddleware, isPublicApiRoute));
    await server.register(adminHttpRoutes);
    await server.register(registerAdminRpc);
  });
  await app.listen({ host: '127.0.0.1', port: 0 });
});
beforeEach(async () => {
  probe.mockReset();
  const { db, schema } = database;
  await db.delete(schema.sites).run();
  await db.insert(schema.sites).values({ id: 1, name: 'Test', url: 'https://test.invalid', platform: 'openai' }).run();
  await db.insert(schema.accounts).values({ id: 1, siteId: 1, accessToken: 'fixture-secret' }).run();
  await db.insert(schema.modelAvailability).values({ accountId: 1, modelName: 'test-model', available: true }).run();
});

it('拒绝旧投影和旧方法，内部过程也需要管理身份', async () => {
  for (const url of ['/api/sites?view=management', '/api/sites/1?view=management', '/api/sites/checkin-presets']) {
    expect((await app.inject({ url, headers })).statusCode).toBe(400);
  }
  for (const [method, url] of [
    ['PUT', '/api/sites/1'], ['DELETE', '/api/sites/1'], ['POST', '/api/sites/batch'],
    ['GET', '/api/sites/1/disabled-models'], ['PUT', '/api/sites/1/disabled-models'],
    ['GET', '/api/sites/1/available-models'], ['POST', '/api/sites/detect'],
    ['POST', '/api/sites/1/checkin-detect'], ['POST', '/api/sites/1/probe-now'], ['GET', '/api/sites/1/probe-stream'],
  ] as const) expect((await app.inject({ method, url, headers })).statusCode).toBe(404);
  for (const url of ['/api/trpc/sites.batch', stream]) {
    expect((await app.inject({ method: 'POST', url, payload: input })).statusCode).toBe(401);
  }
});

it('开流前对无效、缺失、无法执行和共享冲突返回普通 JSON', async () => {
  const { db, schema } = database;
  for (const [url, payload, status] of [
    [stream, { ...input, siteScope: 'single' }, 400], [stream, { ...input, scope: 'ordinary' }, 400],
    ['/api/sites/2/probes/stream', input, 404], [stream, { ...input, accountId: 2 }, 422],
    [stream, { ...input, modelName: 'not-discovered' }, 422],
    [stream, { ...input, scope: 'all' }, 400],
  ] as const) {
    const result = await app.inject({ method: 'POST', url, headers, payload });
    expect(result.statusCode).toBe(status);
    expect(result.headers['content-type']).toContain('application/json');
    expect(result.json().code).toBeTruthy();
  }
  await db.insert(schema.accounts).values({ siteId: 1, accessToken: 'other', oauthProvider: 'claude' }).run();
  const shared = await app.inject({ method: 'POST', url: stream, headers, payload: input });
  expect(shared.statusCode).toBe(409);
  expect(shared.headers['content-type']).toContain('application/json');
  expect(probe).not.toHaveBeenCalled();
});

it('流中写入冲突只报告 error，不伪造 complete 或重发', async () => {
  const { db, schema } = database;
  probe.mockImplementationOnce(async () => {
    await db.insert(schema.accounts).values({ siteId: 1, accessToken: 'other', oauthProvider: 'claude' }).run();
    return { status: 'unsupported', reason: '探测失败', latencyMs: 2 };
  });
  const response = await app.inject({ method: 'POST', url: stream, headers, payload: input });
  expect(response.statusCode).toBe(200);
  expect(response.body.match(/event: \w+/g)).toEqual(['event: start', 'event: model', 'event: error']);
  expect(probe).toHaveBeenCalledTimes(1);
});

it('客户端断开会取消已发出的请求，取消结果不禁用模型', async () => {
  const cancelled = Promise.withResolvers<void>();
  probe.mockImplementationOnce(({ signal }: { signal: AbortSignal }) => new Promise(resolve => {
    signal.addEventListener('abort', () => {
      resolve({ status: 'inconclusive', failure: 'cancelled', latencyMs: null, reason: '模型探测已取消' });
      cancelled.resolve();
    }, { once: true });
  }));
  const response = await fetch(app.listeningOrigin + stream, {
    method: 'POST', headers: { ...headers, 'content-type': 'application/json' }, body: JSON.stringify(input),
  });
  const reader = response.body!.getReader();
  expect(new TextDecoder().decode((await reader.read()).value)).toContain('event: start');
  await reader.cancel();
  await cancelled.promise;
  expect(probe).toHaveBeenCalledTimes(1);
  expect(await database.db.select().from(database.schema.siteDisabledModels).all()).toEqual([]);
});
