import { beforeAll, expect, it } from 'vitest';
import type { FastifyInstance } from 'fastify';
import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';

let app: FastifyInstance;
beforeAll(async () => {
  const { db, schema } = await migrateTestDb();
  await db.insert(schema.sites).values({
    name: 'Local', url: 'https://fixture:password@example.test/path?key=private', platform: 'openai',
  }).run();
  app = await createRouteApp((await import('./adminHttp.js')).adminHttpRoutes, (await import('../../trpc/index.js')).registerAdminRpc);
});

it('拒绝旧投影、宽松参数和已删除的管理地址', async () => {
  for (const url of ['/api/accounts?view=management', '/api/accounts?refresh=1', '/api/accounts?includeOauth=0']) {
    expect((await app.inject(url)).statusCode).toBe(400);
  }
  for (const [method, paths] of [
    ['POST', ['login', 'verify-token', 'batch', 'health/refresh', '1/balance', '1/models/manual', '1/identity-change', '1/coverage', '1/rebind-session']],
    ['GET', ['1/models']], ['PUT', ['1']], ['DELETE', ['1', '1/models/manual']],
  ] as const) {
    for (const path of paths) expect((await app.inject({ method, url: '/api/accounts/' + path })).statusCode).toBe(404);
  }
  for (const payload of [{ siteId: 1, accessToken: 'private' }, { siteId: 1, credentialMode: 'apikey', accessTokens: ['private'] }]) {
    const response = await app.inject({ method: 'POST', url: '/api/accounts', payload });
    expect(response.statusCode).toBe(400);
    expect(response.body).not.toContain('private');
  }
});

it('创建回执独立于订阅，脚本可按 ID 核实，站点和连接均不含凭据', async () => {
  const response = await app.inject({ method: 'POST', url: '/api/accounts', payload: {
    siteId: 1, credentialMode: 'apikey', accessToken: 'private', status: 'disabled', skipModelFetch: true,
  } });
  expect(response.statusCode).toBe(201);
  expect(response.json()).toEqual({ accountId: 1, status: 'disabled', identityRevision: 1, initialization: { status: 'skipped' } });
  const read = await app.inject('/api/accounts?includeOauth=false&refresh=true');
  expect(read.statusCode).toBe(200);
  expect(read.json()).toMatchObject({ accounts: [{ id: 1, status: 'disabled' }], sites: [{ id: 1 }] });
  expect(read.body).not.toMatch(/private|password/);
});
