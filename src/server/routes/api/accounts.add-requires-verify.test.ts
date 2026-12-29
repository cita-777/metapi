import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import '../../test-fixtures/undiciMock.js';
import type { FastifyInstance } from 'fastify';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

const verifyTokenMock = vi.fn();
const getApiTokensMock = vi.fn();

vi.mock('../../services/platforms/index.js', () => ({
  getAdapter: () => ({
    verifyToken: (...args: unknown[]) => verifyTokenMock(...args),
    getApiTokens: (...args: unknown[]) => getApiTokensMock(...args),
  }),
}));

type DbModule = typeof import('../../db/index.js');

describe('accounts add requires token verification success', () => {
  let app: FastifyInstance;
  let db: DbModule['db'];
  let schema: DbModule['schema'];

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    const routesModule = await import('./adminHttp.js');

    app = await createRouteApp(routesModule.adminHttpRoutes, (await import('../../trpc/index.js')).registerAdminRpc);
  });

  beforeEach(async () => {
    verifyTokenMock.mockReset();
    getApiTokensMock.mockReset();
    getApiTokensMock.mockResolvedValue([]);

    await db.delete(schema.proxyLogs).run();
    await db.delete(schema.checkinLogs).run();
    await db.delete(schema.routeChannels).run();
    await db.delete(schema.tokenRoutes).run();
    await db.delete(schema.tokenModelAvailability).run();
    await db.delete(schema.modelAvailability).run();
    await db.delete(schema.accountTokens).run();
    await db.delete(schema.accounts).run();
    await db.delete(schema.sites).run();
  });

  it('rejects binding when token verification is not successful', async () => {
    verifyTokenMock.mockResolvedValueOnce({ tokenType: 'unknown' });

    const site = await db.insert(schema.sites).values({
      name: 'Verify Site',
      url: 'https://verify.example.com',
      platform: 'new-api',
    }).returning().get();

    const response = await app.inject({
      method: 'POST',
      url: '/api/accounts',
      payload: { credentialMode: 'auto',
        siteId: site.id,
        accessToken: 'invalid-token',
      },
    });

    expect(response.statusCode).toBe(422);
    expect(response.json().code).toMatch(/VERIFICATION_REQUIRED|invalid-access-token/);
    expect(await db.select().from(schema.accounts).all()).toHaveLength(0);
  });

  it('returns rebind hint when token verify reports invalid access token', async () => {
    verifyTokenMock.mockRejectedValueOnce(new Error('无权进行此操作，access token 无效'));

    const site = await db.insert(schema.sites).values({
      name: 'Verify Site',
      url: 'https://verify.example.com',
      platform: 'new-api',
    }).returning().get();

    const response = await app.inject({
      method: 'POST',
      url: '/api/accounts',
      payload: { credentialMode: 'auto',
        siteId: site.id,
        accessToken: 'invalid-token',
      },
    });

    expect(response.statusCode).toBe(422);
    expect(response.json().code).toMatch(/VERIFICATION_REQUIRED|invalid-access-token/);
    expect(await db.select().from(schema.accounts).all()).toHaveLength(0);
  });

  it('allows binding when token verification succeeds as api key', async () => {
    verifyTokenMock.mockResolvedValueOnce({
      tokenType: 'apikey',
      models: ['gpt-4o-mini'],
    });

    const site = await db.insert(schema.sites).values({
      name: 'API Key Site',
      url: 'https://apikey.example.com',
      platform: 'new-api',
    }).returning().get();

    const response = await app.inject({
      method: 'POST',
      url: '/api/accounts',
      payload: { credentialMode: 'auto',
        siteId: site.id,
        accessToken: 'sk-valid-key',
      },
    });

    expect(response.statusCode).toBe(201);
    expect(response.json().accountId).toBeGreaterThan(0);
    expect(response.body).not.toContain('sk-valid-key');

    const accounts = await db.select().from(schema.accounts).all();
    expect(accounts).toHaveLength(1);
    expect((accounts[0]?.apiToken || '').startsWith('sk-')).toBe(true);
  });
});
