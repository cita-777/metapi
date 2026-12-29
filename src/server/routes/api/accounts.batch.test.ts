import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import type { FastifyInstance } from 'fastify';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

const { refreshBalanceMock } = vi.hoisted(() => ({
  refreshBalanceMock: vi.fn(),
}));

vi.mock('../../services/balanceService.js', () => ({
  refreshBalance: refreshBalanceMock,
}));

type DbModule = typeof import('../../db/index.js');

describe('accounts batch routes', () => {
  let app: FastifyInstance;
  let db: DbModule['db'];
  let schema: DbModule['schema'];

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    const routesModule = await import('./adminHttp.js');

    app = await createRouteApp(routesModule.adminHttpRoutes, (await import('../../trpc/index.js')).registerAdminRpc);
  });

  beforeEach(async () => {
    refreshBalanceMock.mockReset();
    refreshBalanceMock.mockImplementation(async (id: number) => {
      if (id === 999) return null;
      return { id, balance: 12.5 };
    });
    await db.delete(schema.accountTokens).run();
    await db.delete(schema.accounts).run();
    await db.delete(schema.sites).run();

    await db.insert(schema.sites).values({
      id: 1,
      name: 'site-1',
      url: 'https://site-1.example.com',
      platform: 'new-api',
    }).run();

    await db.insert(schema.accounts).values([
      {
        id: 1,
        siteId: 1,
        username: 'alpha',
        accessToken: 'session-alpha',
        status: 'active',
      },
      {
        id: 2,
        siteId: 1,
        username: 'beta',
        accessToken: 'session-beta',
        status: 'active',
      },
    ]).run();
  });

  it('refreshes balance for selected accounts and reports failures', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/accounts.batch',
      payload: {
        ids: [1, 2, 999],
        action: 'refreshBalance',
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json().result.data.items).toMatchObject([
      { id: 1, write: 'updated' }, { id: 2, write: 'updated' }, { id: 999, write: 'failed' },
    ]);
    expect(refreshBalanceMock).toHaveBeenCalledTimes(3);
  });

  it('rejects invalid accounts batch action', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/accounts.batch',
      payload: {
        ids: [1],
        action: 'nope',
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().error.data.code).toBe('BAD_REQUEST');
  });

  it('rejects batch payloads whose ids include non-number values', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/accounts.batch',
      payload: {
        ids: [1, '2'],
        action: 'enable',
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().error.data.code).toBe('BAD_REQUEST');
  });
});
