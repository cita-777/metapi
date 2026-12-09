import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import type { FastifyInstance } from 'fastify';
import { describe, expect, it, beforeAll, beforeEach } from 'vitest';
import { eq } from 'drizzle-orm';

type DbModule = typeof import('../../db/index.js');

describe('sites status cascade', () => {
  let app: FastifyInstance;
  let db: DbModule['db'];
  let schema: DbModule['schema'];

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    const routesModule = await import('./sites.js');

    app = await createRouteApp(routesModule.sitesRoutes);
  });

  beforeEach(async () => {
    await db.delete(schema.accounts).run();
    await db.delete(schema.sites).run();
  });

  it('disables and re-enables related accounts with site status', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'status-site',
      url: 'https://status-site.example.com',
      platform: 'new-api',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'status-user',
      accessToken: 'access-token',
      status: 'active',
    }).returning().get();

    const disableResp = await app.inject({
      method: 'PUT',
      url: `/api/sites/${site.id}`,
      payload: { status: 'disabled' },
    });
    expect(disableResp.statusCode).toBe(200);

    const disabledAccount = await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
    expect(disabledAccount?.status).toBe('disabled');

    const enableResp = await app.inject({
      method: 'PUT',
      url: `/api/sites/${site.id}`,
      payload: { status: 'active' },
    });
    expect(enableResp.statusCode).toBe(200);

    const enabledAccount = await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
    expect(enabledAccount?.status).toBe('active');
  });
});
