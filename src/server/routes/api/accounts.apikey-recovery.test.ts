import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import type { FastifyInstance } from 'fastify';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { eq } from 'drizzle-orm';

const getModelsMock = vi.fn();

vi.mock('../../services/platforms/index.js', () => ({
  getAdapter: () => ({
    getModels: (...args: unknown[]) => getModelsMock(...args),
  }),
}));

type DbModule = typeof import('../../db/index.js');

describe('accounts api key recovery', { timeout: 15_000 }, () => {
  let app: FastifyInstance;
  let db: DbModule['db'];
  let schema: DbModule['schema'];

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    const routesModule = await import('./adminHttp.js');

    app = await createRouteApp(routesModule.adminHttpRoutes, (await import('../../trpc/index.js')).registerAdminRpc);
  });

  beforeEach(async () => {
    getModelsMock.mockReset();

    await db.delete(schema.proxyLogs).run();
    await db.delete(schema.checkinLogs).run();
    await db.delete(schema.routeChannels).run();
    await db.delete(schema.tokenRoutes).run();
    await db.delete(schema.tokenModelAvailability).run();
    await db.delete(schema.modelAvailability).run();
    await db.delete(schema.accountTokens).run();
    await db.delete(schema.siteApiEndpoints).run();
    await db.delete(schema.accounts).run();
    await db.delete(schema.sites).run();
  });

  it('reactivates an expired API key connection after editing in a working replacement key', async () => {
    getModelsMock.mockResolvedValueOnce(['gpt-4.1']);

    const site = await db.insert(schema.sites).values({
      name: 'Recovery Site',
      url: 'https://recovery.example.com',
      platform: 'new-api',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'expired-apikey-user',
      accessToken: '',
      apiToken: 'sk-old-expired-key',
      status: 'expired',
      checkinEnabled: false,
      extraConfig: JSON.stringify({ credentialMode: 'apikey' }),
    }).returning().get();

    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/accounts.edit',
      payload: { id: account.id, expectedIdentityRevision: account.identityRevision,
        username: 'expired-apikey-user',
        checkinEnabled: false,
        apiToken: 'sk-new-valid-key',
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json().result.data).toMatchObject({ id: account.id });
    expect(response.body).not.toContain('sk-new');

    const latest = await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
    expect(latest).toMatchObject({
      id: account.id,
      status: 'active',
      apiToken: 'sk-new-valid-key',
    });

    const availabilityRows = await db.select().from(schema.modelAvailability)
      .where(eq(schema.modelAvailability.accountId, account.id))
      .all();
    expect(availabilityRows.map((row) => row.modelName)).toContain('gpt-4.1');

    const routeChannels = await db.select().from(schema.routeChannels).all();
    expect(routeChannels.some((channel) => channel.accountId === account.id)).toBe(true);
  });

  it.each([
    { patch: {}, expected: 'active' },
    { patch: { status: 'disabled' }, expected: 'disabled' },
  ])('管理端更换过期 API Key 后，按开关意图保存为 $expected', async ({ patch, expected }) => {
    getModelsMock.mockResolvedValue(['gpt-new']);
    const site = await db.insert(schema.sites).values({
      name: 'Recovery', url: 'https://recovery.example.com', platform: 'new-api',
    }).returning().get();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id, accessToken: '', apiToken: 'sk-old', status: 'expired',
      extraConfig: JSON.stringify({ credentialMode: 'apikey' }),
    }).returning().get();

    const response = await app.inject({
      method: 'POST', url: '/api/trpc/accounts.edit',
      payload: { id: account.id, expectedIdentityRevision: account.identityRevision, apiToken: 'sk-new', ...patch },
    });

    expect(response.statusCode, response.body).toBe(200);
    const saved = await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
    expect(saved).toMatchObject({ status: expected, apiToken: 'sk-new' });
    const models = await db.select().from(schema.modelAvailability).where(eq(schema.modelAvailability.accountId, account.id)).all();
    expect(models).toMatchObject(expected === 'active' ? [{ modelName: 'gpt-new', available: true }] : []);
    if (expected === 'disabled') expect(getModelsMock).not.toHaveBeenCalled();
  });

  it('管理端保存凭据后模型发现失败，回执说明原因；只改备注时不带发现结果', async () => {
    getModelsMock.mockRejectedValue(new Error('HTTP 401: invalid key'));
    const site = await db.insert(schema.sites).values({
      name: 'Receipt', url: 'https://receipt.example.com', platform: 'new-api',
    }).returning().get();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id, accessToken: '', apiToken: 'sk-old', status: 'expired',
      extraConfig: JSON.stringify({ credentialMode: 'apikey' }),
    }).returning().get();
    const save = (payload: Record<string, unknown>) => app.inject({
      method: 'POST', url: '/api/trpc/accounts.edit', payload: { id: account.id, expectedIdentityRevision: account.identityRevision, ...payload },
    });

    const failed = await save({ expectedIdentityRevision: account.identityRevision, apiToken: 'sk-wrong' });
    expect(failed.statusCode, failed.body).toBe(200);
    expect(failed.json().result.data).toMatchObject({
      coverageRefresh: { refresh: [{ accountId: account.id, status: 'failed', errorMessage: '模型获取失败，API Key 已无效' }], rebuild: null },
    });
    expect(failed.body).not.toContain('sk-wrong');

    const metadata = await save({ expectedIdentityRevision: failed.json().result.data.identityRevision, note: '只改备注' });
    expect(metadata.json().result.data).toEqual({ id: account.id, identityRevision: failed.json().result.data.identityRevision });
  });

  it('keeps an expired API key connection pinned when only status is edited', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'Pinned Site',
      url: 'https://pinned.example.com',
      platform: 'new-api',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'status-only-user',
      accessToken: '',
      apiToken: 'sk-still-expired',
      status: 'expired',
      checkinEnabled: false,
      extraConfig: JSON.stringify({ credentialMode: 'apikey' }),
    }).returning().get();

    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/accounts.edit',
      payload: { id: account.id, expectedIdentityRevision: account.identityRevision,
        username: 'status-only-user-edited',
        status: 'active',
        checkinEnabled: false,
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json().result.data).toMatchObject({ id: account.id });
    expect(response.body).not.toContain('sk-new');
    expect(await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get())
      .toMatchObject({ status: 'expired' });
    expect(getModelsMock).not.toHaveBeenCalled();
  });

  it('keeps the new api key but preserves expired status and previous availability when recovery fails', async () => {
    getModelsMock.mockRejectedValueOnce(new Error('upstream unavailable'));

    const site = await db.insert(schema.sites).values({
      name: 'Recovery Failure Site',
      url: 'https://recovery-failure.example.com',
      platform: 'new-api',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'expired-apikey-user',
      accessToken: '',
      apiToken: 'sk-old-expired-key',
      status: 'expired',
      checkinEnabled: false,
      extraConfig: JSON.stringify({ credentialMode: 'apikey' }),
    }).returning().get();

    await db.insert(schema.modelAvailability).values({
      accountId: account.id,
      modelName: 'gpt-4.1',
      available: true,
      latencyMs: 100,
      checkedAt: '2026-04-01T10:00:00.000Z',
    }).run();

    const route = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'gpt-4.1',
      enabled: true,
    }).returning().get();

    const seededChannel = await db.insert(schema.routeChannels).values({
      routeId: route.id,
      accountId: account.id,
      tokenId: null,
      priority: 0,
      weight: 10,
      enabled: true,
      manualOverride: false,
    }).returning().get();

    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/accounts.edit',
      payload: { id: account.id, expectedIdentityRevision: account.identityRevision,
        username: 'expired-apikey-user',
        checkinEnabled: false,
        apiToken: 'sk-new-invalid-key',
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json().result.data).toMatchObject({ id: account.id });
    expect(response.body).not.toContain('sk-new');

    const latest = await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
    expect(latest).toMatchObject({
      id: account.id,
      status: 'expired',
      apiToken: 'sk-new-invalid-key',
    });

    const availabilityRows = await db.select().from(schema.modelAvailability)
      .where(eq(schema.modelAvailability.accountId, account.id))
      .all();
    expect(availabilityRows).toHaveLength(1);
    expect(availabilityRows[0]).toMatchObject({
      accountId: account.id,
      modelName: 'gpt-4.1',
    });

    const routeChannels = await db.select().from(schema.routeChannels).all();
    expect(routeChannels).toContainEqual(expect.objectContaining({
      id: seededChannel.id,
      routeId: route.id,
      accountId: account.id,
      tokenId: null,
    }));
  });
});
