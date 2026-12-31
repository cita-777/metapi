import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import { keyRpc, editToken, tokenBatch, tokenTarget } from '../../test-fixtures/keyRpc.js';
import type { FastifyInstance } from 'fastify';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { eq } from 'drizzle-orm';

const { deleteApiTokenMock } = vi.hoisted(() => ({
  deleteApiTokenMock: vi.fn(),
}));

vi.mock('../../services/platforms/index.js', () => ({
  getAdapter: vi.fn(() => ({
    deleteApiToken: deleteApiTokenMock,
  })),
}));

type DbModule = typeof import('../../db/index.js');

describe('account token batch routes', () => {
  let app: FastifyInstance;
  let db: DbModule['db'];
  let schema: DbModule['schema'];

  beforeAll(async () => {
    const dbModule = await migrateTestDb();
    const routesModule = await import('../../trpc/index.js');
    db = dbModule.db;
    schema = dbModule.schema;

    app = await createRouteApp(routesModule.registerAdminRpc);
  });

  beforeEach(async () => {
    deleteApiTokenMock.mockReset();
    deleteApiTokenMock.mockResolvedValue(true);
    await db.delete(schema.accountTokens).run();
    await db.delete(schema.accounts).run();
    await db.delete(schema.sites).run();

    await db.insert(schema.sites).values({
      id: 1,
      name: 'site-1',
      url: 'https://site-1.example.com',
      platform: 'new-api',
      status: 'active',
    }).run();

    await db.insert(schema.accounts).values({
      id: 1,
      siteId: 1,
      username: 'alpha',
      accessToken: 'session-alpha',
      status: 'active',
    }).run();

    await db.insert(schema.accountTokens).values([
      {
        id: 1,
        accountId: 1,
        name: 'token-1',
        token: 'sk-token-1',
        enabled: false,
      },
      {
        id: 2,
        accountId: 1,
        name: 'token-2',
        token: 'sk-token-2',
        enabled: false,
      },
    ]).run();
  });

  it('只向有效管理身份返回指定明文，拒绝不同版本的重复目标和过期删除', async () => {
    const target = await tokenTarget(1);
    const denied = await app.inject({ method: 'POST', url: '/api/trpc/accountTokens.readSecret', payload: target });
    expect(denied.statusCode).toBe(403);
    expect(denied.body).not.toContain('sk-token-1');
    const secret = await keyRpc(app, 'accountTokens.readSecret', target);
    expect(secret.headers['cache-control']).toBe('no-store');
    expect(secret.json()).toEqual({ id: 1, value: 'sk-token-1' });
    const changed = { ...target, expectedRevision: target.expectedRevision + 1 };
    const duplicate = await keyRpc(app, 'accountTokens.batch', { action: 'delete', targets: [target, changed] });
    expect(duplicate.statusCode).toBe(400);
    const stale = await keyRpc(app, 'accountTokens.batch', { action: 'delete', targets: [changed] });
    expect(stale.json().outcomes).toMatchObject([{ id: 1, status: 'failed', code: 'conflict' }]);
    expect(stale.body).not.toContain('sk-token-1');
    expect(deleteApiTokenMock).not.toHaveBeenCalled();
    expect(await db.select().from(schema.accountTokens).all()).toHaveLength(2);
  });

  it('enables selected account tokens and reports failures', async () => {
    const response = await tokenBatch(app, [1, 2, 999], 'enable');

    expect(response.statusCode).toBe(200);
    expect(response.json().outcomes).toMatchObject([
      { id: 1, status: 'updated' }, { id: 2, status: 'updated' }, { id: 999, status: 'failed', code: 'not_found' },
    ]);

    const rows = await db.select().from(schema.accountTokens).all();
    expect(rows.every((row) => row.enabled === true)).toBe(true);
  });

  it('keeps old-identity tokens disabled through batch and individual management commands', async () => {
    await db.update(schema.accounts).set({ identityRevision: 2 }).where(eq(schema.accounts.id, 1)).run();
    await db.update(schema.accountTokens).set({ identityStatus: 'quarantined' }).where(eq(schema.accountTokens.id, 1)).run();
    const batch = await tokenBatch(app, [1, 2], 'enable');
    expect(batch.json().outcomes).toMatchObject([1, 2].map(id => ({ id, status: 'failed', code: 'conflict' })));
    for (const id of [1, 2]) {
      const updated = await editToken(app, id, { enabled: true });
      expect(updated.statusCode).toBe(409);
      const selected = await keyRpc(app, 'accountTokens.setDefault', await tokenTarget(id));
      expect(selected.statusCode).toBe(409);
    }
    const deleted = await tokenBatch(app, [1], 'delete');
    expect(deleted.statusCode).toBe(200);
    expect(deleteApiTokenMock).not.toHaveBeenCalled();
    const remaining = await db.select().from(schema.accountTokens).all();
    expect(remaining).toMatchObject([{ id: 2, enabled: false }]);
  });

  it('rejects enabling masked_pending placeholders until they are completed', async () => {
    await db.update(schema.accountTokens)
      .set({
        enabled: false,
        valueStatus: 'masked_pending',
        token: 'sk-mask***tail',
      })
      .where(eq(schema.accountTokens.id, 1))
      .run();

    const response = await tokenBatch(app, [1, 2], 'enable');

    expect(response.statusCode).toBe(200);
    expect(response.json().outcomes).toMatchObject([
      { id: 1, status: 'failed', code: 'masked_pending', message: '请先补全令牌' },
      { id: 2, status: 'updated' },
    ]);

    const rows = await db.select().from(schema.accountTokens).all();
    expect(rows.find((row) => row.id === 1)?.enabled).toBe(false);
    expect(rows.find((row) => row.id === 2)?.enabled).toBe(true);
  });

  it('deletes selected account tokens through the upstream adapter', async () => {
    const response = await tokenBatch(app, [1], 'delete');

    expect(response.statusCode).toBe(200);
    expect(deleteApiTokenMock).toHaveBeenCalledTimes(1);
    const remaining = await db.select().from(schema.accountTokens).all();
    expect(remaining.map((item) => item.id)).toEqual([2]);
  });

  it('accepts the edit-panel payload when updating account token metadata without changing token value', async () => {
    const response = await editToken(app, 1, {
        name: 'token-1-updated',
        group: 'default',
        enabled: true,
        isDefault: false,
      });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({ id: 1, committed: true, accountId: 1 });

    const row = await db.select().from(schema.accountTokens).where(eq(schema.accountTokens.id, 1)).get();
    expect(row).toMatchObject({
      name: 'token-1-updated',
      tokenGroup: 'default',
      enabled: true,
      isDefault: false,
    });
  });

  it('rejects invalid account token batch action', async () => {
    const response = await tokenBatch(app, [1], 'nope');

    expect(response.statusCode).toBe(400);
    expect(response.json().data.code).toBe('BAD_REQUEST');
  });

  it('rejects batch payloads whose ids include non-number values', async () => {
    const response = await keyRpc(app, 'accountTokens.batch', {
      targets: [await tokenTarget(1), { ...await tokenTarget(2), id: '2' }], action: 'enable',
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().data.code).toBe('BAD_REQUEST');
  });
});
