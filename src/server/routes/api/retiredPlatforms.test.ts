import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import type { FastifyInstance } from 'fastify';
import { eq } from 'drizzle-orm';

let database: typeof import('../../db/index.js');
let app: FastifyInstance;
beforeAll(async () => {
  database = await migrateTestDb();
  app = await createRouteApp((await import('./adminHttp.js')).adminHttpRoutes, (await import('../../trpc/index.js')).registerAdminRpc);
});
beforeEach(async () => {
  await database.db.delete(database.schema.events).run();
  await database.db.delete(database.schema.checkinLogs).run();
  await database.db.delete(database.schema.sites).run();
});

describe('平台写入和订阅宿主边界', () => {
  it('在分页前筛选解除关联的签到，按客户端声明返回空账号 ID，重试仍只针对有效连接', async () => {
    const { db, schema: s } = database;
    await db.insert(s.sites).values({ id: 11, name: '保留站', url: 'https://panel.example.test', platform: 'sub2api' }).run();
    await db.insert(s.accounts).values({ id: 12, siteId: 11, username: 'live', accessToken: 'fixture' }).run();
    const identity = (accountId: number) => JSON.stringify({
      version: 1, accountId, accountName: 'user-' + accountId, siteId: 11, siteName: '保留站',
      platform: 'sub2api', accountIdentityRevision: 1, credentialType: 'session',
    });
    await db.insert(s.checkinLogs).values([
      { accountId: 12, status: 'success', identitySnapshot: identity(12), createdAt: '2026-01-01 01:00:00' },
      { accountId: null, status: 'failed', identitySnapshot: identity(14), createdAt: '2026-01-01 02:00:00' },
    ]).run();
    const list = '/api/checkin/logs?limit=1';
    const first = await app.inject(list);
    expect(first.json()).toMatchObject({
      total: 1, summary: { success: 1, failed: 0 }, items: [{ accountId: 12, accountName: 'user-12', siteName: '保留站' }],
    });
    expect(first.body).not.toMatch(/fixture|checkin_logs|accessToken|identitySnapshot|accounts|sites/);
    expect((await app.inject(list + '&offset=1')).json()).toMatchObject({ total: 1, items: [] });
    expect((await app.inject(list + '&accountId=14')).json()).toMatchObject({ total: 0, items: [] });
    expect((await app.inject(list + '&view=query')).statusCode).toBe(400);
    expect((await app.inject(list + '&includeDetached=1')).json()).toMatchObject({
      total: 2, summary: { success: 1, failed: 1 }, retryTargets: [],
      items: [{ accountId: null, accountName: 'user-14', canRetry: false }],
    });
    expect((await app.inject(list + '&includeDetached=1&offset=1')).json()).toMatchObject({ items: [{ accountId: 12 }] });
    expect((await app.inject(list + '&includeDetached=other')).statusCode).toBe(400);
  });

  it.each(['ONE API', 'onehub', 'done_hub', ' Veloera ', 'gemini-cli'])('新建和修改都拒绝退出平台 %s', async (platform) => {
    const { db, schema } = database;
    const site = { name: 'fixture', url: 'https://service.example.test', platform: 'new-api' };
    await db.insert(schema.sites).values({ ...site, id: 1 }).run();
    const create = await app.inject({ method: 'POST', url: '/api/sites', payload: { ...site, platform } });
    const edit = await app.inject({ method: 'PATCH', url: '/api/sites/1', payload: { scope: 'ordinary', platform } });
    expect(create.statusCode).toBe(400);
    expect(edit.statusCode).toBe(400);
    expect(await db.select().from(schema.sites).all()).toMatchObject([site]);
  });

  it('按平台和地址投影普通凭据与内置提供方', async () => {
    const { db, schema: s } = database;
    const sites = [
      ['new-api', 'https://panel.example.test', null, ['apikey', 'session', 'password']],
      ['codex', 'https://relay.example.test', null, ['apikey']],
      ['codex', 'https://chatgpt.com/backend-api/codex', 'codex', []],
      ['openai', 'https://api.openai.com', null, ['apikey']],
      ['claude', 'https://api.anthropic.com', 'claude', ['apikey']],
      ['claude', 'https://other.example.test', null, ['apikey']],
      ['antigravity', 'https://cloudcode-pa.googleapis.com', 'antigravity', []],
      ['gemini', 'https://generativelanguage.googleapis.com', null, ['apikey']],
    ] as const;
    for (const [platform, url] of sites) await db.insert(s.sites).values({ name: platform, platform, url }).run();
    const reply = await app.inject({ method: 'GET', url: '/api/sites' });
    expect(reply.statusCode).toBe(200);
    for (const [platform, url, oauthProvider, connectionModes] of sites) {
      expect(reply.json()).toContainEqual(expect.objectContaining({ platform, url, oauthProvider, connectionModes }));
    }
  });

  it('恢复共享授权站点时只改站点状态，保留每个账号的开关且重复请求不重复记事件', async () => {
    const { db, schema: s } = database;
    await db.insert(s.sites).values({
      id: 21, name: 'Shared', platform: 'claude', url: 'https://api.anthropic.com/', status: 'disabled',
    }).run();
    await db.insert(s.accounts).values([
      { siteId: 21, username: 'ordinary', accessToken: '', apiToken: 'sample', status: 'disabled' },
      { siteId: 21, username: 'subscription', oauthProvider: 'claude', accessToken: 'sample', status: 'disabled' },
      { siteId: 21, username: 'active', oauthProvider: 'claude', accessToken: 'sample', status: 'active' },
    ]).run();
    const restore = () => app.inject({
      method: 'PATCH', url: '/api/sites/21', payload: { scope: 'oauth', status: 'active' },
    });
    for (const response of [await restore(), await restore()]) {
      expect(response.statusCode).toBe(200);
      expect(response.json()).toEqual({ status: 'active', id: 21 });
    }
    expect(await db.select().from(s.sites).where(eq(s.sites.id, 21)).get()).toMatchObject({ status: 'active' });
    const accounts = await db.select({ status: s.accounts.status }).from(s.accounts).orderBy(s.accounts.id).all();
    expect(accounts).toEqual([{ status: 'disabled' }, { status: 'disabled' }, { status: 'active' }]);
    const changes = await db.select().from(s.events).where(eq(s.events.relatedId, 21)).all();
    expect(changes).toMatchObject([{ title: '站点已启用', message: 'Shared 已启用，关联账号状态不变' }]);
  });

  it('授权宿主可单独恢复或修改原文开关，拒绝自建同名站点和附加配置', async () => {
    const { db, schema: s } = database;
    await db.insert(s.sites).values([
      { id: 22, name: 'Codex', platform: 'codex', url: 'https://chatgpt.com/backend-api/codex', status: 'disabled' },
      { id: 23, name: 'Codex', platform: 'codex', url: 'https://relay.example.test', status: 'disabled' },
      { id: 24, name: 'Gemini', platform: 'gemini', url: 'https://cloudcode-pa.googleapis.com', status: 'disabled' },
      { id: 25, name: 'Antigravity', platform: 'antigravity', url: 'https://cloudcode-pa.googleapis.com', status: 'disabled' },
    ]).run();
    const restore = (id: number, payload: Record<string, unknown> = { status: 'active' }) => app.inject({
      method: 'PATCH', url: `/api/sites/${id}`, payload: { scope: 'oauth', ...payload },
    });
    for (const payload of [{}, { status: 'disabled' }, { status: 'active', name: 'renamed' }, { status: 'active', extra: 1 }]) {
      expect((await restore(22, payload)).statusCode).toBe(400);
    }
    const invalidScope = await app.inject({
      method: 'PATCH', url: '/api/sites/22?scope=oauth&scope=ordinary', payload: { scope: 'ordinary', status: 'active' },
    });
    expect(invalidScope.statusCode).toBe(400);
    expect((await restore(22, { status: 'active', preserveOriginalContent: true })).statusCode).toBe(400);
    expect((await restore(23, { preserveOriginalContent: true })).statusCode).toBe(409);
    for (const preserveOriginalContent of [true, true, false]) {
      const response = await restore(22, { preserveOriginalContent });
      expect(response.json()).toEqual({ id: 22, status: 'disabled' });
      const site = await db.select().from(s.sites).where(eq(s.sites.id, 22)).get();
      expect(site).toMatchObject({ status: 'disabled', preserveOriginalContent });
    }
    expect((await restore(23)).statusCode).toBe(409);
    expect((await restore(24)).statusCode).toBe(409);
    expect((await restore(999)).statusCode).toBe(404);
    expect((await restore(22)).statusCode).toBe(200);
    expect((await restore(25)).statusCode).toBe(200);
    expect(await db.select().from(s.sites).orderBy(s.sites.id).all()).toMatchObject([
      { name: 'Codex', status: 'active' }, { status: 'disabled' }, { status: 'disabled' }, { status: 'active' },
    ]);
  });

  it('混合站点拒绝普通页的整站变更，其他站点仍能批量操作', async () => {
    const { db, schema: s } = database;
    await db.insert(s.sites).values([
      { id: 1, name: 'shared', platform: 'claude', url: 'https://api.anthropic.com' },
      { id: 2, name: 'normal', platform: 'new-api', url: 'https://relay.example.test' },
    ]).run();
    await db.insert(s.accounts).values([
      { siteId: 1, username: 'ordinary', accessToken: '', apiToken: 'sample' },
      { siteId: 1, username: 'subscription', oauthProvider: 'claude', accessToken: 'sample' },
    ]).run();
    const view = await app.inject({ method: 'GET', url: '/api/sites/1' });
    expect(view.json()).toMatchObject({ accountCount: 2, oauthAccountCount: 1 });
    const sites = await app.inject({ method: 'GET', url: '/api/sites' });
    expect(sites.json()).toContainEqual(expect.objectContaining({ id: 1, oauthAccountCount: 1 }));
    const update = await app.inject({ method: 'PATCH', url: '/api/sites/1', payload: { scope: 'ordinary', status: 'disabled' } });
    const remove = await app.inject({ method: 'POST', url: '/api/trpc/sites.remove', payload: { id: 1 } });
    const models = await app.inject({ method: 'POST', url: '/api/trpc/sites.replaceDisabledModels', payload: { siteId: 1, scope: 'ordinary', models: ['a'] } });
    const payload = { scope: 'all', siteScope: 'ordinary' };
    const probe = await app.inject({ method: 'POST', url: '/api/sites/1/probes', payload });
    const sse = await app.inject({ method: 'POST', url: '/api/sites/1/probes/stream', payload });
    for (const response of [update, remove, models, probe, sse]) expect(response.statusCode).toBe(409);
    expect(sse.headers['content-type']).toMatch(/application\/json/);
    const ordinary = await app.inject({ method: 'POST', url: '/api/sites/2/probes/stream', payload });
    expect(ordinary.statusCode).toBe(422);
    expect(ordinary.headers['content-type']).toMatch(/application\/json/);
    const batch = await app.inject({ method: 'POST', url: '/api/trpc/sites.batch', payload: { scope: 'ordinary', ids: [1, 2], action: 'disable' } });
    expect(batch.json().result.data.items).toMatchObject([{ id: 1, write: 'failed' }, { id: 2, write: 'updated' }]);
    expect(await db.select().from(s.sites).where(eq(s.sites.id, 1)).get()).toMatchObject({ status: 'active' });
    expect(await db.select().from(s.accounts).all()).toMatchObject([{ status: 'active' }, { status: 'active' }]);
  });
});
