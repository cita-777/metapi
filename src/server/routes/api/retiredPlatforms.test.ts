import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import type { FastifyInstance } from 'fastify';
import { eq } from 'drizzle-orm';

let database: typeof import('../../db/index.js');
let app: FastifyInstance;
beforeAll(async () => {
  database = await migrateTestDb();
  app = await createRouteApp((await import('./sites.js')).sitesRoutes);
});
beforeEach(async () => {
  await database.db.delete(database.schema.sites).run();
});

describe('平台写入和订阅宿主边界', () => {
  it.each(['ONE API', 'onehub', 'done_hub', ' Veloera ', 'gemini-cli'])('新建和修改都拒绝退出平台 %s', async (platform) => {
    const { db, schema } = database;
    const site = { name: 'fixture', url: 'https://service.example.test', platform: 'new-api' };
    await db.insert(schema.sites).values({ ...site, id: 1 }).run();
    const create = await app.inject({ method: 'POST', url: '/api/sites', payload: { ...site, platform } });
    const edit = await app.inject({ method: 'PUT', url: '/api/sites/1', payload: { platform } });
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
    const reply = await app.inject({ method: 'GET', url: '/api/sites?view=management' });
    expect(reply.statusCode).toBe(200);
    for (const [platform, url, oauthProvider, connectionModes] of sites) {
      expect(reply.json()).toContainEqual(expect.objectContaining({ platform, url, oauthProvider, connectionModes }));
    }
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
    const view = await app.inject({ method: 'GET', url: '/api/sites/1?view=management' });
    expect(view.json()).toMatchObject({ accountCount: 2, oauthAccountCount: 1 });
    const update = await app.inject({ method: 'PUT', url: '/api/sites/1?scope=ordinary', payload: { status: 'disabled' } });
    const remove = await app.inject({ method: 'DELETE', url: '/api/sites/1?scope=ordinary' });
    const models = await app.inject({ method: 'PUT', url: '/api/sites/1/disabled-models?scope=ordinary', payload: { models: ['a'] } });
    const probe = await app.inject({ method: 'POST', url: '/api/sites/1/probe-now?scope=ordinary', payload: {} });
    for (const response of [update, remove, models, probe]) expect(response.statusCode).toBe(409);
    const batch = await app.inject({ method: 'POST', url: '/api/sites/batch?scope=ordinary', payload: { ids: [1, 2], action: 'disable' } });
    expect(batch.json()).toMatchObject({ successIds: [2], failedItems: [{ id: 1 }] });
    expect(await db.select().from(s.sites).where(eq(s.sites.id, 1)).get()).toMatchObject({ status: 'active' });
    expect(await db.select().from(s.accounts).all()).toMatchObject([{ status: 'active' }, { status: 'active' }]);
  });
});
