import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import { randomUUID } from 'node:crypto';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { FastifyInstance } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

type Database = typeof import('../../db/index.js');
let database: Database;
let app: FastifyInstance;
let base: string;
const calls: string[] = [];
const upstream = createServer((req, res) => {
  const url = new URL(req.url!, base);
  calls.push(req.method + ' ' + url.pathname + url.search);
  const [scenario, platform] = url.pathname.split('/').slice(1);
  const sub = platform === 'sub2api';
  const page = Number(url.searchParams.get(sub ? 'page' : 'p')) || 1;
  const path = '/' + scenario + '/' + platform + (sub ? '/api/v1/keys' : '/api/token');
  res.setHeader('content-type', 'application/json');
  if (scenario === 'create' && req.method === 'POST' && url.pathname === path + (sub ? '' : '/')) {
    res.end(JSON.stringify(sub ? { code: 0, data: true } : { success: true }));
    return;
  }
  if (req.method === 'DELETE' && url.pathname === path + '/101') {
    res.end(JSON.stringify(sub ? { code: 0, data: { id: 101 } } : { success: true }));
    return;
  }
  if (req.method !== 'GET' || url.pathname !== path + (sub ? '' : '/')) {
    res.writeHead(404).end();
    return;
  }
  if (scenario === 'offline' || (page === 2 && scenario === 'interrupted')) {
    res.writeHead(503).end();
    return;
  }
  if (scenario === 'create' && calls.some((call) => call.startsWith('POST '))) {
    const items = [
      { id: 101, name: 'target', key: 'target', status: 1 },
      { id: 102, name: 'target', key: 'delayed-fixture', status: 1 },
    ];
    const data = { page, page_size: 100, total: items.length, items };
    res.end(JSON.stringify(sub ? { code: 0, data } : { success: true, data }));
    return;
  }
  const items = page === 1
    ? Array.from({ length: 100 }, (_, i) => ({ id: i + 1, name: 'token-' + i, key: 'other-' + i }))
    : [{ id: 101, name: 'target', key: scenario === 'masked' ? 'tar***get' : scenario === 'moved' ? 'other-new' : 'target' }];
  const data = { page, page_size: 100, pages: 2, total: 101, items };
  res.end(JSON.stringify(sub ? { code: 0, data } : { success: true, data }));
});

beforeAll(async () => {
  database = await migrateTestDb();
  app = await createRouteApp((await import('./accountTokens.js')).accountTokensRoutes);
  await new Promise<void>((resolve) => upstream.listen(0, '127.0.0.1', resolve));
  base = 'http://127.0.0.1:' + (upstream.address() as AddressInfo).port;
});
afterAll(async () => {
  upstream.closeAllConnections();
  await new Promise<void>((resolve) => upstream.close(() => resolve()));
});
beforeEach(async () => {
  calls.length = 0;
  await database.db.delete(database.schema.sites).run();
});

async function fixture(id: number, platform: string, scenario: string) {
  const { db, schema: s } = database;
  const url = base + '/' + scenario + '/' + platform;
  await db.insert(s.sites).values({ id, platform, name: 'fixture', url }).run();
  await db.insert(s.accounts).values({
    id, siteId: id, username: 'test', accessToken: platform === 'sub2api' ? 'sample' : 'nap_' + '0'.repeat(43),
    extraConfig: '{"credentialMode":"session","platformUserId":17}',
  }).run();
  await db.insert(s.accountTokens).values({ id, accountId: id, token: 'target', name: 'target', enabled: true }).run();
}

describe.each(['sub2api', 'new-api'])('%s 令牌创建、删除与上游确认', (platform) => {
  it('创建前翻页读取，站点仅确认受理，后续管理同步仍保留待补全的范围和原默认令牌', async () => {
    await fixture(1, platform, 'create');
    const response = await app.inject({
      method: 'POST', url: '/api/account-tokens?view=management',
      payload: { accountId: 1, name: 'target', modelAllowlist: ['picked'] },
    });
    expect(response.statusCode, response.body).toBe(409);
    expect(response.json()).toMatchObject({ committed: true, synced: true, local: 'unconfirmed' });
    expect(calls.some((call) => call.includes(platform === 'sub2api' ? '?page=2' : '?p=2'))).toBe(true);
    const { syncAdminAccountTokens } = await import('../../services/accountTokenAdminService.js');
    const sync = await syncAdminAccountTokens({ accountId: 1, expectedIdentityRevision: 1 });
    expect(sync).toMatchObject({ status: 'synced', created: 0, defaultTokenId: 1 });
    const { db, schema } = database;
    expect(await db.select().from(schema.accountTokens).orderBy(schema.accountTokens.id).all()).toMatchObject([
      { token: 'target', enabled: true, isDefault: true, modelAllowlist: null },
      { name: 'target', enabled: false, valueStatus: 'masked_pending', isDefault: false, modelAllowlist: '["picked"]' },
    ]);
    expect(calls.filter((call) => call.startsWith('POST '))).toHaveLength(1);
    expect(JSON.stringify([response.json(), sync, await db.select().from(schema.events).all()])).not.toContain('delayed-fixture');
  });

  it('目标在第 101 条时读取第二页并按 ID 删除', async () => {
    await fixture(1, platform, 'complete');
    const reply = await app.inject({ method: 'DELETE', url: '/api/account-tokens/1' });
    expect(reply.statusCode).toBe(200);
    expect(calls.some((call) => call.includes(platform === 'sub2api' ? '?page=2' : '?p=2'))).toBe(true);
    expect(calls.filter((call) => call.startsWith('DELETE'))).toEqual([
      'DELETE /complete/' + platform + (platform === 'sub2api' ? '/api/v1/keys/101' : '/api/token/101'),
    ]);
    expect(await database.db.select().from(database.schema.accountTokens).all()).toHaveLength(0);
  });

  // 翻页之间目标移入已读页，总数未变、两页也没有重复 ID，仍然不能确认目标不存在。
  it.each(['offline', 'interrupted', 'masked', 'moved'])('无法确认上游状态时保留本地 Key（%s）', async (scenario) => {
    await fixture(1, platform, scenario);
    const reply = await app.inject({ method: 'DELETE', url: '/api/account-tokens/1' });
    expect(reply.statusCode).toBe(502);
    expect(calls.some((call) => call.startsWith('DELETE'))).toBe(false);
    expect(await database.db.select().from(database.schema.accountTokens).all()).toMatchObject([{ id: 1, enabled: true }]);
  });

  it('重新归属时目标清单第二页读取失败，返回 422 并保留原令牌', async () => {
    await fixture(1, platform, 'complete');
    await fixture(2, platform, 'interrupted');
    const { db, schema } = database;
    const before = await db.select().from(schema.accountTokens).orderBy(schema.accountTokens.id).all();
    const reply = await app.inject({
      method: 'POST', url: '/api/account-tokens/1/reassign',
      payload: { accountId: 2, token: 'target', expectedRevision: 1, targetIdentityRevision: 1, operationKey: randomUUID() },
    });
    expect(reply.statusCode).toBe(422);
    expect(reply.json()).toEqual({ message: '目标账户令牌列表获取失败，原令牌保持不变' });
    expect(calls).toHaveLength(2);
    expect(await db.select().from(schema.accountTokens).orderBy(schema.accountTokens.id).all()).toEqual(before);
    expect(await db.select().from(schema.resourceIdentityOperations).all()).toEqual([]);
  });

  it('批量删除只有上游确认的记录报告成功', async () => {
    await fixture(1, platform, 'interrupted');
    await fixture(2, platform, 'complete');
    await fixture(3, platform, 'moved');
    const reply = await app.inject({ method: 'POST', url: '/api/account-tokens/batch', payload: { ids: [1, 2, 3], action: 'delete' } });
    expect(reply.json()).toMatchObject({ successIds: [2], failedItems: [{ id: 1 }, { id: 3 }] });
    const { db, schema: s } = database;
    expect(await db.select().from(s.accountTokens).orderBy(s.accountTokens.id).all()).toMatchObject([{ id: 1 }, { id: 3 }]);
  });
});
