import { clientRequest } from '../../../../test/fixtures/clients/index.mjs';
import '../../test-fixtures/isolatedDb.js';
import { createRouteApp, getRequiredRow } from '../../test-fixtures/tempDb.js';
import { withConfig } from '../../test-fixtures/withConfig.js';
import { db, schema, switchRuntimeDatabase } from '../../db/index.js';
import { adminHttpRoutes } from '../../routes/api/adminHttp.js';
import { oauthRoutes } from '../../routes/api/oauth.js';
import { proxyRoutes } from '../../routes/proxy/router.js';
import { registerAdminRpc } from '../../trpc/index.js';
import { eq } from 'drizzle-orm';
import { RemotePreparedQuery } from 'drizzle-orm/sqlite-proxy';
import { beforeAll, beforeEach, expect, it, vi } from 'vitest';

let base: string;
let upstream: string;
const requests: string[] = [];
let expired = false;

beforeAll(async () => {
  await switchRuntimeDatabase('sqlite', '');
  const mock = await createRouteApp();
  mock.get('/v1/models', () => ({ object: 'list', data: [{ id: 'embedding', object: 'model' }] }));
  mock.post<{ Body: { model: string } }>('/v1/embeddings', ({ body }, reply) => {
    requests.push(body.model);
    if (expired) return reply.code(401).send({ error: { message: 'invalid_api_key' } });
    return { object: 'list', model: body.model, data: [{ embedding: [0.5], index: 0 }], usage: { prompt_tokens: 1, total_tokens: 1 } };
  });
  upstream = await mock.listen({ host: '127.0.0.1', port: 0 });
  const app = await createRouteApp(adminHttpRoutes, oauthRoutes, registerAdminRpc, proxyRoutes);
  base = await app.listen({ host: '127.0.0.1', port: 0 });
});

beforeEach(async () => {
  withConfig({ proxyToken: 'test-proxy', notifyEnabled: false, proxyMaxChannelAttempts: 1 });
  await db.delete(schema.sites).run();
  await db.delete(schema.tokenRoutes).run();
  requests.length = 0;
  expired = false;
});

async function request(path: string, body?: object, status = 200, method = body ? 'POST' : 'GET') {
  const response = await fetch(base + path, {
    method, body: JSON.stringify(body),
    headers: { authorization: 'Bearer test-proxy', ...(body && { 'content-type': 'application/json' }) },
  });
  expect(response.status, path).toBe(status);
  return response.status === 204 ? undefined : response.json();
}

async function routesRpc(name: string, payload?: object) {
  const response = await request('/api/trpc/routes.' + name, payload);
  return response.result.data;
}
async function rebuild() {
  const { waitForBackgroundTaskCompletion } = await import('../../services/backgroundTaskService.js');
  const { taskId } = await routesRpc('refreshAndRebuild', {});
  expect((await waitForBackgroundTaskCompletion(taskId))?.status).toBe('succeeded');
}
const rebuildOnly = () => routesRpc('rebuild', {});
const embed = (model: string, status: number) => request('/v1/embeddings', clientRequest('embeddings', model).body, status);
function deleteResource(resource: string, id: number) {
  if (resource === 'routes') return routesRpc('remove', { id });
  if (resource === 'accounts' || resource === 'accounts/batch') return request('/api/trpc/accounts.batch', { ids: [id], action: 'delete' });
  if (resource === 'oauth/connections') return request('/api/oauth/connections/' + id, { expectedIdentityRevision: 1 }, 204, 'DELETE');
  if (resource === 'sites') return request('/api/trpc/sites.remove', { id });
  if (resource === 'sites/batch') return request('/api/trpc/sites.batch', { scope: 'ordinary', ids: [id], action: 'delete' });
  throw new Error('Unknown resource: ' + resource);
}

async function setupSource(manual = false) {
  const site = await request('/api/sites', { name: 'local', url: upstream, platform: 'openai' }, 201);
  const { accountId: id, identityRevision } = await request('/api/accounts', {
    siteId: site.id, accessToken: 'mock-key', credentialMode: 'apikey', skipModelFetch: true,
  }, 201);
  const account = { id, identityRevision };
  if (manual) {
    await request('/api/trpc/accounts.addModels', { id, models: ['Qwen/Qwen3-Embedding-8B'] });
  } else {
    await rebuild();
  }
  const [source] = await routesRpc('choices');
  if (!manual) {
    await routesRpc('update', { id: source.id, displayName: 'source-alias' });
    await routesRpc('create', { routeMode: 'explicit_group', displayName: 'group', sourceRouteIds: [source.id] });
  }
  return { account, site, source };
}

// 等 SQLite 返回第一轮的通道快照后再执行并发操作，所有读写都经过真实数据库。
async function rebuildWithConcurrentChange(change: () => Promise<void>) {
  const snapshot = db.select().from(schema.routeChannels).toSQL().sql;
  const { all } = RemotePreparedQuery.prototype;
  const hook = vi.spyOn(RemotePreparedQuery.prototype, 'all').mockImplementation(async function (
    this: typeof RemotePreparedQuery.prototype, values,
  ) {
    const result = await all.call(this, values);
    if (this.getQuery().sql === snapshot) {
      hook.mockRestore();
      await change();
    }
    return result;
  });
  try { return await rebuildOnly(); }
  finally { hook.mockRestore(); }
}

it.each([true, false])('旧重建不会删除并发写入刚补回的自动通道（群组引用=%s）', async (grouped) => {
  const { exactChannelKey, planExactChannels, reconcileExactChannels } = await import('../../services/exactRouteChannels.js');
  const { site, source } = await setupSource();
  if (!grouped) await db.delete(schema.routeGroupSources).run();
  await db.update(schema.accounts).set({ status: 'expired' }).run();
  const recovered = await db.insert(schema.accounts).values({
    siteId: site.id, accessToken: '', apiToken: 'mock-recovered', status: 'expired',
  }).returning().get();
  await db.insert(schema.modelAvailability).values({ accountId: recovered.id, modelName: source.modelPattern, available: true }).run();

  let newer;
  const older = await rebuildWithConcurrentChange(async () => {
    await db.update(schema.accounts).set({ status: 'active' }).where(eq(schema.accounts.id, recovered.id)).run();
    // 同一实例的完整重建会排在本轮之后。直接同步精确路由，让独立写入在旧快照清理前提交。
    const existing = await db.select().from(schema.routeChannels).where(eq(schema.routeChannels.routeId, source.id)).all();
    const candidate = { accountId: recovered.id, tokenId: null, oauthRouteUnitId: null };
    newer = await db.transaction(tx => reconcileExactChannels(
      tx, source.id, planExactChannels(existing, new Map([[exactChannelKey(candidate), candidate]])),
    ));
  });
  expect(newer).toMatchObject({ created: 1, removed: 1 });
  expect(await db.select().from(schema.tokenRoutes).where(eq(schema.tokenRoutes.id, source.id)).get())
    .toMatchObject({ id: source.id, modelPattern: source.modelPattern });
  expect(older).toMatchObject({ removedChannels: 0, removedRoutes: 0 });
  expect(await db.select().from(schema.routeChannels).all()).toMatchObject([
    { routeId: source.id, accountId: recovered.id, manualOverride: false },
  ]);
  await embed(grouped ? 'group' : source.modelPattern, 200);
});

it.each([true, false])('重建期间改为手动的通道保留权重（有其他候选=%s）', async (hasCandidate) => {
  const { account, site, source } = await setupSource();
  const channel = await getRequiredRow(db.select().from(schema.routeChannels));
  if (hasCandidate) {
    const other = await db.insert(schema.accounts).values({ siteId: site.id, accessToken: '', apiToken: 'mock-other' }).returning().get();
    await db.insert(schema.modelAvailability).values({ accountId: other.id, modelName: source.modelPattern, available: true }).run();
    await rebuildOnly();
  }
  await db.update(schema.accounts).set({ status: 'expired' }).where(eq(schema.accounts.id, account.id)).run();
  const result = await rebuildWithConcurrentChange(async () => {
    await routesRpc('updateChannels', { updates: [{ id: channel.id, weight: 37 }] });
  });
  expect(result).toMatchObject({ removedChannels: 0, removedRoutes: 0 });
  expect(await db.select().from(schema.routeChannels).where(eq(schema.routeChannels.id, channel.id)).get())
    .toMatchObject({ manualOverride: true, weight: 37 });
});

it.each(['group', 'Qwen/Qwen3-Embedding-8B'])('%s 在 401 后停止派发，更新凭据后自动恢复原路由', async (name) => {
  const { account, source } = await setupSource(name !== 'group');
  expired = true;
  await embed(name, 401);
  expect((await request('/api/accounts?refresh=true')).accounts[0].status).toBe('expired');
  await rebuild();
  expired = false;
  expect((await request('/v1/models')).data).toEqual([]);
  expect((await embed(name, 503)).error.message).toContain('No available channels');
  expect(requests).toEqual([source.modelPattern]);
  await request('/api/trpc/accounts.edit', { id: account.id, expectedIdentityRevision: account.identityRevision, apiToken: 'replacement-key' });
  expect((await embed(name, 200)).model).toBe(source.modelPattern);
  expect(requests).toEqual([source.modelPattern, source.modelPattern]);
  expect(await routesRpc('choices')).toContainEqual(expect.objectContaining({ id: source.id, modelPattern: source.modelPattern }));
});

it.each(['routes', 'accounts', 'sites', 'accounts/batch', 'sites/batch'])('主动删除 %s 只清理对应的群组来源', async (resource) => {
  const { account, site, source } = await setupSource();
  const other = await routesRpc('create', { modelPattern: 'other' });
  await routesRpc('create', { routeMode: 'explicit_group', displayName: 'other-group', sourceRouteIds: [other.result.items[0].id] });
  const id = resource === 'routes' ? source.id : resource.startsWith('accounts') ? account.id : site.id;
  if (resource.endsWith('/batch')) {
    expired = true;
    await embed('group', 401);
    await rebuild();
  }
  await deleteResource(resource, id);
  const routes = await routesRpc('summary');
  expect(routes).toHaveLength(3);
  expect(routes).toEqual(expect.arrayContaining([
    expect.objectContaining({ displayName: 'group', sourceRouteIds: [] }),
    expect.objectContaining({ displayName: 'other-group', sourceRouteIds: [other.result.items[0].id] }),
  ]));
});

it.each(['accounts', 'accounts/batch', 'sites', 'sites/batch', 'oauth/connections'])('删除 %s 后清空保留来源和群组的选路摘要', async (resource) => {
  const { account, site, source } = await setupSource();
  if (resource === 'oauth/connections') {
    await db.update(schema.accounts).set({
      oauthProvider: 'codex', oauthAccountKey: 'test-owner', accessToken: 'mock-oauth', apiToken: null,
    }).run();
  }
  // 另一个账号还保留着同一模型，但无法提供通道。唯一通道由删除操作级联清理。
  const otherSite = await db.insert(schema.sites).values({
    name: 'other', url: upstream + '/other', platform: 'openai',
  }).returning().get();
  const other = await db.insert(schema.accounts).values({
    siteId: otherSite.id, status: 'expired', accessToken: '', apiToken: 'mock-other',
  }).returning().get();
  await db.insert(schema.modelAvailability).values({ accountId: other.id, modelName: source.modelPattern, available: true }).run();
  const routeIds = (await routesRpc('choices')).map((route: { id: number }) => route.id);
  expect(routeIds).toHaveLength(2);
  await routesRpc('decisions', { routeIds, persistSnapshots: true });
  for (const route of await routesRpc('summary')) {
    expect(route.decisionSnapshot?.selectedAccountId).toBe(account.id);
  }

  await deleteResource(resource, resource.startsWith('sites') ? site.id : account.id);
  const summary = await routesRpc('summary');
  expect(summary).toHaveLength(2);
  for (const route of summary) {
    expect(route).toMatchObject({ channelCount: 0, decisionSnapshot: null, decisionRefreshedAt: null });
  }
});
