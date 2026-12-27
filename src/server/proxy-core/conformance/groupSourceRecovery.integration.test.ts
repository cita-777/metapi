import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import { withConfig } from '../../test-fixtures/withConfig.js';
import { beforeAll, beforeEach, expect, it } from 'vitest';

let base: string;
let upstream: string;
const requests: string[] = [];
let expired = false;

beforeAll(async () => {
  await migrateTestDb();
  const mock = await createRouteApp();
  mock.get('/v1/models', () => ({ object: 'list', data: [{ id: 'embedding', object: 'model' }] }));
  mock.post<{ Body: { model: string } }>('/v1/embeddings', ({ body }, reply) => {
    requests.push(body.model);
    if (expired) return reply.code(401).send({ error: { message: 'invalid_api_key' } });
    return { object: 'list', model: body.model, data: [{ embedding: [0.5], index: 0 }], usage: { prompt_tokens: 1, total_tokens: 1 } };
  });
  upstream = await mock.listen({ host: '127.0.0.1', port: 0 });
  const app = await createRouteApp(
    (await import('../../routes/api/sites.js')).sitesRoutes,
    (await import('../../routes/api/accounts.js')).accountsRoutes,
    (await import('../../routes/api/oauth.js')).oauthRoutes,
    (await import('../../routes/api/tokens.js')).tokensRoutes,
    (await import('../../routes/proxy/router.js')).proxyRoutes,
  );
  base = await app.listen({ host: '127.0.0.1', port: 0 });
});

beforeEach(async () => {
  withConfig({ proxyToken: 'test-proxy', notifyEnabled: false, proxyMaxChannelAttempts: 1 });
  const { db, schema } = await import('../../db/index.js');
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
  return response.json();
}

const rebuild = () => request('/api/routes/rebuild', { refreshModels: true, wait: true });
const embed = (model: string, status: number) => request('/v1/embeddings', { model, input: 'ping' }, status);
function deleteResource(resource: string, id: number) {
  return resource.endsWith('/batch')
    ? request(`/api/${resource}`, { ids: [id], action: 'delete' })
    : request(`/api/${resource}/${id}`, undefined, 200, 'DELETE');
}

async function setupSource(manual = false) {
  const site = await request('/api/sites', { name: 'local', url: upstream, platform: 'openai' });
  const account = await request('/api/accounts', {
    siteId: site.id, accessToken: 'mock-key', credentialMode: 'apikey', skipModelFetch: true,
  });
  if (manual) {
    await request(`/api/accounts/${account.id}/models/manual`, { models: ['Qwen/Qwen3-Embedding-8B'] });
  } else {
    await rebuild();
  }
  const [source] = await request('/api/routes/lite');
  if (!manual) {
    await request(`/api/routes/${source.id}`, { displayName: 'source-alias' }, 200, 'PUT');
    await request('/api/routes', { routeMode: 'explicit_group', displayName: 'group', sourceRouteIds: [source.id] });
  }
  return { account, site, source };
}

it.each(['group', 'Qwen/Qwen3-Embedding-8B'])('%s 在 401 后停止派发，更新凭据后自动恢复原路由', async (name) => {
  const { account, source } = await setupSource(name !== 'group');
  expired = true;
  await embed(name, 401);
  expect((await request('/api/accounts?view=management')).accounts[0].status).toBe('expired');
  await rebuild();
  expired = false;
  expect((await request('/v1/models')).data).toEqual([]);
  expect((await embed(name, 503)).error.message).toContain('No available channels');
  expect(requests).toEqual([source.modelPattern]);
  await request(`/api/accounts/${account.id}`, { apiToken: 'replacement-key' }, 200, 'PUT');
  expect((await embed(name, 200)).model).toBe(source.modelPattern);
  expect(requests).toEqual([source.modelPattern, source.modelPattern]);
  expect(await request('/api/routes/lite')).toContainEqual(expect.objectContaining({ id: source.id, modelPattern: source.modelPattern }));
});

it.each(['routes', 'accounts', 'sites', 'accounts/batch', 'sites/batch'])('主动删除 %s 只清理对应的群组来源', async (resource) => {
  const { account, site, source } = await setupSource();
  const other = await request('/api/routes', { modelPattern: 'other' });
  await request('/api/routes', { routeMode: 'explicit_group', displayName: 'other-group', sourceRouteIds: [other.id] });
  const id = resource === 'routes' ? source.id : resource.startsWith('accounts') ? account.id : site.id;
  if (resource.endsWith('/batch')) {
    expired = true;
    await embed('group', 401);
    await rebuild();
  }
  await deleteResource(resource, id);
  const routes = await request('/api/routes/lite');
  expect(routes).toHaveLength(3);
  expect(routes).toEqual(expect.arrayContaining([
    expect.objectContaining({ displayName: 'group', sourceRouteIds: [] }),
    expect.objectContaining({ displayName: 'other-group', sourceRouteIds: [other.id] }),
  ]));
});

it.each(['accounts', 'accounts/batch', 'sites', 'sites/batch', 'oauth/connections'])('删除 %s 后清空保留来源和群组的选路摘要', async (resource) => {
  const { db, schema } = await import('../../db/index.js');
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
  const routeIds = (await request('/api/routes/lite')).map((route: { id: number }) => route.id);
  expect(routeIds).toHaveLength(2);
  await request('/api/routes/decision/route-wide/batch', { routeIds, persistSnapshots: true });
  for (const route of await request('/api/routes/summary')) {
    expect(route.decisionSnapshot?.selectedAccountId).toBe(account.id);
  }

  await deleteResource(resource, resource.startsWith('sites') ? site.id : account.id);
  const summary = await request('/api/routes/summary');
  expect(summary).toHaveLength(2);
  for (const route of summary) {
    expect(route).toMatchObject({ channelCount: 0, decisionSnapshot: null, decisionRefreshedAt: null });
  }
});
