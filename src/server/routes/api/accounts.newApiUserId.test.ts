import { createRouteApp, getRequiredRow, migrateTestDb, parseStoredJson } from '../../test-fixtures/tempDb.js';
import { deferNextFetch, fetchMock } from '../../test-fixtures/undiciMock.js';
import { randomUUID } from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { resetRequestRateLimitStore } from '../../middleware/requestRateLimit.js';

vi.mock('../../services/backgroundTaskService.js', () => ({ startBackgroundTask: () => ({ task: { id: 'fixture' } }) }));

const token = 'a'.repeat(32);
const missing = 'Unauthorized, New-Api-User header not provided';
const mismatch = 'Unauthorized, New-Api-User does not match logged in user';
const invalid = 'Unauthorized, invalid access token';
const required = { code: 'needs-user-id', message: '该站点需要填写用户 ID，请补充站点用户 ID 后重试' };
const incorrect = { code: 'invalid-user-id', message: '填写的用户 ID 与当前令牌不匹配，请核对站点用户 ID' };
const refused = (message: string) => Response.json({ success: false, message }, { status: message === invalid ? 200 : 401 });
let app: FastifyInstance;
let database: typeof import('../../db/index.js');
let siteId: number;

beforeAll(async () => {
  database = await migrateTestDb();
  const { adminHttpRoutes } = await import('./adminHttp.js');
  app = await createRouteApp(adminHttpRoutes, (await import('../../trpc/index.js')).registerAdminRpc);
});
beforeEach(async () => {
  resetRequestRateLimitStore();
  fetchMock.mockReset();
  const { db, schema } = database;
  await db.delete(schema.sites).run();
  const site = await db.insert(schema.sites).values({ name: 'fixture', platform: 'new-api', url: 'https://panel.example.test' }).returning().get();
  siteId = site.id;
});
afterEach(() => { vi.useRealTimers(); });

describe('New API 旧凭据的平台用户 ID', () => {
  it.each([missing, mismatch])('API Key 读到模型就通过，不额外请求会返回 %s 的个人资料接口', async (message) => {
    fetchMock.mockImplementation(async (url) => url.endsWith('/v1/models')
      ? Response.json({ data: [{ id: 'fixture-model' }] })
      : refused(message));
    const result = await app.inject({
      method: 'POST', url: '/api/account-verifications',
      payload: { siteId, accessToken: 'fixture-key', credentialMode: 'apikey' },
    });
    expect(result.json()).toMatchObject({ verified: true, credentialMode: 'apikey', models: ['fixture-model'] });
    expect(fetchMock.mock.calls.map(([url]) => new URL(url).pathname)).toEqual(['/v1/models']);
  });

  it.each([
    [missing, undefined, required],
    [mismatch, undefined, required],
    [mismatch, 42, incorrect],
    [invalid, undefined, { code: 'invalid-access-token', message: '访问令牌无效或已过期' }],
  ] as const)('新建、验证、换绑和更换凭据一致处理 %s（ID %s）', async (message, platformUserId, expected) => {
    const { db, schema } = database;
    const account = await db.insert(schema.accounts).values({
      siteId, username: 'demo_7314', accessToken: 'old', extraConfig: JSON.stringify({ credentialMode: 'session', platformUserId }),
    }).returning().get();
    const path = `/api/accounts/${account.id}`;
    const payload = { siteId, accessToken: token, credentialMode: 'session', platformUserId };
    fetchMock.mockImplementation(async (url, { headers }) => {
      if (!url.endsWith('/api/user/self') || headers.Cookie) return refused(invalid);
      return refused(message);
    });
    for (const [method, url, body, status] of [
      ['POST', '/api/accounts', payload, 422],
      ['POST', '/api/account-verifications', payload, 200],
      ['PUT', path + '/session', { accessToken: token, platformUserId, expectedIdentityRevision: 1, status: 'active' }, 422],
      ['POST', '/api/trpc/accounts.edit', { id: account.id, expectedIdentityRevision: 1, accessToken: token }, 422],
      ['POST', '/api/trpc/accounts.changeIdentity', { id: account.id, ...payload, expectedRevision: account.identityRevision, operationKey: randomUUID() }, 422],
    ] as const) {
      fetchMock.mockClear();
      const result = await app.inject({ method, url, payload: body });
      expect(result.statusCode, url).toBe(status);
      if (status === 200) expect(result.json(), url).toEqual({ verified: false, reason: expected.code });
      else if (url.includes('/trpc/')) expect(result.json().error.message).toBe(expected.message);
      else expect(result.json(), url).toEqual(expected);
      expect(fetchMock.mock.calls.length, url).toBeLessThanOrEqual(4);
      const profiles = fetchMock.mock.calls.filter(([endpoint]) => endpoint.endsWith('/api/user/self'));
      expect(profiles.length).toBeGreaterThan(0);
      expect(profiles.every(([, init]) => new Headers(init.headers).get('New-Api-User') === (platformUserId ? String(platformUserId) : null))).toBe(true);
    }
    expect(await db.select({ token: schema.accounts.accessToken }).from(schema.accounts).all()).toEqual([{ token: 'old' }]);
  });

  it.each([false, true])('后续请求超时不再重复验证已有回执的凭据（Cookie 已通过 %s）', async (accepted) => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    fetchMock.mockResolvedValueOnce(Response.json({ data: [] })).mockResolvedValueOnce(refused(missing));
    if (accepted) fetchMock.mockResolvedValueOnce(Response.json({ success: true, data: { id: 42, username: 'demo' } }));
    const pending = deferNextFetch();
    fetchMock.mockImplementation(async () => refused(missing));
    const creation = app.inject({ method: 'POST', url: '/api/accounts', payload: { siteId, accessToken: token, credentialMode: 'session' } });
    await pending.started;
    await vi.advanceTimersByTimeAsync(10_000);
    const result = await creation;
    pending.respond(refused(invalid));
    await vi.advanceTimersByTimeAsync(0);
    expect(result.json()).toMatchObject(accepted ? { code: 'VERIFICATION_REQUIRED' } : required);
    expect(fetchMock).toHaveBeenCalledTimes(accepted ? 4 : 3);
  });

  it.each(['session', 'token'])('Bearer 提示缺少 ID 时仍可用 %s Cookie 验证和新建', async (name) => {
    fetchMock.mockImplementation(async (url, { headers }) => {
      if (!url.endsWith('/api/user/self')) return Response.json({ success: true, data: [] });
      return headers.Cookie === name + '=' + token
        ? Response.json({ success: true, data: { id: 5678, username: 'demo' } })
        : refused(missing);
    });
    const payload = { siteId, accessToken: token, credentialMode: 'session' };
    const verified = await app.inject({ method: 'POST', url: '/api/account-verifications', payload });
    expect(verified.json()).toMatchObject({ verified: true, credentialMode: 'session', platformUserId: 5678 });
    const created = await app.inject({ method: 'POST', url: '/api/accounts', payload });
    expect(created.statusCode).toBe(201);
    const account = await getRequiredRow(database.db.select().from(database.schema.accounts));
    expect(parseStoredJson(account.extraConfig)).toMatchObject({ platformUserId: 5678 });
  });

  it('旧访问令牌补填正确 ID 后新建成功，仅使用已确认的 ID 读取令牌', async () => {
    fetchMock.mockImplementation(async (url, { headers }) => {
      if (url.endsWith('/v1/models')) return refused(invalid);
      if (headers.Authorization !== 'Bearer ' + token || headers['New-API-User'] !== '42') return refused(missing);
      return Response.json({ success: true, data: url.endsWith('/api/user/self') ? { id: 42, username: 'demo' } : [] });
    });
    const payload = { siteId, accessToken: token, credentialMode: 'session' };
    const create = (platformUserId?: number) => app.inject({ method: 'POST', url: '/api/accounts', payload: { ...payload, platformUserId } });
    expect((await create()).json()).toMatchObject(required);
    fetchMock.mockClear();
    const saved = await create(42);
    expect(saved.statusCode).toBe(201);
    const account = await getRequiredRow(database.db.select().from(database.schema.accounts));
    expect(parseStoredJson(account.extraConfig)).toMatchObject({ platformUserId: 42 });
    expect(fetchMock.mock.calls.map(([url]) => new URL(url).pathname)).toEqual(['/v1/models', '/api/user/self', '/api/token/']);
  });

  it.each([
    [mismatch, required],
    [invalid, { code: 'invalid-access-token', message: '访问令牌无效或已过期' }],
    ['unknown', { code: 'VERIFICATION_REQUIRED' }],
  ] as const)('新建验证超时只在有明确原因时改用具体提示（%s）', async (message, expected) => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    const pending = deferNextFetch();
    fetchMock.mockImplementation(async () => refused(message));
    const creation = app.inject({ method: 'POST', url: '/api/accounts', payload: { siteId, accessToken: token, credentialMode: 'session' } });
    await pending.started;
    await vi.advanceTimersByTimeAsync(10_000);
    const result = await creation;
    expect(result.statusCode).toBe(422);
    expect(result.json()).toMatchObject(expected);
    const count = fetchMock.mock.calls.length;
    if (message !== 'unknown') expect(count).toBe(2);
    pending.respond(Response.json({ success: false }));
    await vi.advanceTimersByTimeAsync(0);
    expect(fetchMock).toHaveBeenCalledTimes(count);
  });
});
