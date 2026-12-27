import '../../test-fixtures/isolatedDb.js';
import { afterEach, describe, expect, it } from 'vitest';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { NewApiAdapter } from './newApi.js';

const ACCESS_TOKEN = `nap_${'0'.repeat(43)}`;
const MASKED = 'abcd**********wxyz';
type Reply = [status: number, body: unknown, headers?: Record<string, string>];
type Handler = Reply | ((call: { cookie?: string; page: string | null; body: string }) => Reply | Promise<Reply>);

const servers: Server[] = [];
afterEach(async () => {
  await Promise.all(servers.splice(0).map((server) => new Promise((resolve) => server.close(resolve))));
});

/** 按新版 New API 的契约应答，没有列出的接口返回 404。 */
async function site(replies: Record<string, Handler>) {
  const handlers = new Map(Object.entries(replies));
  const calls: { route: string; authorization?: string; cookie?: string; userId?: string; contentType?: string; body: string }[] = [];
  const server = createServer((req, res) => {
    let body = '';
    req.on('data', (chunk) => { body += chunk; });
    req.on('end', async () => {
      const route = `${req.method} ${req.url?.split('?')[0]}`;
      const { authorization, cookie, 'content-type': contentType } = req.headers;
      calls.push({ route, authorization, cookie, userId: req.headers['new-api-user']?.toString(), contentType, body });
      const reply = handlers.get(route) ?? [404, { success: false, message: 'not found' }];
      const page = new URL(req.url ?? '/', 'http://localhost').searchParams.get('p');
      const [status, payload, headers] = typeof reply === 'function' ? await reply({ cookie, page, body }) : reply;
      res.writeHead(status, { 'content-type': 'application/json', ...headers }).end(JSON.stringify(payload));
    });
  });
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return { url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, calls, routes: () => calls.map((call) => call.route) };
}

const self: Reply = [200, { success: true, data: { id: 42, username: 'alice', quota: 500000, used_quota: 0 } }];
const maskedList: Reply = [200, { success: true, data: { items: [{ id: 5, name: 'main', key: MASKED, status: 1 }] } }];
const revealed: Reply = [200, { success: true, data: { keys: { 5: 'full-key-value' } } }];
const denied: Reply = [403, { success: false, code: 'ACCESS_TOKEN_SCOPE_DENIED', message: 'scope denied' }];

describe('New API 访问令牌', () => {
  it('只用 Bearer 验证一次，并换回完整的 API Key', async () => {
    const { url, calls, routes } = await site({
      'GET /api/user/self': self, 'GET /api/token/': maskedList, 'POST /api/token/batch/keys': revealed,
    });

    const result = await new NewApiAdapter().verifyToken(url, ACCESS_TOKEN, 999);
    expect(calls[0].userId).toBeUndefined();

    expect(result).toMatchObject({ tokenType: 'session', platformUserId: 42, userInfo: { username: 'alice' } });
    expect(result.balance).toMatchObject({ balance: 1, used: 0, quota: 1 });
    expect(result.apiToken).toBe('full-key-value');
    expect(routes()).toEqual(['GET /api/user/self', 'GET /api/token/', 'POST /api/token/batch/keys', 'GET /api/status']);
    expect(calls.slice(0, 3).every((call) => call.authorization === `Bearer ${ACCESS_TOKEN}` && !call.cookie)).toBe(true);
    expect(calls[3]).toMatchObject({ authorization: undefined, cookie: undefined });
    expect(calls[2]).toMatchObject({ contentType: expect.stringContaining('application/json'), body: '{"ids":[5]}' });
  });

  it('只有换绑回调能取得清单完整性，验证结果保持原有字段', async () => {
    const { url } = await site({
      'GET /api/user/self': self, 'GET /api/token/': maskedList, 'POST /api/token/batch/keys': revealed,
    });
    const adapter = new NewApiAdapter();
    const preview = await adapter.verifyToken(url, ACCESS_TOKEN);
    let canConfirm = false;
    const verified = await adapter.verifyToken(url, ACCESS_TOKEN, 42, {
      onApiTokens: (_tokens, canConfirmAbsence) => { canConfirm = canConfirmAbsence; },
    });
    expect(canConfirm).toBe(true);
    expect(verified).toEqual(preview);
    expect(verified).not.toHaveProperty('canConfirmAbsence');
  });

  it.each([
    { data: [{ id: 1, key: 'other' }] },
    { success: true, data: [{ key: 'other' }] },
    { success: true, data: [{ id: 1, key: 'other' }, { id: 2 }] },
  ])('清单缺少确认信息时，换绑和删除都不能确认缺失 %j', async (body) => {
    const { url } = await site({ 'GET /api/token/': [200, body] });
    const adapter = new NewApiAdapter();
    let canConfirm: boolean | undefined;
    const tokens = await adapter.getApiTokens(url, ACCESS_TOKEN, 42, (_, confirmed) => { canConfirm = confirmed; });
    expect(tokens[0].key).toBe('other');
    expect(canConfirm).toBe(false);
    expect(await adapter.deleteApiToken(url, ACCESS_TOKEN, 'target', 42)).toBe(false);
  });

  it('只有停用的 Key 能读到时，不当成可用的导入', async () => {
    const { url } = await site({
      'GET /api/user/self': self,
      'GET /api/token/': [200, { success: true, data: { items: [{ id: 5, name: 'off', key: MASKED, status: 2 }, { id: 6, name: 'on', key: MASKED, status: 1 }] } }],
      'POST /api/token/batch/keys': revealed,
    });
    const adapter = new NewApiAdapter();
    expect((await adapter.verifyToken(url, ACCESS_TOKEN)).apiToken ?? null).toBeNull();
    expect(await adapter.getApiToken(url, ACCESS_TOKEN, 42)).toBeNull();
  });

  it('没有查看 Key 的权限时仍能验证，但不把打码的 Key 当成可用的', async () => {
    const { url } = await site({
      'GET /api/user/self': self, 'GET /api/token/': maskedList, 'POST /api/token/batch/keys': denied,
    });
    const adapter = new NewApiAdapter();

    const result = await adapter.verifyToken(url, ACCESS_TOKEN);

    expect(result.tokenType).toBe('session');
    expect(result.apiToken ?? null).toBeNull();
    expect((await adapter.getApiTokens(url, ACCESS_TOKEN, 42))[0]?.key).toContain('**********');
  });

  it.each([
    ['ACCESS_TOKEN_EXPIRED', 401, '已过期'],
    ['ACCESS_TOKEN_LEGACY_RETIRED', 401, '旧版访问令牌已失效'],
    ['ACCESS_TOKEN_SCOPE_DENIED', 403, 'profile:read'],
  ])('站点返回 %s 时说明原因，不再重试', async (code, status, message) => {
    const { url, routes } = await site({ 'GET /api/user/self': [status, { success: false, code, message: 'denied' }] });
    await expect(new NewApiAdapter().verifyToken(url, ACCESS_TOKEN)).rejects.toThrow(message);
    expect(routes()).toEqual(['GET /api/user/self']);
  });

  it('旧版令牌被停用时不再当成 Cookie 逐个试用户 ID', async () => {
    const { url, calls } = await site({
      'GET /api/user/self': [401, { success: false, code: 'ACCESS_TOKEN_LEGACY_RETIRED', message: 'retired' }],
    });
    await expect(new NewApiAdapter().verifyToken(url, 'legacy0access0token0legacy0token', 42)).rejects.toThrow('旧版访问令牌已失效');
    expect(calls.some((call) => call.cookie)).toBe(false);
  });

  it('旧版令牌停用后，有效的 Cookie 仍能通过验证', async () => {
    const cookie = `session=${'c'.repeat(120)}`;
    const { url, calls } = await site({
      'GET /api/user/self': (call) => (call.cookie?.includes(cookie)
        ? self
        : [401, { success: false, code: 'ACCESS_TOKEN_LEGACY_RETIRED', message: 'retired' }]),
    });
    expect(await new NewApiAdapter().verifyToken(url, cookie, 42)).toMatchObject({ tokenType: 'session', platformUserId: 42 });
    expect(calls.some((call) => call.cookie)).toBe(true);
  });

  it('余额、签到和模型都不退回 Cookie 或模型接口', async () => {
    const { url, calls, routes } = await site({
      'GET /api/user/self': self,
      'GET /api/user/models': [200, { success: true, data: ['gpt-test'] }],
      'POST /api/user/checkin': denied,
    });
    const adapter = new NewApiAdapter();

    expect((await adapter.getBalance(url, ACCESS_TOKEN, 42)).balance).toBe(1);
    expect(await adapter.getModels(url, ACCESS_TOKEN, 42)).toEqual(['gpt-test']);
    expect((await adapter.checkin(url, ACCESS_TOKEN, 42)).success).toBe(false);
    expect(calls.some((call) => call.cookie)).toBe(false);
    expect(routes()).not.toContain('GET /v1/models');
    expect(calls.length).toBeLessThan(8);
  });

  it('仅用 Bearer 创建令牌并按完整 Key 找到并删除上游令牌', async () => {
    const { url, routes, calls } = await site({
      'POST /api/token/': [200, { success: true }],
      'GET /api/token/': maskedList, 'POST /api/token/batch/keys': revealed, 'DELETE /api/token/5': [200, { success: true }],
    });
    const adapter = new NewApiAdapter();
    expect(await adapter.createApiToken(url, ACCESS_TOKEN, 42)).toBe(true);
    expect(await adapter.deleteApiToken(url, ACCESS_TOKEN, 'full-key-value', 42)).toBe(true);
    expect(routes()).toEqual(['POST /api/token/', 'GET /api/token/', 'POST /api/token/batch/keys', 'DELETE /api/token/5']);
    expect(calls.every((call) => call.authorization === 'Bearer ' + ACCESS_TOKEN && !call.cookie)).toBe(true);
  });

  it('New API 同步、首选、删除共用页码和打码处理', async () => {
    const pages: Array<string | null> = [];
    const batches: string[] = [];
    const { url, routes } = await site({
      'GET /api/token/': ({ page }) => {
        pages.push(page);
        const n = page === '0' ? 1 : Number(page);
        const item = { id: n, key: MASKED, status: n === 1 ? 2 : 1, name: `key-${n}` };
        return [200, { success: true, data: { page: n, page_size: 1, total: 3, items: [item] } }];
      },
      'POST /api/token/batch/keys': ({ body }) => {
        batches.push(body);
        const id = JSON.parse(body).ids[0];
        return [200, { success: true, data: { keys: { [id]: `full-${id}` } } }];
      },
      'DELETE /api/token/2': [200, { success: true }],
    });
    const adapter = new NewApiAdapter();
    expect(await adapter.getApiTokens(url, ACCESS_TOKEN)).toEqual([
      { key: 'full-1', name: 'key-1', enabled: false },
      { key: 'full-2', name: 'key-2', enabled: true },
      { key: 'full-3', name: 'key-3', enabled: true },
    ]);
    expect(pages).toEqual(['0', '2', '3']);
    expect(batches).toEqual(['{"ids":[1]}', '{"ids":[2]}', '{"ids":[3]}']);
    pages.length = 0;
    expect(await adapter.getApiToken(url, ACCESS_TOKEN)).toBe('full-2');
    expect(pages).toEqual(['0', '2']);
    pages.length = 0;
    expect(await adapter.deleteApiToken(url, ACCESS_TOKEN, 'Bearer full-2')).toBe(true);
    expect(pages).toEqual(['0', '2']);
    expect(routes().filter((route) => route.startsWith('DELETE'))).toEqual(['DELETE /api/token/2']);
  });

  it('列表有 101 条记录时可在第二页定位目标，删除失败保留本地', async () => {
    const { url, routes } = await site({
      'GET /api/token/': ({ page }) => [200, { success: true, data: {
        total: '101', page_size: '100', page: page === '0' ? '1' : page,
        items: page === '0'
          ? Array.from({ length: 100 }, (_, i) => ({ id: i + 1, key: `other-${i}` }))
          : [{ id: '101', key: 'last-key' }],
      } }],
      'DELETE /api/token/101': [500, { success: true }],
    });
    const adapter = new NewApiAdapter();
    expect(await adapter.deleteApiToken(url, ACCESS_TOKEN, 'last-key')).toBe(false);
    expect(routes()).toEqual(['GET /api/token/', 'GET /api/token/', 'DELETE /api/token/101']);
    expect(await adapter.deleteApiToken(url, ACCESS_TOKEN, 'absent-key')).toBe(false);
    expect(routes().slice(3)).toEqual(['GET /api/token/', 'GET /api/token/']);
  });

  it('New API 单页可以确认缺失，多页未找到时不确认删除', async () => {
    let total = 1;
    const { url, routes } = await site({
      'GET /api/token/': ({ page }) => {
        const id = page === '0' ? 1 : Number(page);
        return [200, { success: true, data: { page: id, total, page_size: 1, items: [{ id, key: 'other-' + id }] } }];
      },
    });
    const adapter = new NewApiAdapter();
    expect(await adapter.deleteApiToken(url, ACCESS_TOKEN, 'target', 7)).toBe(true);
    total = 2;
    expect(await adapter.deleteApiToken(url, ACCESS_TOKEN, 'target', 7)).toBe(false);
    expect(routes()).toEqual(['GET /api/token/', 'GET /api/token/', 'GET /api/token/']);
  });

  it.each<[string, Reply]>([
    ['读取失败', [503, { success: false }]],
    ['返回上一页', [200, { success: true, data: { page: 1, items: [{ id: 8, key: 'other' }] } }]],
    ['重复 ID', [200, { success: true, data: { page: 2, items: [{ id: 7, key: 'other' }] } }]],
    ['缺少剩余条目', [200, { success: true, data: { page: 2, items: [] } }]],
    ['分页总数变化', [200, { success: true, data: { page: 2, total: 3, items: [{ id: 8, key: 'other' }] } }]],
  ])('第二页%s时不提交部分同步也不确认删除', async (_, next) => {
    const { url, routes } = await site({
      'GET /api/token/': ({ page }) => page === '0'
        ? [200, { success: true, data: { page: 1, total: 2, page_size: 1, items: [{ id: 7, key: 'first' }] } }]
        : next,
    });
    const adapter = new NewApiAdapter();
    await expect(adapter.getApiTokens(url, ACCESS_TOKEN)).rejects.toThrow();
    expect(await adapter.deleteApiToken(url, ACCESS_TOKEN, 'missing')).toBe(false);
    expect(routes()).toEqual(Array(4).fill('GET /api/token/'));
  });

  it('只读个人资料时允许验证，不能将列表请求被拒当成空列表', async () => {
    const { url } = await site({ 'GET /api/user/self': self, 'GET /api/token/': denied });
    const adapter = new NewApiAdapter();
    expect(await adapter.verifyToken(url, ACCESS_TOKEN)).toMatchObject({
      tokenType: 'session', platformUserId: 42, apiToken: null,
    });
    await expect(adapter.getApiTokens(url, ACCESS_TOKEN)).rejects.toThrow('api_key:read');
  });

  it('使用 Cookie 的旧面板按零起始页码读取，写入沿用定位时的授权方式', async () => {
    const cookie = 'session=example';
    const { url, calls } = await site({
      'GET /api/token/': (call) => call.cookie !== cookie
        ? [401, { success: false }]
        : [200, { success: true, data: {
          page: call.page, page_size: 1, total: 2,
          items: call.page === '0' ? [{ id: 11, key: 'other' }] : [{ id: 12, key: 'last' }],
        } }],
      'DELETE /api/token/12': [200, { success: true }],
    });
    expect(await new NewApiAdapter().deleteApiToken(url, cookie, 'last', 7)).toBe(true);
    expect(calls.map((item) => item.route)).toEqual([
      'GET /api/token/', 'GET /api/token/', 'GET /api/token/', 'DELETE /api/token/12',
    ]);
    expect(calls.slice(1).every((item) => item.cookie === cookie && !item.authorization)).toBe(true);
  });

  it('登录和账户操作均不向其他站点跟随重定向', async () => {
    const other = await site({});
    const redirect: Reply = [307, {}, { location: other.url }];
    const { url } = await site({
      'POST /api/user/login': redirect,
      'GET /api/token/': redirect,
      'GET /api/user/self': redirect,
    });
    const adapter = new NewApiAdapter();
    expect((await adapter.login(url, 'sample', 'fixture')).success).toBe(false);
    expect(await adapter.deleteApiToken(url, ACCESS_TOKEN, 'target')).toBe(false);
    await expect(adapter.verifyToken(url, ACCESS_TOKEN)).rejects.toThrow();
    expect(other.calls).toEqual([]);
  });

  it('识别已停用、已过期和额度耗尽的 Key，全部不可用时没有首选项', async () => {
    const { url } = await site({
      'GET /api/token/': [200, { success: true, data: [
        { id: 1, key: 'disabled', status: '2' },
        { id: 2, key: 'expired', status: 1, expired_time: 1 },
        { id: 3, key: 'empty', status: 1, unlimited_quota: false, remain_quota: 0 },
        { id: 4, key: 'expired-status', status: 3 },
        { id: 5, key: 'empty-status', status: '4' },
      ] }],
    });
    const adapter = new NewApiAdapter();
    const tokens = await adapter.getApiTokens(url, ACCESS_TOKEN);
    expect(tokens.every((item) => !item.enabled)).toBe(true);
    expect(tokens.map((item) => item.unavailableReason)).toEqual([
      undefined, 'expired', 'quota_exhausted', 'expired', 'quota_exhausted',
    ]);
    expect(await adapter.getApiToken(url, ACCESS_TOKEN)).toBeNull();
  });

  it('看不到完整 Key 时不当成上游已经删除', async () => {
    const { url } = await site({ 'GET /api/token/': maskedList, 'POST /api/token/batch/keys': denied });
    expect(await new NewApiAdapter().deleteApiToken(url, ACCESS_TOKEN, 'full-key-value', 42)).toBe(false);
  });

  it.each<[string, Reply, boolean]>([
    ['列表读取被拒绝', denied, false],
    ['站点出错', [500, { success: false, message: 'server error' }], false],
    ['错误 HTTP 状态却返回空列表', [503, { success: true, data: { items: [] } }], false],
    ['成功响应没有列表字段', [200, { success: true, data: {} }], false],
    ['有无法确认的条目', [200, { success: true, data: { items: [{ id: 2 }] } }], false],
    ['总数为正但列表为空', [200, { success: true, data: { items: [], total: 3 } }], false],
    ['总数字段无效', [200, { success: true, data: { items: [], total: null } }], false],
    ['Key 相同但 ID 格式不合法', [200, { success: true, data: [{ id: '6abc', key: 'full-key-value' }] }], false],
    ['列表满一页，可能还有下一页', [200, { success: true, data: { items: Array.from({ length: 100 }, (_, id) => ({ id: id + 1, key: `other-${id}` })) } }], false],
    ['列表里确实没有', [200, { success: true, data: { items: [{ id: 6, key: 'other-key' }] } }], true],
    ['列表为空', [200, { success: true, data: { items: [] } }], true],
  ])('删除令牌时，%s', async (_name, list, deleted) => {
    const { url, routes } = await site({ 'GET /api/token/': list });
    expect(await new NewApiAdapter().deleteApiToken(url, ACCESS_TOKEN, 'full-key-value', 42)).toBe(deleted);
    expect(routes().some((route) => route.startsWith('DELETE'))).toBe(false);
  });

  it('把访问令牌填成 API Key 时给出原因', () => {
    const adapter = new NewApiAdapter();
    expect(adapter.describeApiKeyMisuse(ACCESS_TOKEN)).toContain('站点级访问令牌');
    expect(adapter.describeApiKeyMisuse('sk-regular-key')).toBeNull();
  });
});

describe('New API 公开配置与登录', () => {
  it.each<Reply>([
    [503, { success: false }],
    [200, { success: false }],
    [200, { success: true, data: null }],
    [200, { success: true, data: {} }],
    [200, { success: true, data: { quota_per_unit: 0 } }],
  ])('公开状态 %s %j 无效，恢复后余额和签到立即使用新单位', async (code, response) => {
    let reads = 0;
    const { url } = await site({
      'GET /api/status': () => ++reads === 1
        ? [code, response] : [200, { success: true, data: { quota_per_unit: 1_000_000 } }],
      'GET /api/user/self': self,
      'POST /api/user/checkin': [200, { success: true, data: { quota_awarded: 250_000 } }],
    });
    const adapter = new NewApiAdapter();
    expect((await adapter.getBalance(url, ACCESS_TOKEN)).balance).toBe(1);
    expect((await adapter.checkin(url, ACCESS_TOKEN)).reward).toBe('0.25');
    expect((await adapter.getBalance(url, ACCESS_TOKEN)).balance).toBe(0.5);
    expect(reads).toBe(2);
  });

  it('已识别的旧站未声明单位时继续复用公开状态', async () => {
    const { url, routes } = await site({
      'GET /api/status': [200, { success: true, data: { system_name: 'New API' } }],
      'GET /api/user/self': self,
    });
    const adapter = new NewApiAdapter();
    expect(await adapter.detect(url)).toBe(true);
    expect((await adapter.getBalance(url, ACCESS_TOKEN)).balance).toBe(1);
    expect(routes().filter((route) => route === 'GET /api/status')).toHaveLength(1);
  });

  it('迟到的失败状态不会清除较新探测成功的结果', async () => {
    const started = Promise.withResolvers<void>();
    const first = Promise.withResolvers<Reply>();
    let reads = 0;
    const { url } = await site({
      'GET /api/status': () => {
        if (++reads > 1) return [200, { success: true, data: { system_name: 'New API', quota_per_unit: 1_000_000 } }];
        started.resolve();
        return first.promise;
      },
      'GET /api/user/self': self,
    });
    const adapter = new NewApiAdapter();
    const old = adapter.detect(url);
    await started.promise;
    try {
      expect(await adapter.detect(url)).toBe(true);
    } finally {
      first.resolve([503, {}]);
    }
    expect(await old).toBe(false);
    expect((await adapter.getBalance(url, ACCESS_TOKEN)).balance).toBe(0.5);
    expect(reads).toBe(2);
  });

  it('使用站点公开的额度单位并复用一次状态请求，站点令牌只发送至面板接口', async () => {
    const { url, calls } = await site({
      'GET /api/status': [200, { success: true, data: { system_name: 'New API', quota_per_unit: '1000000' } }],
      'GET /api/user/self': [200, { success: true, data: {
        id: 42, quota: 4_000_000, used_quota: 1_000_000, today_income: 250_000, today_quota_consumption: 125_000,
      } }],
      'GET /api/token/': [200, { success: true, data: [] }],
      'POST /api/user/checkin': [200, { success: true, data: { quota_awarded: '125000' } }],
    });
    const adapter = new NewApiAdapter();
    const [balance, checkin] = await Promise.all([
      adapter.getBalance(url, ACCESS_TOKEN), adapter.checkin(url, ACCESS_TOKEN),
    ]);
    expect(balance).toEqual({
      balance: 4, used: 1, quota: 5, todayIncome: 0.25, todayQuotaConsumption: 0.125,
      currency: 'USD', quotaPerUnit: 1_000_000,
    });
    expect(checkin).toMatchObject({ success: true, reward: '0.125' });
    expect((await adapter.verifyToken(url, ACCESS_TOKEN)).balance).toEqual(balance);
    expect(calls.filter((call) => call.route === 'GET /api/status')).toEqual([
      expect.objectContaining({ authorization: undefined, cookie: undefined, body: '' }),
    ]);
    expect(calls.filter((call) => call.route !== 'GET /api/status').every(
      (call) => call.authorization === `Bearer ${ACCESS_TOKEN}` && !call.cookie,
    )).toBe(true);
  });

  it('同一域名的不同子路径不共享额度单位，旧 reward 原样保留', async () => {
    const { url, routes } = await site({
      'GET /a/api/status': [200, { success: true, data: { quota_per_unit: 250_000 } }],
      'GET /b/api/status': [200, { success: true, data: { quota_per_unit: 1_000_000 } }],
      'GET /a/api/user/self': self,
      'GET /b/api/user/self': self,
      'POST /c/api/user/checkin': [200, { success: true, data: { reward: '2.50 USD', quota_awarded: '10' } }],
    });
    const adapter = new NewApiAdapter();
    expect((await adapter.getBalance(url + '/a', ACCESS_TOKEN)).balance).toBe(2);
    expect((await adapter.getBalance(url + '/b', ACCESS_TOKEN)).balance).toBe(0.5);
    expect((await adapter.checkin(url + '/c', ACCESS_TOKEN)).reward).toBe('2.50 USD');
    expect(routes()).not.toContain('GET /c/api/status');
  });

  it.each([0, -1, 'Infinity', '1e-300', 'invalid', null])('站点单位为 %s 时回落到默认值', async (value) => {
    const { url } = await site({
      'GET /api/status': [200, { success: true, data: { quota_per_unit: value } }],
      'GET /api/user/self': self,
      'POST /api/user/checkin': [200, { success: true, data: { quota_awarded: 250_000 } }],
    });
    const adapter = new NewApiAdapter();
    expect((await adapter.getBalance(url, ACCESS_TOKEN)).balance).toBe(1);
    expect((await adapter.checkin(url, ACCESS_TOKEN)).reward).toBe('0.5');
  });

  it.each([{ password_login_enabled: false }, { password_login_encryption_enabled: true }])(
    '站点声明 %j 时跳过密码提交并提示站点令牌',
    async (data) => {
      const { url, routes } = await site({ 'GET /api/status': [200, { success: true, data }] });
      expect(await new NewApiAdapter().login(url, 'user', 'fixture')).toMatchObject({
        success: false, message: expect.stringContaining('站点级访问令牌'),
      });
      expect(routes()).toEqual(['GET /api/status']);
    },
  );

  it.each(['require_verification', 'require_2fa', 'requires_2fa'])(
    '二次确认字段 %s 不会被误认成已完成登录',
    async (field) => {
      const { url } = await site({
        'POST /api/user/login': [200, { success: true, data: { [field]: true, token: 'intermediate' } }],
      });
      const result = await new NewApiAdapter().login(url, 'user', 'fixture');
      expect(result).toMatchObject({ success: false, message: expect.stringContaining('站点级访问令牌') });
      expect(result.accessToken).toBeUndefined();
    },
  );

  it('支持新版登录的嵌套用户 ID 和面板访问令牌', async () => {
    const { url } = await site({
      'POST /api/user/login': [200, { success: true, data: { user: { id: 42 }, access_token: 'fixture' } }],
    });
    expect(await new NewApiAdapter().login(url, 'user', 'fixture')).toMatchObject({
      success: true, platformUserId: 42, accessToken: 'fixture',
    });
  });

  it.each(['One API', 'DoneHub', 'One-Hub', 'Veloera'])('站点声明 %s 时拒绝识别为 New API', async (system_name) => {
    const { url } = await site({ 'GET /api/status': [200, { success: true, data: { system_name } }] });
    expect(await new NewApiAdapter().detect(url)).toBe(false);
  });
});
