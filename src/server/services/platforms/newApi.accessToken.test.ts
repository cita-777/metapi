import '../../test-fixtures/isolatedDb.js';
import { afterEach, describe, expect, it } from 'vitest';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { NewApiAdapter } from './newApi.js';

const ACCESS_TOKEN = `nap_${'0'.repeat(43)}`;
const MASKED = 'abcd**********wxyz';
type Reply = [status: number, body: unknown];
type Handler = Reply | ((call: { cookie?: string }) => Reply);

const servers: Server[] = [];
afterEach(async () => {
  await Promise.all(servers.splice(0).map((server) => new Promise((resolve) => server.close(resolve))));
});

/** 按新版 New API 的契约应答，没有列出的接口返回 404。 */
async function site(replies: Record<string, Handler>) {
  const handlers = new Map(Object.entries(replies));
  const calls: { route: string; authorization?: string; cookie?: string; contentType?: string; body: string }[] = [];
  const server = createServer((req, res) => {
    let body = '';
    req.on('data', (chunk) => { body += chunk; });
    req.on('end', () => {
      const route = `${req.method} ${req.url?.split('?')[0]}`;
      const { authorization, cookie, 'content-type': contentType } = req.headers;
      calls.push({ route, authorization, cookie, contentType, body });
      const reply = handlers.get(route) ?? [404, { success: false, message: 'not found' }];
      const [status, payload] = typeof reply === 'function' ? reply({ cookie }) : reply;
      res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(payload));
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

    const result = await new NewApiAdapter().verifyToken(url, ACCESS_TOKEN);

    expect(result).toMatchObject({ tokenType: 'session', platformUserId: 42, userInfo: { username: 'alice' } });
    expect(result.apiToken).toContain('full-key-value');
    expect(routes()).toEqual(['GET /api/user/self', 'GET /api/token/', 'POST /api/token/batch/keys']);
    expect(calls.every((call) => call.authorization === `Bearer ${ACCESS_TOKEN}` && !call.cookie)).toBe(true);
    expect(calls[2]).toMatchObject({ contentType: expect.stringContaining('application/json'), body: '{"ids":[5]}' });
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

  it('按完整 Key 找到并删除上游令牌', async () => {
    const { url, routes } = await site({
      'GET /api/token/': maskedList, 'POST /api/token/batch/keys': revealed, 'DELETE /api/token/5': [200, { success: true }],
    });
    expect(await new NewApiAdapter().deleteApiToken(url, ACCESS_TOKEN, 'full-key-value', 42)).toBe(true);
    expect(routes()).toContain('DELETE /api/token/5');
  });

  it('看不到完整 Key 时不当成上游已经删除', async () => {
    const { url } = await site({ 'GET /api/token/': maskedList, 'POST /api/token/batch/keys': denied });
    expect(await new NewApiAdapter().deleteApiToken(url, ACCESS_TOKEN, 'full-key-value', 42)).toBe(false);
  });

  it.each<[string, Reply, boolean]>([
    ['列表读取被拒绝', denied, false],
    ['站点出错', [500, { success: false, message: 'server error' }], false],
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
