import { deferNextFetch, fetchMock } from '../../test-fixtures/undiciMock.js';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { isTokenExpiredError } from '../alertRules.js';
import { AnyRouterAdapter } from './anyrouter.js';
import { NewApiAdapter } from './newApi.js';

vi.mock('../siteProxy.js', () => ({
  withSiteProxyRequestInit: (_url: string, init: RequestInit) => init,
}));

const origin = 'https://anyrouter.top';
const token = `nap_${'A'.repeat(43)}`;
const profile = { id: 7, username: 'test_999', status: 1, quota: 500_000, used_quota: 250_000 };
const ready = { enabled: true, stats: { checked_in_today: false } };
const adapter = new AnyRouterAdapter();

function reply(body: unknown, status = 200, cookie?: string) {
  fetchMock.mockResolvedValueOnce(Response.json(body, { status, headers: cookie ? { 'set-cookie': cookie } : {} }));
}

function calls() {
  return fetchMock.mock.calls.map(([url, init]) => ({
    route: `${init.method ?? 'GET'} ${url.replace(origin, '').split('?')[0]}`,
    auth: init.headers.Authorization, cookie: init.headers.Cookie, redirect: init.redirect,
  }));
}

afterEach(() => {
  vi.restoreAllMocks();
  fetchMock.mockReset();
});

describe('AnyRouter 站点级访问令牌', () => {
  it.each([
    [origin + '.example.test', token], [origin + '/panel', token], ['http://anyrouter.top', token],
    [origin, 'nap_fixture'], [origin, 'session=test'], [origin, 'sk-test'],
  ])('其他地址或凭据沿用 New API 流程（%s）', async (url, credential) => {
    const checkin = vi.spyOn(NewApiAdapter.prototype, 'checkin').mockResolvedValue({ success: true, message: '旧流程' });
    const balance = vi.spyOn(NewApiAdapter.prototype, 'getBalance').mockResolvedValue({ balance: 1, quota: 1, used: 0 });
    await adapter.checkin(url, credential, 7);
    await adapter.getBalance(url, credential, 7);
    expect(checkin).toHaveBeenCalledWith(url, credential, 7);
    expect(balance).toHaveBeenCalledWith(url, credential, 7);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('以认证响应为准，只读一次资料，并保留 Key 补全、创建、删除和面板模型读取', async () => {
    const list = { success: true, data: { items: [{ id: 5, name: 'main', key: 'main********test', status: 1 }] } };
    const keys = { success: true, data: { keys: { 5: 'sk-test-key' } } };
    reply({ success: true, data: profile });
    reply(list);
    reply(keys);
    reply({ success: true, data: ['fixture-model'] });
    reply({ success: true });
    reply(list);
    reply(keys);
    reply({ success: true });

    expect(await adapter.verifyToken(origin, token, 999)).toMatchObject({
      tokenType: 'session', platformUserId: 7, balance: { balance: 1, used: 0.5 }, apiToken: 'sk-test-key',
    });
    expect(await adapter.getModels(origin, token, 7)).toEqual(['fixture-model']);
    expect(await adapter.createApiToken(origin, token, 7)).toBe(true);
    expect(await adapter.deleteApiToken(origin, token, 'sk-test-key', 7)).toBe(true);
    expect(calls().map(({ route }) => route)).toEqual([
      'GET /api/user/self', 'GET /api/token/', 'POST /api/token/batch/keys', 'GET /api/user/models',
      'POST /api/token/', 'GET /api/token/', 'POST /api/token/batch/keys', 'DELETE /api/token/5',
    ]);
    expect(calls().every(({ auth, cookie }) => auth === `Bearer ${token}` && !cookie)).toBe(true);
    expect(fetchMock.mock.calls[0][1].headers).not.toHaveProperty('New-API-User');
    expect(JSON.parse(fetchMock.mock.calls[2][1].body)).toEqual({ ids: [5] });
  });

  it.each([
    [403, 'ACCESS_TOKEN_SCOPE_DENIED', 'profile:read'],
    [401, 'ACCESS_TOKEN_EXPIRED', '已过期'],
    [401, 'ACCESS_TOKEN_LEGACY_RETIRED', '旧版访问令牌已失效'],
  ] as const)('验证保留 %s %s 的提示', async (status, code, message) => {
    reply({ success: false, code, message: 'diagnostic' }, status);
    await expect(adapter.verifyToken(origin, token)).rejects.toThrow(message);
    expect(fetchMock).toHaveBeenCalledOnce();
  });

  it('缺少本地 ID 时查余额也只读取一次资料', async () => {
    reply({ success: true, data: profile });
    expect(await adapter.getBalance(origin, token)).toMatchObject({ balance: 1, used: 0.5, quota: 1.5 });
    expect(calls().map(({ route }) => route)).toEqual(['GET /api/user/self']);
  });

  it('补全 Key 期间取消验证，迟到的结果不能返回或交给换绑操作', async () => {
    const controller = new AbortController();
    const onApiTokens = vi.fn();
    reply({ success: true, data: profile });
    reply({ success: true, data: { items: [{ id: 5, key: 'main********test', status: 1 }] } });
    const pending = deferNextFetch();
    const verification = adapter.verifyToken(origin, token, 7, { signal: controller.signal, onApiTokens });
    await pending.started;
    expect(calls().map(({ route }) => route)).toEqual([
      'GET /api/user/self', 'GET /api/token/', 'POST /api/token/batch/keys',
    ]);
    controller.abort(new Error('cancelled'));
    pending.respond(Response.json({ success: true, data: { keys: { 5: 'sk-test-key' } } }));
    await expect(verification).rejects.toThrow('cancelled');
    expect(fetchMock.mock.calls.every(([, options]) => options.signal === controller.signal)).toBe(true);
    expect(onApiTokens).not.toHaveBeenCalled();
  });

  it.each(['verifyToken', 'getBalance'] as const)('%s 不返回上游异常正文，仍可识别失效凭据', async (method) => {
    fetchMock.mockRejectedValueOnce(new Error('HTTP 401: private diagnostic'));
    const error = await adapter[method](origin, token, 7).catch((reason: Error) => reason);
    expect(error).toBeInstanceOf(Error);
    if (error instanceof Error) {
      expect(error.message).not.toContain('private diagnostic');
      expect(isTokenExpiredError(error)).toBe(true);
    }
    expect(fetchMock).toHaveBeenCalledOnce();
  });

  it('上游没有返回有效身份时不能用填入的 ID 继续发现 Key', async () => {
    reply({ success: true, data: { ...profile, id: null } });
    await expect(adapter.verifyToken(origin, token, 7)).rejects.toThrow('用户 ID');
    expect(fetchMock).toHaveBeenCalledOnce();
  });

  it.each([undefined, 0, -1, 1.1, Number.MAX_SAFE_INTEGER + 1])('没有可信的绑定 ID（%s）时不签到', async (id) => {
    expect(await adapter.checkin(origin, token, id)).toMatchObject({ success: false });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it.each([{ id: 8 }, { id: null }, { id: '7x' }, { id: 7.1 }, { status: 2 }, { status: '1' }, { status: null }, { status: undefined }])(
    '已绑定身份或账号状态不符时不查签到状态，也不写余额（%j）', async (changes) => {
      const body = { success: true, data: { ...profile, ...changes } };
      reply(body);
      reply(body);
      expect(await adapter.checkin(origin, token, 7)).toMatchObject({ success: false });
      await expect(adapter.getBalance(origin, token, 7)).rejects.toThrow();
      expect(calls().map(({ route }) => route)).toEqual(['GET /api/user/self', 'GET /api/user/self']);
    },
  );

  it.each([
    null, {}, { success: false, data: ready }, { success: 1, data: ready },
    { success: true, data: { ...ready, enabled: false } }, { success: true, data: { ...ready, enabled: 1 } },
    { success: true, data: { enabled: true } }, { success: true, data: { enabled: true, stats: { checked_in_today: 0 } } },
    { success: true, data: { ...ready, checked_in: true } }, { success: true, data: { enabled: true, checked_in: false } },
  ])('状态不明确或关闭签到时不提交（%j）', async (status) => {
    reply({ success: true, data: profile });
    reply(status);
    expect(await adapter.checkin(origin, token, 7)).toMatchObject({ success: false });
    expect(calls().map(({ route }) => route)).toEqual(['GET /api/user/self', 'GET /api/user/checkin']);
  });

  it.each(['self', 'checkin'])('HTTP 失败不能凭 %s 响应体中的 success 提交', async (step) => {
    if (step === 'checkin') reply({ success: true, data: profile });
    reply({ success: true, data: step === 'self' ? profile : ready }, 503);
    expect(await adapter.checkin(origin, token, 7)).toMatchObject({ success: false });
    expect(calls()).toHaveLength(step === 'self' ? 1 : 2);
  });

  it('已签到返回零奖励，只在同一次签到内传递读取上下文', async () => {
    reply({ success: true, data: profile }, 200, 'fixture=first; Path=/');
    reply({ success: true, data: ready }, 200, 'fixture=second; Path=/');
    reply({ success: true, data: { quota_awarded: 250_000 } });
    reply({ success: true, data: profile });
    reply({ success: true, data: { enabled: true, stats: { checked_in_today: true } } });

    expect(await adapter.checkin(origin + '/', token, 7)).toMatchObject({ success: true, reward: '0.5' });
    expect(await adapter.checkin(origin, token, 7)).toMatchObject({ success: true, message: '今日已签到', reward: '0' });
    expect(calls().map(({ route, cookie }) => [route, cookie])).toEqual([
      ['GET /api/user/self', undefined], ['GET /api/user/checkin', 'fixture=first'],
      ['POST /api/user/checkin', 'fixture=second'], ['GET /api/user/self', undefined], ['GET /api/user/checkin', undefined],
    ]);
    expect(calls().every(({ auth, redirect }) => auth === `Bearer ${token}` && redirect === 'error')).toBe(true);
  });

  it('两个账号交错读取时，各自只使用本次请求收到的 Cookie', async () => {
    const other = `nap_${'E'.repeat(43)}`;
    reply({ success: true, data: profile }, 200, 'fixture=a');
    const pending = deferNextFetch();
    const first = adapter.checkin(origin, token, 7);
    await pending.started;
    reply({ success: true, data: { ...profile, id: 8 } }, 200, 'fixture=b');
    reply({ success: true, data: ready });
    reply({ success: true });
    expect((await adapter.checkin(origin, other, 8)).success).toBe(true);
    reply({ success: true });
    pending.respond(Response.json({ success: true, data: ready }, { headers: { 'set-cookie': 'fixture=a2' } }));
    expect((await first).success).toBe(true);
    expect(calls().map(({ auth, cookie }) => [auth, cookie])).toEqual([
      [`Bearer ${token}`, undefined], [`Bearer ${token}`, 'fixture=a'],
      [`Bearer ${other}`, undefined], [`Bearer ${other}`, 'fixture=b'], [`Bearer ${other}`, 'fixture=b'],
      [`Bearer ${token}`, 'fixture=a2'],
    ]);
  });

  it.each([[0, '0'], [250_000, '0.5'], [-1, undefined], ['250000', undefined], [null, undefined]] as const)(
    '只换算确认成功的有限非负 quota_awarded（%s）', async (amount, reward) => {
      reply({ success: true, data: profile });
      reply({ success: true, data: ready });
      reply({ success: true, data: { quota_awarded: amount } });
      const result = await adapter.checkin(origin, token, 7);
      expect(result.success).toBe(true);
      expect(result.reward).toBe(reward);
      expect(calls().filter(({ route }) => route.startsWith('POST'))).toHaveLength(1);
    },
  );

  it('无法表示为有限数的额度不作为奖励返回', async () => {
    reply({ success: true, data: profile });
    reply({ success: true, data: ready });
    fetchMock.mockResolvedValueOnce(new Response('{"success":true,"data":{"quota_awarded":1e309}}'));
    expect((await adapter.checkin(origin, token, 7)).reward).toBeUndefined();
  });

  it.each([
    ['今天已经签到过啦', '今日已签到', true],
    ['重复签到', '今日已签到', true],
    ['无法确认是否重复签到', '未确认', false],
    ['already checked in today', '今日已签到', true],
    ['Turnstile token 为空', 'Turnstile', false],
    ['PoW required', 'PoW', false],
    ['Turnstile token is invalid', 'Turnstile', false],
    ['checkin endpoint not found', '不支持签到', false],
    ['无法确认是否已签到', '未确认', false],
    ['not already checked in', '未确认', false],
    ['already signed out', '未确认', false],
    ['already signed in', '未确认', false],
  ] as const)('只接受明确的签到回执（%s）', async (reason, message, success) => {
    reply({ success: true, data: profile });
    reply({ success: true, data: ready });
    reply({ success: false, message: reason, data: { quota_awarded: 250_000 } });
    const result = await adapter.checkin(origin, token, 7);
    expect(result.message).toContain(message);
    expect(result.success).toBe(success);
    expect(result.reward).toBe(success ? '0' : undefined);
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });

  it.each([401, 503])('不透出 HTTP %s 的诊断正文，也不重试提交', async (status) => {
    reply({ success: true, data: profile });
    reply({ success: true, data: ready });
    reply({ success: false, message: 'private diagnostic' }, status);
    const result = await adapter.checkin(origin, token, 7);
    expect(result.success).toBe(false);
    expect(result.message).not.toContain('private diagnostic');
    expect(isTokenExpiredError(result)).toBe(status === 401);
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });

  it.each([
    ['status', 200], ['status', 403], ['claim', 200], ['claim', 403],
  ] as const)('%s 返回 HTTP %s 和失效代码时，含糊的提示不能覆盖凭据失效', async (step, status) => {
    reply({ success: true, data: profile });
    if (step === 'claim') reply({ success: true, data: ready });
    reply({ success: false, code: 'ACCESS_TOKEN_EXPIRED', message: '今日已签到' }, status);
    const result = await adapter.checkin(origin, token, 7);
    expect(result.success).toBe(false);
    expect(isTokenExpiredError(result)).toBe(true);
    expect(fetchMock).toHaveBeenCalledTimes(step === 'claim' ? 3 : 2);
  });

  it.each([401, 403, 503])('HTTP %s 提交失败不能根据正文的 success、已签提示或奖励记为成功', async (status) => {
    reply({ success: true, data: profile });
    reply({ success: true, data: ready });
    reply({ success: true, message: '今日已签到', data: { quota_awarded: 250_000 } }, status);
    const result = await adapter.checkin(origin, token, 7);
    expect(result.success).toBe(false);
    expect(result.reward).toBeUndefined();
    expect(isTokenExpiredError(result)).toBe(status === 401);
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });

  it('站点把重复签到作为成功返回时不重复计算额度', async () => {
    reply({ success: true, data: profile });
    reply({ success: true, data: ready });
    reply({ success: true, message: '今日已签到', data: { quota_awarded: 250_000 } });
    expect(await adapter.checkin(origin, token, 7)).toEqual({ success: true, message: '今日已签到', reward: '0' });
  });

  it('提交接口返回 404 时保留不支持签到的分类', async () => {
    reply({ success: true, data: profile });
    reply({ success: true, data: ready });
    reply({ success: false, message: 'not found' }, 404);
    expect(await adapter.checkin(origin, token, 7)).toMatchObject({ success: false, message: '站点不支持签到' });
  });

  it.each(['self', 'status', 'claim'])('%s 返回 ESA 页面时仅提示完成浏览器验证，不重复提交', async (step) => {
    if (step !== 'self') reply({ success: true, data: profile });
    if (step === 'claim') reply({ success: true, data: ready });
    fetchMock.mockResolvedValueOnce(new Response('<html><meta name="aliyun_waf_aa" content="private detail"></html>', {
      status: 403, headers: { 'content-type': 'text/html' },
    }));
    const result = await adapter.checkin(origin, token, 7);
    expect(result).toMatchObject({ success: false, message: expect.stringContaining('ESA 浏览器验证') });
    expect(result.message).not.toContain('private detail');
    expect(calls().filter(({ route }) => route.startsWith('POST'))).toHaveLength(step === 'claim' ? 1 : 0);
  });

  it.each([
    [503, '<html>Service unavailable, request id: 401</html>'],
    [403, 'denied, request id: 401'],
    [403, JSON.stringify({ success: false, message: 'denied, request id: 401' })],
    [200, JSON.stringify({ success: false, message: 'trace 401' })],
  ] as const)('HTTP %s 提交回执中的编号 401 不等于凭据失效', async (status, body) => {
    reply({ success: true, data: profile });
    reply({ success: true, data: ready });
    fetchMock.mockResolvedValueOnce(new Response(body, { status }));
    expect(await adapter.checkin(origin, token, 7)).toEqual({ success: false, message: 'AnyRouter 未确认签到成功' });
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });

  it.each([
    [{ success: false, request_id: 401 }, '未确认'],
    [{ error: { message: 'Turnstile token is invalid' } }, 'Turnstile'],
    [{ msg: 'checkin endpoint not found' }, '不支持签到'],
  ] as const)('普通 403 只从已知消息字段识别错误（%j）', async (body, message) => {
    reply({ success: true, data: profile });
    reply({ success: true, data: ready });
    reply(body, 403);
    const result = await adapter.checkin(origin, token, 7);
    expect(result).toMatchObject({ success: false, message: expect.stringContaining(message) });
    expect(isTokenExpiredError(result)).toBe(false);
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });
});
