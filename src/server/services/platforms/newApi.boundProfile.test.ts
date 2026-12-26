import { deferNextFetch, fetchMock } from '../../test-fixtures/undiciMock.js';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { isTokenExpiredError, MANUAL_CHECKIN_MESSAGES } from '../alertRules.js';
import { NewApiAdapter } from './newApi.js';

vi.mock('../siteProxy.js', () => ({
  withSiteProxyRequestInit: (_url: string, init: RequestInit) => init,
}));

const origin = 'https://panel.example.test';
const token = `nap_${'A'.repeat(43)}`;
const profile = { id: 7, username: 'test_999', status: 1, quota_per_unit: 500_000, quota: 500_000, used_quota: 250_000 };
const ready = { enabled: true, stats: { checked_in_today: false } };
const adapter = new NewApiAdapter();

function reply(body: unknown, status = 200, cookie?: string) {
  fetchMock.mockResolvedValueOnce(Response.json(body, { status, headers: cookie ? { 'set-cookie': cookie } : {} }));
}

function readyToClaim() {
  reply({ success: true, data: profile });
  reply({ success: true, data: ready });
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

describe('New API 站点级访问令牌', () => {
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
    expect(await adapter.checkin(origin, token, id, async () => true)).toMatchObject({ success: false, message: '签到缺少有效的用户 ID' });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it.each([{ id: 8 }, { id: null }, { id: '7x' }, { id: 7.1 }, { status: 2 }, { status: '1' }, { status: null }])(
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
    { success: true, data: { enabled: true, stats: { checked_in_today: 0 } } },
    { success: true, data: { ...ready, checked_in: true } },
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
    reply({ success: true, data: { quota_per_unit: 500_000, quota_awarded: 250_000 } });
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
    readyToClaim();
    reply({ success: false, message: reason, data: { quota_per_unit: 500_000, quota_awarded: 250_000 } });
    const result = await adapter.checkin(origin, token, 7);
    expect(result.message).toContain(message);
    expect(result.success).toBe(success);
    expect(result.reward).toBe(success ? '0' : undefined);
    expect(calls().filter(({ route }) => route.startsWith('POST'))).toHaveLength(1);
    expect(calls()).toHaveLength(message === '未确认' ? 4 : 3);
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
    readyToClaim();
    reply({ success: true, message: '今日已签到', data: { quota_per_unit: 500_000, quota_awarded: 250_000 } }, status);
    const result = await adapter.checkin(origin, token, 7);
    expect(result.success).toBe(false);
    expect(result.reward).toBeUndefined();
    expect(isTokenExpiredError(result)).toBe(status === 401);
    expect(fetchMock).toHaveBeenCalledTimes(status === 503 ? 4 : 3);
  });

  it.each([
    ['签到成功，连续签到 7 天，获得 0.5', '0.5'],
    ['奖励：$1.25', '1.25'],
    ['连续 8 天，奖励 0', '0'],
    ['Day 8, reward: 2.5 credits', '2.5'],
    ['Received $0.75', '0.75'],
    ['连续签到 7 天', undefined],
    ['签到成功 2026-12-25', undefined],
    ['奖励待确认，连续签到 5 天', undefined],
    ['received on 2026-12-25', undefined],
    ['Received 2026-12-25', undefined],
    ['获得 7 天连续签到徽章', undefined],
  ] as const)('只从明确的奖励文案读数：%s', async (message, reward) => {
    readyToClaim();
    reply({ success: true, message });
    expect(await adapter.checkin(origin, token, 7)).toEqual({ success: true, message: '签到成功', reward });
  });

  it('无法表示为有限数的额度不作为奖励返回', async () => {
    readyToClaim();
    fetchMock.mockResolvedValueOnce(new Response('{"success":true,"data":{"quota_awarded":1e309}}'));
    expect((await adapter.checkin(origin, token, 7)).reward).toBeUndefined();
  });

  const manual = { success: false, message: MANUAL_CHECKIN_MESSAGES.Turnstile, claimState: 'rejected' };
  const claimed = { success: true, message: '签到成功', reward: '2' };
  it.each([
    ['Turnstile token is invalid', manual],
    ['今日已签到，请完成 Turnstile 验证', manual],
    ['PoW required', claimed],
    ['签到成功，感谢参与', claimed],
    ['Cloudflare challenge passed', claimed],
    ['invalid token', claimed],
    ['签到成功，不支持签到补签', claimed],
  ] as const)('成功回执先分类再隐藏原文（%s）', async (message, expected) => {
    readyToClaim();
    reply({ success: true, message, data: { reward: 2 } });
    expect(await adapter.checkin(origin, token, 7)).toEqual(expected);
    expect(calls().map(({ route }) => route)).toEqual(['GET /api/user/self', 'GET /api/user/checkin', 'POST /api/user/checkin']);
  });

  it.each([
    '今日已签到', '今天已经签到过啦，请明天再来', 'Already checked in today, try again tomorrow',
  ])('站点把重复签到作为成功返回时不重复计算额度（%s）', async (message) => {
    readyToClaim();
    reply({ success: true, message, data: { quota_per_unit: 500_000, quota_awarded: 250_000 } });
    expect(await adapter.checkin(origin, token, 7)).toEqual({ success: true, message: '今日已签到', reward: '0' });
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
    readyToClaim();
    fetchMock.mockResolvedValueOnce(new Response(body, { status }));
    expect(await adapter.checkin(origin, token, 7)).toEqual({
      success: false, message: status === 503 ? '签到服务异常（HTTP 503）' : '未确认签到成功',
      claimState: status === 503 ? 'unconfirmed' : 'rejected',
    });
    expect(fetchMock).toHaveBeenCalledTimes(status === 403 ? 3 : 4);
  });

  it.each([
    [{ success: false, request_id: 401 }, '未确认'],
    [{ error: { message: 'Turnstile token is invalid' } }, 'Turnstile'],
    [{ msg: 'checkin endpoint not found' }, '不支持签到'],
  ] as const)('普通 403 只从已知消息字段识别错误（%j）', async (body, message) => {
    readyToClaim();
    reply(body, 403);
    const result = await adapter.checkin(origin, token, 7);
    expect(result).toMatchObject({ success: false, message: expect.stringContaining(message) });
    expect(isTokenExpiredError(result)).toBe(false);
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });
});
