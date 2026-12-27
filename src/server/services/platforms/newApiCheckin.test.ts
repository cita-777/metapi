import { afterEach, describe, expect, it, vi } from 'vitest';
import { fetchMock } from '../../test-fixtures/undiciMock.js';
import { isTokenExpiredError } from '../alertRules.js';
import { NewApiAdapter } from './newApi.js';
import { readNewApiCheckinStatus } from './newApiProtocol.js';
import { NEW_API_ESA_BROWSER_CHALLENGE_MESSAGE } from './newApiShield.js';

vi.mock('../siteProxy.js', () => ({
  withSiteProxyRequestInit: (_url: string, init: RequestInit) => init,
}));

const origin = 'https://new-api.example.com';
const bearer = 'legacy-access-token';
const cookie = 'session=fixture';
const get = 'GET /api/user/checkin';
const post = 'POST /api/user/checkin';
const legacy = 'POST /api/user/sign_in';
const status = 'GET /api/status';
const standard = { enabled: true, stats: { checked_in_today: false } };
const flat = { enabled: true, checked_in: false, checked_at: null, quota: 777 };
const already = { enabled: true, checked_in: true };
const missing = { success: false, message: 'not found' };
const expired = '无权进行此操作，未登录或登录已过期';

function reply(body: unknown, code = 200) {
  fetchMock.mockResolvedValueOnce(Response.json(body, { status: code }));
}
function ok(data: unknown) { reply({ success: true, data }); }
function routes() {
  return fetchMock.mock.calls.map(([url, init]) => `${init.method ?? 'GET'} ${new URL(url).pathname}`);
}
function checkin(token = bearer) {
  return new NewApiAdapter().checkin(origin, token, 42);
}

afterEach(() => { fetchMock.mockReset(); });

describe('New API 签到先读状态', () => {
  it.each([
    [standard, false, 'standard'], [flat, false, 'checked_in'], [already, true, 'checked_in'],
    [{ ...standard, checked_in: true }, undefined, 'unknown'],
    [{ ...standard, checked_in: false }, false, 'standard'],
    [{ checked_in: 0 }, undefined, 'unknown'], [{}, undefined, 'missing'],
  ] as const)('解析 %j', (input, checked, format) => {
    expect(readNewApiCheckinStatus(input)).toMatchObject({ checked, format });
  });

  it.each([
    [{ success: true, data: { stats: { checked_in_today: true } } }, true, '今日已签到'],
    [{ success: true, data: already }, true, '今日已签到'],
    [{ success: true, data: { ...standard, checked_in: true } }, false, '无法确认签到状态'],
    [{ success: true, data: { ...standard, enabled: false } }, false, '站点未开启签到'],
    [{ success: false, message: 'Check-in feature is not enabled' }, false, '站点未开启签到'],
    [{ success: false, message: 'not available' }, false, 'not available'],
  ] as const)('状态 %j 不提交', async (payload, success, message) => {
    reply(payload);
    const result = await checkin();
    expect(result.success).toBe(success);
    expect(result.message).toContain(message);
    if (success) expect(result.reward).toBe('0');
    expect(routes()).toEqual([get]);
  });

  it.each([
    ['签到成功，已经签到 7 天，获得 0.5', '签到成功', '0.5'],
    ['今日已签到，已连续签到 7 天', '今日已签到', '0'],
  ])('站点令牌按领取结果记录奖励（%s）', async (message, expected, reward) => {
    ok({ id: 42, status: 1 });
    ok(standard);
    reply({ success: true, message, data: { reward: 0.5 } });
    expect(await checkin('nap_' + 'A'.repeat(43))).toEqual({ success: true, message: expected, reward });
    expect(routes()).toEqual(['GET /api/user/self', get, post]);
  });

  it.each([
    [bearer, standard, '0.5'], [cookie, flat, '0.25'],
  ] as const)('按状态结构选择奖励字段，同一 ID 和凭据只提交一次（%#）', async (credential, state, reward) => {
    ok(state);
    ok({ ...('stats' in state && { quota_awarded: 500_000 }), quota: 250_000 });
    ok({ quota_per_unit: 1_000_000 });
    expect(await checkin(credential)).toMatchObject({ success: true, reward });
    expect(routes()).toEqual([get, post, status]);
    expect(new URL(fetchMock.mock.calls[0][0]).searchParams.get('month')).toMatch(/^\d{4}-\d{2}$/);
    for (const [, init] of fetchMock.mock.calls.slice(0, 2)) {
      expect(init.redirect).toBe('error');
      expect(init.headers['New-API-User']).toBe('42');
      expect(init.headers.Cookie === (credential === cookie ? cookie : undefined)).toBe(true);
      expect(init.headers.Authorization === (credential === cookie ? undefined : `Bearer ${bearer}`)).toBe(true);
    }
    expect(fetchMock.mock.calls[2][1].headers.Authorization).toBeUndefined();
    expect(fetchMock.mock.calls[2][1].headers.Cookie).toBeUndefined();
  });

  it.each([
    [standard, { quota: 800_000 }, undefined],
    [{}, { quota: 800_000 }, undefined],
    [flat, { quota: 0 }, '0'],
    [flat, { quota: -1 }, undefined],
    [flat, { quota: 'Infinity' }, undefined],
    [standard, { quota_awarded: -1 }, undefined],
    [standard, { quota_awarded: 'NaN' }, undefined],
    [flat, { quota: 250_000, quota_awarded: 0 }, '0'],
    [flat, { reward: '2.50 USD', quota: 250_000 }, '2.50 USD'],
    [flat, { reward: 0, quota_awarded: 50 }, '0'],
    [flat, { reward: -1 }, undefined],
    [flat, { reward: '奖励 2.50 USD' }, '奖励 2.50 USD'],
    [flat, { reward: '1e999' }, undefined],
    [flat, { reward: '0.00 USD' }, '0.00 USD'],
  ] as const)('不误记余额或无效奖励（%j，%j）', async (state, data, reward) => {
    ok(state);
    ok({ ...data, quota_per_unit: 500_000 });
    const result = await checkin();
    expect(result.success).toBe(true);
    expect(result.reward).toBe(reward);
    expect(routes()).toEqual([get, post]);
  });

  it.each([[flat, { quota: 0 }], [standard, { quota_awarded: '0' }]] as const)(
    '明确零奖励无需额外查询站点额度单位（%#）', async (state, data) => {
      ok(state);
      ok(data);
      expect(await checkin()).toMatchObject({ success: true, reward: '0' });
      expect(routes()).toEqual([get, post]);
    });

  it.each([404, 405, 200])('状态接口明确缺失（%i），保留旧 Cookie sign_in', async (code) => {
    reply({ error: { message: 'Invalid URL (GET /api/user/checkin)' } }, code);
    ok({ reward: 1 });
    expect(await checkin(cookie)).toMatchObject({ success: true, reward: '1' });
    expect(routes()).toEqual([get, legacy]);
    expect(fetchMock.mock.calls[1][1]).toMatchObject({
      body: '{}', headers: { Cookie: cookie, 'New-API-User': '42', 'X-Requested-With': 'XMLHttpRequest' },
    });
  });

  it('纯文本 Invalid URL 仅在匹配当前接口时回退', async () => {
    fetchMock.mockResolvedValueOnce(new Response('Invalid URL (GET /api/user/checkin)'));
    ok({ reward: 1 });
    expect((await checkin(cookie)).success).toBe(true);
    expect(routes()).toEqual([get, legacy]);
  });

  it('旧站 Bearer 的查询和提交都明确缺失，先用 Cookie 读状态再走旧接口', async () => {
    reply(missing, 404);
    reply(missing, 405);
    reply(missing, 404);
    ok({});
    expect((await checkin('fixture')).success).toBe(true);
    expect(routes()).toEqual([get, post, get, legacy]);
    expect(fetchMock.mock.calls.map(([, init]) => init.headers.Cookie)).toEqual([undefined, undefined, cookie, cookie]);
  });

  it('旧站 Bearer 提交被明确拒绝后，改用同一 ID 的 Cookie 签到', async () => {
    reply(missing, 404);
    reply({ success: false, message: expired }, 401);
    reply(missing, 404);
    ok({ reward: 1 });
    expect(await checkin('fixture')).toMatchObject({ success: true, reward: '1' });
    expect(routes()).toEqual([get, post, get, legacy]);
    expect(fetchMock.mock.calls.map(([, init]) => init.headers.Cookie)).toEqual([undefined, undefined, cookie, cookie]);
    expect(fetchMock.mock.calls.every(([, init]) => init.headers['New-API-User'] === '42')).toBe(true);
  });

  it('旧站所有凭据提交均返回 401，保留首个站点文案并允许调度层重登', async () => {
    for (const message of [expired, 'unauthorized', 'denied']) {
      reply({ error: { message: 'Invalid URL (GET /api/user/checkin)' } }, 404);
      reply({ success: false, message }, 401);
    }
    const result = await checkin('fixture');
    expect(result).toEqual({ success: false, message: `HTTP 401: ${expired}`, claimState: 'not_accepted' });
    expect(routes()).toEqual([get, post, get, legacy, get, legacy]);
    expect(fetchMock.mock.calls.map(([, init]) => init.headers.Cookie))
      .toEqual([undefined, undefined, cookie, cookie, 'token=fixture', 'token=fixture']);
    expect(fetchMock.mock.calls.every(([, init]) => init.headers['New-API-User'] === '42')).toBe(true);
  });

  it('旧站 Cookie 提交返回空 401，保留会话诊断提供的具体原因', async () => {
    reply(missing, 404);
    reply(missing, 405);
    reply({}, 401);
    reply({ success: false, message: '未登录且未提供 access token' });
    const result = await checkin(cookie);
    expect(result.message).toContain('未登录且未提供 access token');
    expect(result.claimState).toBe('not_accepted');
    expect(routes()).toEqual([get, legacy, post, 'GET /api/user/self']);
  });

  it.each([
    [403, { code: 'ACCESS_TOKEN_SCOPE_DENIED' }, '权限'],
    [429, { message: 'unauthorized' }, '429'],
    [503, { message: 'PoW required' }, 'PoW'],
    [401, { message: 'New-Api-User 与登录用户不匹配' }, '用户 ID'],
    [403, { message: 'PoW required' }, 'PoW'],
    [401, { message: 'Turnstile required' }, 'Turnstile'],
  ] as const)('旧站提交返回 %i（%j）不换凭据、不重登', async (code, error, reason) => {
    reply(missing, 404);
    reply({ success: false, ...error }, code);
    expect(await checkin('fixture')).toMatchObject({
      success: false, claimState: 'rejected', message: expect.stringContaining(reason),
    });
    expect(routes()).toEqual([get, post]);
  });

  it.each(['timeout', 'invalid'])('旧站提交结果不明（%s）只回读一次，不重发', async (failure) => {
    reply(missing, 404);
    if (failure === 'timeout') fetchMock.mockRejectedValueOnce(new DOMException('timeout', 'TimeoutError'));
    else fetchMock.mockResolvedValueOnce(new Response('invalid'));
    reply(missing, 404);
    expect(await checkin('fixture')).toMatchObject({ success: false, claimState: 'unconfirmed' });
    expect(routes()).toEqual([get, post, get]);
  });

  it('成功但无状态字段，仅向标准接口提交一次，即使提交返回 404', async () => {
    ok({});
    reply(missing, 404);
    expect(await checkin(cookie)).toEqual({ success: false, message: '站点不支持签到', claimState: 'rejected' });
    expect(routes()).toEqual([get, post]);
  });

  it('首次凭据被拒绝，只在写前切换到同一 ID 的 Cookie', async () => {
    reply({ success: false, message: 'unauthorized' }, 401);
    ok(flat);
    ok({ reward: 1 });
    expect((await checkin('fixture')).success).toBe(true);
    expect(routes()).toEqual([get, get, post]);
    expect(fetchMock.mock.calls.map(([, init]) => init.headers.Cookie)).toEqual([undefined, cookie, cookie]);
    expect(fetchMock.mock.calls.every(([, init]) => init.headers['New-API-User'] === '42')).toBe(true);
  });

  it('查询时所有凭据被拒，保留 HTTP 401 和未受理标记', async () => {
    for (const message of ['not already checked in', 'unauthorized', 'denied']) {
      reply({ success: false, message }, 401);
    }
    expect(await checkin('fixture')).toEqual({
      success: false, message: 'HTTP 401: not already checked in', claimState: 'not_accepted',
    });
    expect(routes()).toEqual([get, get, get]);
  });

  it.each([
    [401, 'New-Api-User 与登录用户不匹配', '用户 ID'],
    [401, 'New-Api-User does not match logged-in user', '用户 ID'],
    [200, 'user ID mismatch', '用户 ID'],
    [408, 'timeout', '超时'], [429, 'Invalid URL', '429'], [503, 'Invalid URL', '503'],
  ] as const)('状态异常（%i，%s），不换 ID 或提交', async (code, message, reason) => {
    reply({ success: false, message }, code);
    const result = await checkin('fixture');
    expect(result.success).toBe(false);
    expect(result.message).toContain(reason);
    expect(isTokenExpiredError(result)).toBe(false);
    expect(routes()).toEqual([get]);
  });

  it.each([
    [new DOMException('timeout', 'TimeoutError'), '超时'],
    [new Error('fetch failed'), '网络异常'],
  ] as const)('查询抛错，明确提示%s，不提交', async (error, message) => {
    fetchMock.mockRejectedValueOnce(error);
    expect((await checkin('fixture')).message).toContain(message);
    expect(routes()).toEqual([get]);
  });

  it.each(['<meta name="aliyun_waf_aa" content="private">', '<script>cdn_sec_tc</script>'])(
    '验证页不能作为登录失效或提交依据，且不回显正文（%#）', async (html) => {
      fetchMock.mockResolvedValueOnce(new Response(`<html>${html}private</html>`, { headers: { 'content-type': 'text/html' } }));
      const result = await checkin('fixture');
      expect(result).toEqual({ success: false, message: NEW_API_ESA_BROWSER_CHALLENGE_MESSAGE });
      expect(isTokenExpiredError(result)).toBe(false);
      expect(routes()).toEqual([get]);
    });

  it.each(['timeout', 'invalid', 'empty', 'read-failed', 'conflict'] as const)(
    '提交结果不明（%s），最多回读一次且从不重发', async (failure) => {
      ok(flat);
      if (failure === 'timeout') fetchMock.mockRejectedValueOnce(new DOMException('timeout', 'TimeoutError'));
      else if (failure === 'empty') reply({});
      else fetchMock.mockResolvedValueOnce(new Response('invalid'));
      if (failure === 'read-failed') fetchMock.mockRejectedValueOnce(new Error('network'));
      else if (failure === 'conflict') ok({ ...standard, checked_in: true });
      else ok(failure === 'timeout' ? already : flat);
      const result = await checkin(cookie);
      expect(result.success).toBe(failure === 'timeout');
      expect(result.reward).toBeUndefined();
      expect(result.message).toBe(failure === 'timeout' ? '签到成功，奖励未知' : '未确认签到成功');
      expect(routes()).toEqual([get, post, get]);
      expect(fetchMock.mock.calls.every(([, init]) => init.headers.Cookie === cookie && init.headers['New-API-User'] === '42')).toBe(true);
    });

  it.each([
    [500, true, false], [500, false, false], [502, false, false],
    [503, false, false], [503, false, true], [504, false, false],
  ] as const)('提交返回 JSON %i，仅读回一次（已签 %s，旧协议 %s）', async (code, checked, old) => {
    if (old) reply(missing, 404);
    else ok(standard);
    reply({ success: false, message: 'unauthorized' }, code);
    if (old) reply(missing, 404);
    else ok(checked ? already : standard);
    expect(await checkin('fixture')).toEqual(checked
      ? { success: true, message: '签到成功，奖励未知', claimState: 'confirmed_by_status' }
      : { success: false, message: `签到服务异常（HTTP ${code}）`, claimState: 'unconfirmed' });
    expect(routes()).toEqual([get, post, get]);
    expect(fetchMock.mock.calls.every(([, init]) =>
      init.headers.Authorization === 'Bearer fixture' && init.headers['New-API-User'] === '42')).toBe(true);
  });

  it('非 JSON 5xx 后回读失败，仍保留原状态码', async () => {
    ok(flat);
    fetchMock.mockResolvedValueOnce(new Response('private', { status: 502 }));
    fetchMock.mockRejectedValueOnce(new Error('network'));
    expect(await checkin(cookie)).toEqual({
      success: false, message: '签到服务异常（HTTP 502）', claimState: 'unconfirmed',
    });
    expect(routes()).toEqual([get, post, get]);
  });

  it.each([
    [503, false, '签到服务异常（HTTP 503）'],
    [502, true, '签到成功，奖励未知'],
    [200, false, '未确认签到成功'],
  ] as const)('提交收到 HTTP %i 后正文中断，只回读一次（已签 %s）', async (code, checked, message) => {
    ok(flat);
    const response = new Response(null, { status: code });
    vi.spyOn(response, 'text').mockRejectedValueOnce(new Error('body interrupted'));
    fetchMock.mockResolvedValueOnce(response);
    ok(checked ? already : flat);
    expect(await checkin(cookie)).toEqual({
      success: checked, message, claimState: checked ? 'confirmed_by_status' : 'unconfirmed',
    });
    expect(routes()).toEqual([get, post, get]);
  });

  it.each([false, true])('提交收到 401 后正文中断，仅旧面板允许换凭据（旧协议 %s）', async (old) => {
    if (old) reply(missing, 404);
    else ok(flat);
    const response = new Response(null, { status: 401 });
    vi.spyOn(response, 'text').mockRejectedValueOnce(new Error('body interrupted'));
    fetchMock.mockResolvedValueOnce(response);
    if (old) {
      reply(missing, 404);
      ok({ reward: 1 });
      expect(await checkin('fixture')).toEqual({ success: true, message: '签到成功', reward: '1' });
      expect(routes()).toEqual([get, post, get, legacy]);
      expect(fetchMock.mock.calls[3][1].headers.Cookie).toBe('session=fixture');
    } else {
      expect(await checkin('fixture')).toEqual({ success: false, message: 'HTTP 401', claimState: 'rejected' });
      expect(routes()).toEqual([get, post]);
    }
  });

  it.each([401, 403, 429])('提交返回 HTTP %i 后不换凭据、不改走旧接口', async (code) => {
    ok(standard);
    reply({ success: false, message: 'denied' }, code);
    const result = await checkin('fixture');
    expect(result).toMatchObject({ success: false, claimState: 'rejected' });
    expect(result.message.includes('HTTP 401')).toBe(code === 401);
    expect(routes()).toEqual([get, post]);
  });

  it.each([true, false])('提交返回验证页不重发，旧接口 %s', async (old) => {
    if (old) reply(missing, 404);
    else ok(flat);
    fetchMock.mockResolvedValueOnce(new Response('<meta name="aliyun_waf_aa" content="private">', { status: 403 }));
    expect((await checkin(cookie)).message).toBe(NEW_API_ESA_BROWSER_CHALLENGE_MESSAGE);
    expect(routes()).toEqual([get, old ? legacy : post]);
  });
});

describe('New API 人工签到', () => {
  it('旧会话保留成功回执中的 Turnstile 提示和奖励', async () => {
    const message = 'Turnstile token is invalid';
    ok(standard);
    reply({ success: true, message, data: { reward: 2 } });
    expect(await checkin(cookie)).toEqual({ success: true, message, reward: '2' });
    expect(routes()).toEqual([get, post]);
  });

  it.each([
    ['Please complete PoW', 'PoW'], ['请完成工作量证明', 'PoW'], ['Turnstile token is invalid', 'Turnstile'],
    ['今日已签到', '今日已签到'], ['Check-in feature is not enabled', '站点未开启签到'],
    ['invalid access token', 'invalid access token'],
  ])('已知原因 %s 不请求公开状态', async (message, expected) => {
    ok(standard);
    reply({ success: false, message });
    expect((await checkin()).message).toContain(expected);
    expect(routes()).toEqual([get, post]);
  });

  it.each([true, false, 'true', 'error'] as const)('仅对未分类回执查一次公开状态，pow_enabled=%s', async (enabled) => {
    ok(standard);
    reply({ success: false, message: 'powered by the power service' });
    if (enabled === 'error') fetchMock.mockRejectedValueOnce(new Error('timeout'));
    else ok({ pow_enabled: enabled, pow_mode: 'replace' });
    const result = await checkin();
    expect(result.message).toContain(enabled === true ? 'PoW' : 'powered by the power service');
    expect(routes()).toEqual([get, post, status]);
  });
});
