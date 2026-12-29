import { fetchMock } from '../../test-fixtures/undiciMock.js';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { NewApiAdapter } from './newApi.js';
import { NEW_API_ESA_BROWSER_CHALLENGE_MESSAGE } from './newApiShield.js';
import { getModelContextLength } from '../modelContextLengthCache.js';

vi.mock('../siteProxy.js', () => ({
  withSiteProxyRequestInit: (_url: string, init: RequestInit) => init,
}));

const baseUrl = 'https://site.example';
const blockedPage = () => new Response('<html><meta name="aliyun_waf_aa" content="private"></html>');
const missing = 'Unauthorized, New-Api-User header not provided';
const mismatch = 'Unauthorized, New-Api-User does not match logged in user';
const invalid = 'Unauthorized, invalid access token';

describe('New API 面板协议', () => {
  beforeEach(() => { fetchMock.mockReset(); });

  it('按站点单位解释 quota 和 used_quota', async () => {
    const adapter = new NewApiAdapter();
    fetchMock.mockResolvedValueOnce(Response.json({
      success: true,
      data: { quota: 2_000_000, used_quota: 500_000 },
    }));
    await expect(adapter.getBalance(baseUrl, 'session', 17)).resolves.toMatchObject({ balance: 4, used: 1, quota: 5, currency: 'USD' });
  });

  it('区分上游缺少余额与真实的零余额', async () => {
    const adapter = new NewApiAdapter();
    fetchMock.mockResolvedValueOnce(Response.json({ success: true, data: {} }));
    await expect(adapter.getBalance(baseUrl, 'session', 17)).rejects.toThrow('上游未返回有效余额');
    fetchMock.mockResolvedValueOnce(Response.json({ success: true, data: { quota: '0' } }));
    await expect(adapter.getBalance(baseUrl, 'session', 17)).resolves.toMatchObject({ currency: 'USD', balance: 0 });
  });

  it('查余额时保留 Bearer 个人资料中的具体错误，不被后续 Cookie 拒绝覆盖', async () => {
    fetchMock.mockResolvedValueOnce(Response.json({ success: false, error: { message: '余额读取权限不足' } }))
      .mockImplementation(async () => Response.json({ success: false, message: '未登录' }));
    await expect(new NewApiAdapter().getBalance(baseUrl, 'fixture', 17)).rejects.toThrow('余额读取权限不足');
  });

  it('New API 返回用户身份但缺少额度时仍可验证 Session', async () => {
    fetchMock.mockImplementation(async (url: string) => Response.json({
      success: true,
      data: url.endsWith('/api/user/self') ? { id: 17, username: 'alice' } : [],
    }));
    await expect(new NewApiAdapter().verifyToken(baseUrl, 'session', 17)).resolves.toMatchObject({
      tokenType: 'session', platformUserId: 17, userInfo: { username: 'alice' }, balance: null,
    });
  });

  it.each([true, false])('只尝试 JWT 里的 ID，站点确认后才能使用（通过验证 %s）', async (valid) => {
    const token = `header.${Buffer.from(JSON.stringify({ sub: '5678' })).toString('base64url')}.sig`;
    fetchMock.mockImplementation(async (url, { headers }) => {
      if (!url.endsWith('/api/user/self')) return Response.json({ success: true, data: [] });
      if (valid && headers.Authorization && headers['New-API-User'] === '5678') {
        return Response.json({ success: true, data: { id: 5678, username: 'demo' } });
      }
      return Response.json({ success: false, message: 'Unauthorized, New-Api-User does not match logged in user' }, { status: 401 });
    });
    const result = await new NewApiAdapter().verifyToken(baseUrl, token);
    expect(result).toMatchObject(valid
      ? { tokenType: 'session', platformUserId: 5678 }
      : { tokenType: 'unknown', failureReason: 'needs-user-id' });
    const attempts = fetchMock.mock.calls.filter(([url, init]) => url.endsWith('/api/user/self') && init.headers.Authorization);
    expect(attempts.map(([, init]) => init.headers['New-API-User'])).toEqual([undefined, '5678']);
    expect(fetchMock.mock.calls.every(([, init]) => [undefined, '5678'].includes(init.headers['New-API-User']))).toBe(true);
  });

  it.each([
    [17, missing, { message: mismatch }, 'invalid-user-id'],
    [17, mismatch, { message: missing }, 'invalid-user-id'],
    [17, invalid, { msg: mismatch }, 'invalid-user-id'],
    [undefined, invalid, { error: { message: mismatch } }, 'needs-user-id'],
    [undefined, missing, { message: mismatch }, 'needs-user-id'],
  ] as const)('验证和超时诊断都保留最具体的用户 ID 提示（ID %s，Bearer %s，Cookie %j）', async (id, bearer, cookie, expected) => {
    const onProfileResult = vi.fn();
    fetchMock.mockImplementation(async (url, { headers }) => {
      if (url.endsWith('/v1/models')) return Response.json({ data: [] });
      const failure = headers.Authorization ? { message: bearer }
        : headers.Cookie === 'session=fixture' ? cookie : { message: invalid };
      return Response.json({ success: false, ...failure }, { status: 401 });
    });
    const result = await new NewApiAdapter().verifyToken(baseUrl, 'fixture', id, { onProfileResult });
    expect(result).toMatchObject({ tokenType: 'unknown', failureReason: expected });
    expect(onProfileResult).toHaveBeenLastCalledWith(expected);
  });

  it('最后一次 Cookie 请求期间取消时，验证按原取消原因拒绝', async () => {
    const controller = new AbortController();
    const reason = new Error('fixture cancelled');
    fetchMock.mockImplementation(async (url, { headers }) => {
      if (url.endsWith('/api/user/self') && headers.Cookie === 'token=fixture') {
        controller.abort(reason);
        throw reason;
      }
      return Response.json({ success: false });
    });
    await expect(new NewApiAdapter().verifyToken(baseUrl, 'fixture', undefined, { signal: controller.signal }))
      .rejects.toBe(reason);
  });

  it('未保存用户 ID 的旧连接读取面板和签到时不再猜测 ID', async () => {
    fetchMock.mockImplementation(async () => Response.json({ success: false, message: 'missing New-Api-User' }, { status: 401 }));
    const adapter = new NewApiAdapter();
    for (const method of ['getUserInfo', 'getBalance', 'getModels', 'getApiTokens', 'getUserGroups', 'checkin'] as const) {
      fetchMock.mockClear();
      await adapter[method](baseUrl, 'a'.repeat(32)).catch(() => null);
      expect(fetchMock.mock.calls.length, method).toBeGreaterThan(0);
      expect(fetchMock.mock.calls.every(([, init]) => !init.headers['New-API-User']), method).toBe(true);
    }
  });

  it('保留模型列表顺序、授权头和上下文缓存范围', async () => {
    const adapter = new NewApiAdapter();
    const scope = `test:${adapter.platformName}`;
    fetchMock.mockResolvedValueOnce(Response.json({ data: [{ id: 'b' }, { id: 'a', context_length: 8192 }] }));
    await expect(adapter.getModels(baseUrl, 'key', 17, scope)).resolves.toEqual(['b', 'a']);
    expect(fetchMock.mock.lastCall?.[0]).toBe(baseUrl + '/v1/models');
    expect(fetchMock.mock.lastCall?.[1].headers).toEqual({ 'Content-Type': 'application/json', Authorization: 'Bearer key' });
    expect(getModelContextLength('a', scope)).toBe(8192);
  });

  it.each([{ models: ['panel-model'] }, { models: [] }])('/v1/models 被验证页拦截时采用面板目录 $models', async ({ models }) => {
    fetchMock.mockResolvedValueOnce(blockedPage()).mockResolvedValueOnce(Response.json({ success: true, data: models }));
    await expect(new NewApiAdapter().getModels(baseUrl, 'fixture', 17)).resolves.toEqual(models);
    expect(fetchMock.mock.calls.map(([url]) => new URL(url).pathname)).toEqual(['/v1/models', '/api/user/models']);
  });

  it.each([false, true])('面板和首个 Cookie 遇到验证页仍尝试后续 Cookie（需要更换用户 ID %s）', async (retry) => {
    const token = Buffer.from('uid=5678').toString('base64');
    fetchMock.mockImplementation(async (url, { headers }) => {
      if (url.endsWith('/v1/models')) return Response.json({ success: false });
      if (url.endsWith('/api/user/self')) return Response.json({ success: true, data: { id: 5678 } });
      if (headers.Cookie === `token=${token}` && headers['New-API-User'] === (retry ? '5678' : '17')) {
        return Response.json({ data: ['session-model'] });
      }
      return blockedPage();
    });
    await expect(new NewApiAdapter().getModels(baseUrl, token, 17)).resolves.toEqual(['session-model']);
    const attempts = fetchMock.mock.calls.filter(([url]) => url.endsWith('/api/user/models'))
      .map(([, { headers }]) => [headers.Cookie, headers['New-API-User']]);
    expect(attempts).toEqual([
      [undefined, '17'], [`session=${token}`, '17'], [`token=${token}`, '17'],
      ...(retry ? [[`session=${token}`, '5678'], [`token=${token}`, '5678']] : []),
    ]);
  });

  it('同一适配器并发读取的失败原因互不影响，所有路径失败才返回固定提示', async () => {
    const adapter = new NewApiAdapter();
    fetchMock.mockImplementation(async (url, { headers }) => {
      if (url.endsWith('/api/user/self')) return Response.json({ success: true, data: { id: 1 } });
      if (headers.Cookie === 'session=blocked') return blockedPage();
      return Response.json({ success: false, message: 'private' });
    });
    await Promise.all([
      expect(adapter.getModels(baseUrl, 'blocked', 1)).rejects.toThrow(new Error(NEW_API_ESA_BROWSER_CHALLENGE_MESSAGE)),
      expect(adapter.getModels(baseUrl, 'ordinary', 1)).rejects.toThrow(/^模型获取失败$/),
    ]);
    expect(fetchMock.mock.calls.some(([, init]) => init.headers.Cookie === 'token=blocked')).toBe(true);
  });

  it.each([
    ['s'.repeat(65), true], ['s'.repeat(64), false], ['t'.repeat(32), false], ['abc=', true],
    ['sk-' + 'k'.repeat(80), false], ['eyJhbGciOiJIUzI1NiJ9.' + 'b'.repeat(80) + '.sig', false],
  ] as const)('按凭据读取账号模型和上下文（%#）', async (token, session) => {
    const cookie = 'session=' + token;
    fetchMock.mockImplementation(async (_url, { headers }) => Response.json({
      data: headers.Cookie === cookie ? [{ id: 'member', context_length: 8192 }] : [{ id: 'public' }],
    }));
    const scope = 'test:new-api-session';
    await expect(new NewApiAdapter().getModels(baseUrl, token, 17, scope)).resolves.toEqual([session ? 'member' : 'public']);
    if (session) expect(getModelContextLength('member', scope)).toBe(8192);
    expect(fetchMock).toHaveBeenCalledOnce();
    expect(fetchMock.mock.calls[0][0]).toBe(baseUrl + '/v1/models');
    expect(fetchMock.mock.calls[0][1].headers.Cookie).toBe(session ? cookie : undefined);
    expect(fetchMock.mock.calls[0][1].headers.Authorization).toBe('Bearer ' + token);
  });

  it('创建令牌时保留显式零值、配额和限制字段', async () => {
    const adapter = new NewApiAdapter();
    fetchMock.mockResolvedValueOnce(Response.json({ success: true }));
    await expect(adapter.createApiToken(baseUrl, 'session', 17, {
      name: ' ', unlimitedQuota: false, remainQuota: 16.9, expiredTime: 0,
      allowIps: ' 127.0.0.1 ', modelLimitsEnabled: true, modelLimits: ' test ', group: ' vip ',
    })).resolves.toBe(true);
    expect(JSON.parse(fetchMock.mock.lastCall?.[1].body)).toEqual({
      name: 'metapi', unlimited_quota: false, remain_quota: 16, expired_time: 0,
      allow_ips: '127.0.0.1', model_limits_enabled: true, model_limits: 'test', group: 'vip',
    });
  });

  it.each(['断线', '异常状态', '非 JSON'])('创建令牌后遇到%s，不换用 Cookie 重发', async (failure) => {
    if (failure === '断线') fetchMock.mockRejectedValueOnce(new Error('private detail'));
    else fetchMock.mockResolvedValueOnce(failure === '异常状态'
      ? Response.json({ success: true }, { status: 503 }) : new Response('<html>unknown</html>'));
    fetchMock.mockResolvedValueOnce(Response.json({ success: true }));
    await expect(new NewApiAdapter().createApiToken(baseUrl, 'session', 17)).rejects.toMatchObject({ outcome: 'unknown' });
    expect(fetchMock).toHaveBeenCalledOnce();
  });

  it('明确拒绝鉴权后可切换凭据，保留创建回执中的完整 Key 供内部核对', async () => {
    fetchMock.mockResolvedValueOnce(Response.json({ success: false }, { status: 401 }))
      .mockResolvedValueOnce(Response.json({ success: true, data: { key: 'sk-created' } }));
    await expect(new NewApiAdapter().createApiToken(baseUrl, 'session', 17)).resolves.toEqual({ key: 'sk-created' });
    expect(fetchMock.mock.calls.map(([, init]) => init.headers.Cookie)).toEqual([undefined, 'session=session']);
  });

  it('New API 收到有效空令牌列表时直接返回', async () => {
    fetchMock.mockResolvedValueOnce(Response.json({ data: { items: [] } }));
    await expect(new NewApiAdapter().getApiTokens(baseUrl, 'session', 17)).resolves.toEqual([]);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it.each(['verifyToken', 'getApiTokens'] as const)('%s 读取令牌列表时取消，停止用其他 Cookie 核对用户 ID', async (method) => {
    const adapter = new NewApiAdapter();
    const token = Buffer.from('uid=5678').toString('base64url');
    const controller = new AbortController();
    const reason = method === 'verifyToken' ? new Error('cancelled') : new DOMException('timeout', 'TimeoutError');
    const timeout = method === 'getApiTokens' ? vi.spyOn(AbortSignal, 'timeout').mockReturnValueOnce(controller.signal) : undefined;
    try {
      fetchMock.mockImplementation(async (url, { headers }) => {
        if (!url.endsWith('/api/user/self')) return Response.json({ success: false });
        if (!headers.Cookie) return Response.json({ success: true, data: { id: 17 } });
        controller.abort(reason);
        throw reason;
      });
      const request = method === 'verifyToken'
        ? adapter.verifyToken(baseUrl, token, 17, { signal: controller.signal })
        : adapter.getApiTokens(baseUrl, token, 17);
      await expect(request).rejects.toBe(reason);
      const probes = fetchMock.mock.calls.filter(([url, init]) => url.endsWith('/api/user/self') && init.headers.Cookie);
      expect(probes).toHaveLength(1);
      expect(probes[0][1].signal).toBe(controller.signal);
    } finally {
      timeout?.mockRestore();
    }
  });

  it('保留令牌分组字段的优先级及分组接口顺序', async () => {
    const adapter = new NewApiAdapter();
    fetchMock.mockResolvedValueOnce(Response.json({
      data: { list: [null, { key: ' key ', group_name: 'group-name', token_group: 'token-group' }] },
    }));
    await expect(adapter.getApiTokens(baseUrl, 'session', 17)).resolves.toEqual([
      { key: 'key', name: 'token-2', enabled: true, availabilityInferred: true, tokenGroup: 'group-name' },
    ]);

    fetchMock.mockResolvedValueOnce(Response.json({ data: ['first', 'second'] }));
    await expect(adapter.getUserGroups(baseUrl, 'session', 17)).resolves.toEqual(['first', 'second']);
    expect(fetchMock.mock.lastCall?.[0]).toBe(baseUrl + '/api/user/self/groups');
  });
});
