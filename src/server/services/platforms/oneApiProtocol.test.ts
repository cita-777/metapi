import { fetchMock } from '../../test-fixtures/undiciMock.js';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { NewApiAdapter } from './newApi.js';
import { DoneHubAdapter } from './doneHub.js';
import { OneApiAdapter } from './oneApi.js';
import { VeloeraAdapter } from './veloera.js';
import type { PlatformAdapter } from './base.js';
import { getModelContextLength } from '../modelContextLengthCache.js';

vi.mock('../siteProxy.js', () => ({
  withSiteProxyRequestInit: (_url: string, init: RequestInit) => init,
}));

const baseUrl = 'https://site.example';

describe('One API 系列适配器的协议差异', () => {
  beforeEach(() => { fetchMock.mockReset(); });

  it.each([
    [new OneApiAdapter(), 3, 1, 4],
    [new VeloeraAdapter(), 1.5, 0.5, 2],
    [new NewApiAdapter(), 4, 1, 5],
    [new DoneHubAdapter(), 4, 1, 5],
  ] as const)('$0.platformName 按平台解释 quota 和 used_quota', async (adapter: PlatformAdapter, balance, used, quota) => {
    fetchMock.mockResolvedValueOnce(Response.json({
      success: true,
      data: { quota: 2_000_000, used_quota: 500_000 },
    }));
    await expect(adapter.getBalance(baseUrl, 'session', 17)).resolves.toMatchObject({ balance, used, quota, currency: 'USD' });
  });

  it('区分上游缺少余额与真实的零余额', async () => {
    const adapter = new OneApiAdapter();
    fetchMock.mockResolvedValueOnce(Response.json({ success: true, data: {} }));
    await expect(adapter.getBalance(baseUrl, 'session')).rejects.toThrow('上游未返回有效余额');
    fetchMock.mockResolvedValueOnce(Response.json({ success: true, data: { quota: '0' } }));
    await expect(adapter.getBalance(baseUrl, 'session')).resolves.toMatchObject({ currency: 'USD', balance: 0 });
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

  it.each([new OneApiAdapter(), new VeloeraAdapter()])('$platformName 保留模型列表顺序、授权头和上下文缓存范围', async (adapter) => {
    const scope = `test:${adapter.platformName}`;
    fetchMock.mockResolvedValueOnce(Response.json({ data: [{ id: 'b' }, { id: 'a', context_length: 8192 }] }));
    await expect(adapter.getModels(baseUrl, 'key', 17, scope)).resolves.toEqual(['b', 'a']);
    expect(fetchMock.mock.lastCall?.[0]).toBe(baseUrl + '/v1/models');
    expect(fetchMock.mock.lastCall?.[1].headers).toEqual({ 'Content-Type': 'application/json', Authorization: 'Bearer key' });
    expect(getModelContextLength('a', scope)).toBe(8192);
  });

  it.each([new OneApiAdapter(), new NewApiAdapter()])('$platformName 创建令牌时保留显式零值、配额和限制字段', async (adapter) => {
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

  it('New API 收到有效空令牌列表时直接返回', async () => {
    fetchMock.mockResolvedValueOnce(Response.json({ data: { items: [] } }));
    await expect(new NewApiAdapter().getApiTokens(baseUrl, 'session', 17)).resolves.toEqual([]);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it.each([
    [new OneApiAdapter(), 'token-group', ['0', '1'], '/api/user_group_map'],
    [new NewApiAdapter(), 'group-name', ['first', 'second'], '/api/user/self/groups'],
  ] as const)('$0.platformName 保留令牌分组字段的优先级及分组接口顺序', async (adapter: PlatformAdapter, tokenGroup, groups, firstPath) => {
    fetchMock.mockResolvedValueOnce(Response.json({
      data: { list: [null, { key: ' key ', group_name: 'group-name', token_group: 'token-group' }] },
    }));
    await expect(adapter.getApiTokens(baseUrl, 'session', 17)).resolves.toEqual([
      { key: 'key', name: 'token-2', enabled: true, tokenGroup },
    ]);

    fetchMock.mockResolvedValueOnce(Response.json({ data: ['first', 'second'] }));
    await expect(adapter.getUserGroups(baseUrl, 'session', 17)).resolves.toEqual(groups);
    expect(fetchMock.mock.lastCall?.[0]).toBe(baseUrl + firstPath);
  });

  it('Veloera 签到发送自己的用户头，令牌管理保持禁用', async () => {
    const adapter: PlatformAdapter = new VeloeraAdapter();
    fetchMock.mockResolvedValueOnce(Response.json({ success: true, data: { reward: 5 } }));
    await expect(adapter.checkin(baseUrl, 'session', 17)).resolves.toEqual({
      success: true, message: 'Check-in successful', reward: '5',
    });
    expect(fetchMock.mock.lastCall?.[1].headers).toEqual({
      'Content-Type': 'application/json', Authorization: 'Bearer session',
      'Veloera-User': '17', 'New-API-User': '17', 'User-id': '17',
    });
    await expect(adapter.getApiTokens(baseUrl, 'session')).resolves.toEqual([]);
    await expect(adapter.createApiToken(baseUrl, 'session')).resolves.toBe(false);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
});
