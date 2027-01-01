import { fetchMock } from '../test-fixtures/undiciMock.js';
import { beforeEach, describe, expect, it, onTestFinished, vi } from 'vitest';
import { NewApiAdapter } from './platforms/newApi.js';

const adapterMock = {
  checkin: vi.fn(),
  login: vi.fn(),
};

const notifyMock = vi.fn();
const recordTokenExpiredMock = vi.fn();
const refreshBalanceMock = vi.fn();
const decryptPasswordMock = vi.fn();

const selectAllMock = vi.fn();
const selectGetMock = vi.fn();
const insertValuesMock = vi.fn();
const updateSetMock = vi.fn();

function expectCheckinLog(accountId: number, fields: Record<string, unknown>) {
  const log = insertValuesMock.mock.calls[0][0];
  expect(log).toMatchObject(fields);
  expect(JSON.parse(log.identitySnapshot)).toMatchObject({ accountId });
}

vi.mock('../db/index.js', () => {
  const sites = { id: 'id' };
  const selectChain = {
    all: () => selectAllMock(),
    get: () => selectGetMock(),
    where: () => selectChain,
    innerJoin: () => ({ where: () => ({
      all: () => selectAllMock(),
      get: () => selectAllMock()[0],
    }) }),
    from: (table: unknown) => table === sites ? { where: () => ({ get: () => selectAllMock()[0].sites }) } : selectChain,
  };

  const insertChain = {
    run: () => ({ changes: 1 }),
    values: (...args: unknown[]) => {
      insertValuesMock(...args);
      return insertChain;
    },
  };

  const updateWhereChain = {
    run: () => ({ changes: 1 }),
  };

  const updateSetChain = {
    where: () => updateWhereChain,
  };

  const database = {
    select: () => selectChain,
    insert: () => insertChain,
    update: () => ({
      set: (updates: Record<string, unknown>) => {
        updateSetMock(updates);
        return updateSetChain;
      },
    }),
    transaction: async (operation: (tx: object) => unknown) => operation(database),
  };
  return {
    runtimeDbDialect: 'sqlite',
    db: database,
    schema: {
      accounts: { identityRevision: 'identityRevision', id: 'id', siteId: 'siteId', checkinEnabled: 'checkinEnabled', status: 'status', extraConfig: 'extraConfig' },
      sites,
      checkinLogs: {},
      events: {},
    },
  };
});

vi.mock('./platforms/index.js', () => ({
  getAdapter: () => adapterMock,
}));

vi.mock('./notifyService.js', () => ({
  sendNotification: (...args: unknown[]) => notifyMock(...args),
}));

vi.mock('./alertService.js', () => ({
  recordTokenExpired: (...args: unknown[]) => recordTokenExpiredMock(...args),
}));

vi.mock('./balanceService.js', () => ({
  refreshBalance: (...args: unknown[]) => refreshBalanceMock(...args),
}));

vi.mock('./accountCredentialService.js', () => ({
  decryptAccountPassword: (...args: unknown[]) => decryptPasswordMock(...args),
}));

describe('checkinService auto relogin', () => {
  beforeEach(() => {
    fetchMock.mockReset();
    adapterMock.checkin.mockReset();
    adapterMock.login.mockReset();
    notifyMock.mockReset();
    recordTokenExpiredMock.mockReset();
    refreshBalanceMock.mockReset();
    decryptPasswordMock.mockReset();
    selectAllMock.mockReset();
    selectGetMock.mockReset().mockImplementation(() => selectAllMock()?.[0]?.accounts);
    insertValuesMock.mockReset();
    updateSetMock.mockReset();
  });

  it('retries checkin once after auto relogin when access token is missing', async () => {
    selectAllMock.mockReturnValue([
      {
        accounts: {
          id: 1,
          username: 'fixture_4001',
          accessToken: 'expired-token',
          status: 'active',
          extraConfig: JSON.stringify({
            autoRelogin: { username: 'fixture_4001', passwordCipher: 'cipher' },
          }),
        },
        sites: {
          id: 3,
          name: 'demo',
          url: 'https://new-api.example.com',
          platform: 'new-api',
        },
      },
    ]);

    adapterMock.checkin
      .mockResolvedValueOnce({ success: false, message: '无权进行此操作，未登录且未提供 access token' })
      .mockResolvedValueOnce({ success: true, message: 'checked in' });
    decryptPasswordMock.mockReturnValue('plain-password');
    adapterMock.login.mockResolvedValue({ success: true, accessToken: 'fresh-token' });

    const { checkinAccount } = await import('./checkinService.js');
    const result = await checkinAccount(1);

    expect(result.success).toBe(true);
    expect(adapterMock.login).toHaveBeenCalledTimes(1);
    expect(adapterMock.checkin).toHaveBeenCalledTimes(2);
    expect(adapterMock.checkin.mock.calls[0][1]).toBe('expired-token');
    expect(adapterMock.checkin.mock.calls[1][1]).toBe('fresh-token');
    expect(adapterMock.checkin.mock.calls[0][2]).toBe(4001);
    expect(updateSetMock).toHaveBeenCalledWith(expect.objectContaining({ accessToken: 'fresh-token' }));
  });

  function prepareNewApiRelogin() {
    selectAllMock.mockReturnValue([{
      accounts: { id: 23, username: 'demo', accessToken: 'session=expired', status: 'active', checkinEnabled: true,
        extraConfig: JSON.stringify({ platformUserId: 42, autoRelogin: { username: 'demo', passwordCipher: 'cipher' } }) },
      sites: { id: 23, name: 'demo', url: 'https://new-api.example.com', platform: 'new-api' },
    }]);
    // 提交前的联表复核应读到重登已保存的新会话，保留调用时的原始快照。
    updateSetMock.mockImplementation(({ accessToken }) => {
      if (!accessToken) return;
      const [row] = selectAllMock();
      selectAllMock.mockReturnValue([{ ...row, accounts: { ...row.accounts, accessToken } }]);
    });
    const adapter = new NewApiAdapter();
    adapterMock.checkin.mockImplementation(adapter.checkin.bind(adapter));
    decryptPasswordMock.mockReturnValue('fixture-password');
    adapterMock.login.mockResolvedValue({ success: true, accessToken: 'session=fresh' });
  }

  it('重登后上游要求手动签到，跳过回执和事件都不保留新旧会话', async () => {
    prepareNewApiRelogin();
    adapterMock.checkin
      .mockResolvedValueOnce({ success: false, message: 'access token expired', claimState: 'not_accepted' })
      .mockResolvedValueOnce({ success: false, message: 'Turnstile token required session=expired session=fresh' });
    const { checkinAccount } = await import('./checkinService.js');
    const result = await checkinAccount(23);
    expect(adapterMock.checkin).toHaveBeenCalledTimes(2);
    expect(result).toMatchObject({ status: 'skipped', message: 'Turnstile token required *** ***' });
    expect(JSON.stringify([result, insertValuesMock.mock.calls, notifyMock.mock.calls])).not.toContain('session=');
  });

  it.each([
    { legacy: true, success: true },
    { legacy: true, success: false },
    { legacy: false, success: false },
  ])('New API 提交返回 401 时仅旧站可重登一次（旧站 $legacy，最终成功 $success）', async ({ legacy, success }) => {
    prepareNewApiRelogin();
    const missing = () => Response.json({ message: 'Invalid URL' }, { status: 404 });
    const rejected = () => Response.json({
      success: false, message: legacy ? '无权进行此操作，未登录或登录已过期' : 'access token expired',
    }, { status: 401 });
    if (legacy) {
      fetchMock.mockResolvedValueOnce(missing()).mockResolvedValueOnce(missing()).mockResolvedValueOnce(rejected())
        .mockResolvedValueOnce(missing()).mockResolvedValueOnce(missing())
        .mockResolvedValueOnce(success ? Response.json({ success: true }) : rejected());
    } else {
      fetchMock.mockResolvedValueOnce(Response.json({ success: true, data: { checked_in: false } }))
        .mockResolvedValueOnce(rejected());
    }

    const { checkinAccount } = await import('./checkinService.js');
    expect((await checkinAccount(23)).success).toBe(success);
    expect(adapterMock.login).toHaveBeenCalledTimes(legacy ? 1 : 0);
    expect(adapterMock.checkin).toHaveBeenCalledTimes(legacy ? 2 : 1);
    if (legacy) expect(adapterMock.checkin).toHaveBeenLastCalledWith('https://new-api.example.com', 'session=fresh', 42, expect.any(Function));
    expect(fetchMock).toHaveBeenCalledTimes(legacy ? 6 : 2);
  });

  it.each(['denied', 'checked', 'unchecked'])('状态查询 401 后仅重登一次，重新查询再决定是否提交（%s）', async (state) => {
    prepareNewApiRelogin();
    const denied = () => Response.json({ success: false, message: 'not already checked in' }, { status: 401 });
    fetchMock.mockResolvedValueOnce(denied()).mockResolvedValueOnce(state === 'denied' ? denied()
      : Response.json({ success: true, data: { enabled: true, stats: { checked_in_today: state === 'checked' } } }));
    if (state === 'unchecked') fetchMock.mockResolvedValueOnce(Response.json({ success: true, message: '签到成功' }));

    const { checkinAccount } = await import('./checkinService.js');
    const result = await checkinAccount(23);
    const status = state === 'denied' ? 'failed' : 'success';
    expect(result).toMatchObject({ success: state !== 'denied', status });
    expect(result).not.toHaveProperty('claimState');
    expect(insertValuesMock.mock.calls[0][0].status).toBe(status);
    expect(insertValuesMock.mock.calls.every(([entry]) => !('claimState' in entry))).toBe(true);
    expect(adapterMock.login).toHaveBeenCalledOnce();
    expect(adapterMock.checkin).toHaveBeenCalledTimes(2);
    expect(fetchMock.mock.calls.map(([url, init]) => [init.method, new URL(url).pathname, init.headers.Cookie, init.headers['New-API-User']]))
      .toEqual([
        ['GET', '/api/user/checkin', 'session=expired', '42'],
        ['GET', '/api/user/checkin', 'session=fresh', '42'],
        ...(state === 'unchecked' ? [['POST', '/api/user/checkin', 'session=fresh', '42']] : []),
      ]);
    if (state === 'denied') {
      expect(updateSetMock).not.toHaveBeenCalledWith(expect.objectContaining({ lastCheckinAt: expect.any(String) }));
      expect(refreshBalanceMock).not.toHaveBeenCalled();
    }
  });

  it.each([
    [401, 'HTTP 401: unauthorized', true],
    [403, 'unauthorized', false],
    [500, '签到服务异常（HTTP 500）', false],
  ] as const)('状态已确认未签，提交返回 %i 后只上报明确的凭据过期，不重登或重发', async (code, message, expired) => {
    prepareNewApiRelogin();
    const unchecked = () => Response.json({ success: true, data: { checked_in: false } });
    fetchMock.mockResolvedValueOnce(unchecked())
      .mockResolvedValueOnce(Response.json({ success: false, message: 'unauthorized' }, { status: code }));
    if (code === 500) fetchMock.mockResolvedValueOnce(unchecked());

    const { checkinAccount } = await import('./checkinService.js');
    expect(await checkinAccount(23)).toMatchObject({ success: false, status: 'failed', message });
    expect(recordTokenExpiredMock).toHaveBeenCalledTimes(expired ? 1 : 0);
    if (expired) expect(recordTokenExpiredMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ accountId: 23, detail: message }));
    expect(adapterMock.login).not.toHaveBeenCalled();
    expect(adapterMock.checkin).toHaveBeenCalledOnce();
    expect(fetchMock.mock.calls.map(([, init]) => init.method)).toEqual(code === 500 ? ['GET', 'POST', 'GET'] : ['GET', 'POST']);
  });

  it('prefers the id reported by relogin over the guess, and never writes the guess back', async () => {
    // `alice_1999` ends in digits that are not the account id — precisely the case
    // guessPlatformUserIdFromUsername() gets wrong, since its /(\d{3,8})$/ only
    // knows how to read a trailing number.
    selectAllMock.mockReturnValue([
      {
        accounts: {
          id: 1,
          username: 'alice_1999',
          accessToken: 'expired-token',
          status: 'active',
          extraConfig: JSON.stringify({
            autoRelogin: { username: 'alice_1999', passwordCipher: 'cipher' },
          }),
        },
        sites: {
          id: 3,
          name: 'demo',
          url: 'https://new-api.example.com',
          platform: 'new-api',
        },
      },
    ]);

    adapterMock.checkin
      .mockResolvedValueOnce({ success: false, message: '无权进行此操作，未登录且未提供 access token' })
      .mockResolvedValueOnce({ success: true, message: 'checked in' });
    decryptPasswordMock.mockReturnValue('plain-password');
    adapterMock.login.mockResolvedValue({
      success: true,
      accessToken: 'fresh-token',
      platformUserId: 500123,
    });

    const { checkinAccount } = await import('./checkinService.js');
    await checkinAccount(1);

    // The first attempt has nothing better than the guess...
    expect(adapterMock.checkin.mock.calls[0][2]).toBe(1999);
    // ...but the retry must use the id the site itself reported.
    expect(adapterMock.checkin.mock.calls[1][2]).toBe(500123);

    // And no later write may put the guess back over it. Parse the whole config,
    // not just the id: a write that *replaced* extraConfig with only
    // `{ platformUserId }` would satisfy an id-only assertion while dropping the
    // autoRelogin credentials, leaving nothing to re-login with next time.
    const writtenConfigs = updateSetMock.mock.calls
      .map((call) => (call[0] as Record<string, unknown> | undefined)?.extraConfig)
      .filter((cfg): cfg is string => typeof cfg === 'string')
      .map((cfg) => JSON.parse(cfg) as {
        platformUserId?: number;
        autoRelogin?: { username?: string; passwordCipher?: string };
      });
    expect(writtenConfigs.length).toBeGreaterThan(0);
    // Credentials must survive *every* write. `toContainEqual` would only prove one
    // write got it right, while a later one could still drop them — and a single
    // drop leaves nothing to re-login with next round.
    for (const cfg of writtenConfigs) {
      expect(cfg.autoRelogin).toEqual({ username: 'alice_1999', passwordCipher: 'cipher' });
    }
    const writtenIds = writtenConfigs.map((cfg) => cfg.platformUserId);
    expect(writtenIds).toContain(500123);
    expect(writtenIds).not.toContain(1999);
  });

  it('preserves account configuration updated while auto relogin is in flight', async () => {
    const autoRelogin = { username: 'alice@example.com', passwordCipher: 'cipher' };
    let currentExtraConfig = JSON.stringify({
      autoRelogin,
      proxyUrl: 'http://old-proxy.example',
    });
    selectAllMock.mockReturnValue([
      {
        accounts: {
          id: 15,
          username: 'alice@example.com',
          accessToken: 'expired-token',
          status: 'active',
          extraConfig: currentExtraConfig,
        },
        sites: {
          id: 15,
          name: 'concurrent-settings',
          url: 'https://example.com',
          platform: 'new-api',
        },
      },
    ]);
    selectGetMock.mockImplementation(() => ({ extraConfig: currentExtraConfig }));

    adapterMock.checkin
      .mockResolvedValueOnce({ success: false, message: 'access token required' })
      .mockResolvedValueOnce({ success: true, message: 'checked in' });
    decryptPasswordMock.mockReturnValue('plain-password');
    adapterMock.login.mockImplementation(async () => {
      currentExtraConfig = JSON.stringify({
        autoRelogin,
        proxyUrl: 'http://new-proxy.example',
      });
      return {
        success: true,
        accessToken: 'fresh-token',
        platformUserId: 500123,
      };
    });

    const { checkinAccount } = await import('./checkinService.js');
    await checkinAccount(15);

    expect(selectGetMock).toHaveBeenCalled();
    const writtenConfigs = updateSetMock.mock.calls
      .map((call) => call[0]?.extraConfig)
      .filter((value): value is string => typeof value === 'string')
      .map((value) => JSON.parse(value) as Record<string, unknown>);
    expect(writtenConfigs.length).toBeGreaterThan(0);
    for (const config of writtenConfigs) {
      expect(config).toMatchObject({
        autoRelogin,
        proxyUrl: 'http://new-proxy.example',
      });
    }
    expect(writtenConfigs.some((config) => config.platformUserId === 500123)).toBe(true);
  });

  it('passes guessed platform user id when config does not include it', async () => {
    selectAllMock.mockReturnValue([
      {
        accounts: {
          id: 2,
          username: 'fixture_40002',
          accessToken: 'token',
          status: 'active',
          extraConfig: null,
        },
        sites: {
          id: 4,
          name: 'demo',
          url: 'https://new-api.example.com',
          platform: 'new-api',
        },
      },
    ]);

    adapterMock.checkin.mockResolvedValue({ success: true, message: 'checked in' });

    const { checkinAccount } = await import('./checkinService.js');
    await checkinAccount(2);

    expect(adapterMock.checkin).toHaveBeenCalledTimes(1);
    expect(adapterMock.checkin.mock.calls[0][2]).toBe(40002);
  });

  it('keeps successful checkin as success when message is 签到成功', async () => {
    selectAllMock.mockReturnValue([
      {
        accounts: {
          id: 12,
          username: 'fixture_5566',
          accessToken: 'token',
          status: 'active',
          extraConfig: null,
        },
        sites: {
          id: 12,
          name: 'demo',
          url: 'https://example.com',
          platform: 'new-api',
        },
      },
    ]);

    adapterMock.checkin.mockResolvedValue({ success: true, message: '签到成功' });

    const { checkinAccount } = await import('./checkinService.js');
    const result = await checkinAccount(12);

    expect(result.success).toBe(true);
    const firstInsertPayload = insertValuesMock.mock.calls[0]?.[0] as Record<string, unknown>;
    expect(firstInsertPayload?.status).toBe('success');
  });

  it.each([
    [{ success: true, message: '签到成功', reward: '0' }, '0'],
    [{ success: true, message: '今日奖励 0' }, undefined],
    [{ success: true, message: '签到成功' }, '2.5'],
    [{ success: true, message: '签到成功，奖励未知', claimState: 'confirmed_by_status' }, undefined],
  ])('仅直接签到成功且奖励字段和消息都没有数值时按余额涨幅推算（%#）', async (reply, expected) => {
    selectAllMock.mockReturnValue([{
      accounts: { id: 23, username: 'reward-user', accessToken: 'token', status: 'active',
        balance: 10, lastBalanceRefresh: new Date().toISOString(), extraConfig: null },
      sites: { id: 23, name: 'demo', url: 'https://new-api.example.com', platform: 'new-api' },
    }]);
    adapterMock.checkin.mockResolvedValue(reply);
    refreshBalanceMock.mockResolvedValue({ balance: 12.5 });

    const { checkinAccount } = await import('./checkinService.js');
    const result = await checkinAccount(23);
    expect(result).toMatchObject({ success: true, status: 'success' });
    expect(result).not.toHaveProperty('claimState');
    expect(refreshBalanceMock).toHaveBeenCalledOnce();
    expect(insertValuesMock.mock.calls[0][0].reward).toBe(expected);
  });

  it.each([
    [{ message: 'PoW required' }, 'skipped', 'PoW'],
    [{ message: '站点未开启签到' }, 'skipped', '站点未开启签到'],
    [{ message: 'New-Api-User 与登录用户不匹配' }, 'failed', '不匹配'],
    [{ message: 'access token expired', claimState: 'rejected' }, 'failed', 'expired'],
    [{ message: '未确认签到成功', claimState: 'unconfirmed' }, 'failed', '未确认'],
  ])('人工验证、关闭签到、身份不符和提交后的失败都不能自动重登再提交（%#）', async (reply, status, reason) => {
    selectAllMock.mockReturnValue([{
      accounts: { id: 23, username: 'demo', accessToken: 'token', status: 'active',
        extraConfig: JSON.stringify({ platformUserId: 42, autoRelogin: { username: 'demo', passwordCipher: 'cipher' } }) },
      sites: { id: 23, name: 'demo', url: 'https://new-api.example.com', platform: 'new-api' },
    }]);
    decryptPasswordMock.mockReturnValue('fixture-password');
    adapterMock.login.mockResolvedValue({ success: true, accessToken: 'replacement', platformUserId: 43 });
    adapterMock.checkin.mockResolvedValue({ success: false, ...reply });
    const { checkinAccount } = await import('./checkinService.js');
    const result = await checkinAccount(23);
    expect(result).toMatchObject({ status });
    expect(result).not.toHaveProperty('claimState');
    expect(insertValuesMock.mock.calls[0][0].message).toContain(reason);
    expect(adapterMock.checkin).toHaveBeenCalledOnce();
    expect(adapterMock.login).not.toHaveBeenCalled();
    expect(refreshBalanceMock).not.toHaveBeenCalled();
    if (status === 'skipped') expect(notifyMock).not.toHaveBeenCalled();
    if (reason !== 'expired') expect(recordTokenExpiredMock).not.toHaveBeenCalled();
  });

  it('preserves an explicit checkin reward', async () => {
    selectAllMock.mockReturnValue([
      {
        accounts: { id: 23, username: 'reward-user', accessToken: 'token', status: 'active', balance: 10, extraConfig: null },
        sites: { id: 23, name: 'demo', url: 'https://example.com', platform: 'new-api' },
      },
    ]);
    adapterMock.checkin.mockResolvedValue({ success: true, message: 'checkin success', reward: '3.5' });

    const { checkinAccount } = await import('./checkinService.js');
    await checkinAccount(23);

    expectCheckinLog(23, { status: 'success', reward: '3.5' });
  });

  it.each([
    [0, undefined, 2.5],
    [5 * 60_000, undefined, 2.5],
    [5 * 60_000 + 1, undefined, undefined],
    [-1, undefined, undefined],
    [0, 'identity_changed', undefined],
    [0, 'site_disabled', undefined],
    [0, 'proxy_only', undefined],
  ] as const)('签到仅在基准余额新鲜且本次刷新未跳过时推算奖励（间隔 %i ms，跳过原因 %s）', async (ageMs, skipReason, expectedReward) => {
    vi.useFakeTimers({ toFake: ['Date'], now: new Date('2026-01-01T12:00:00Z') });
    onTestFinished(() => { vi.useRealTimers(); });
    const lastBalanceRefresh = new Date(Date.now() - ageMs).toISOString();
    selectAllMock.mockReturnValue([
      {
        accounts: {
          id: 13,
          username: 'fixture_7788',
          accessToken: 'token',
          status: 'active',
          balance: 10,
          lastBalanceRefresh,
          extraConfig: null,
        },
        sites: {
          id: 13,
          name: 'demo',
          url: 'https://example.com',
          platform: 'new-api',
        },
      },
    ]);

    adapterMock.checkin.mockResolvedValue({ success: true, message: 'checkin success' });
    refreshBalanceMock.mockResolvedValue({
      balance: 12.5, used: 0, quota: 12.5, ...(skipReason && { skipped: true, reason: skipReason }),
    });

    const { checkinAccount } = await import('./checkinService.js');
    await checkinAccount(13);

    expect(refreshBalanceMock).toHaveBeenCalledOnce();
    const firstInsertPayload = insertValuesMock.mock.calls[0]?.[0] as Record<string, unknown>;
    expect(firstInsertPayload?.reward).toBe(expectedReward === undefined ? undefined : String(expectedReward));
  });

  it('treats already checked in responses as successful checkins', async () => {
    selectAllMock.mockReturnValue([
      {
        accounts: {
          id: 9,
          username: 'fixture_9999',
          accessToken: 'token',
          status: 'active',
          extraConfig: null,
        },
        sites: {
          id: 9,
          name: 'demo',
          url: 'https://example.com',
          platform: 'new-api',
        },
      },
    ]);

    adapterMock.checkin.mockResolvedValue({ success: false, message: '今天已经签到过啦' });

    const { checkinAccount } = await import('./checkinService.js');
    const result = await checkinAccount(9);

    expect(result).toMatchObject({ success: true, status: 'success' });
    const firstInsertPayload = insertValuesMock.mock.calls[0]?.[0] as Record<string, unknown>;
    expect(firstInsertPayload?.status).toBe('success');
    expect(notifyMock).not.toHaveBeenCalled();
  });

  it('advances lastCheckinAt for already checked in responses in cron mode', async () => {
    selectAllMock.mockReturnValue([
      {
        accounts: {
          id: 19,
          username: 'cron-user',
          accessToken: 'token',
          status: 'active',
          extraConfig: null,
        },
        sites: {
          id: 19,
          name: 'demo',
          url: 'https://example.com',
          platform: 'new-api',
        },
      },
    ]);
    adapterMock.checkin.mockResolvedValue({ success: false, message: 'already checked in' });

    const { checkinAccount } = await import('./checkinService.js');
    await checkinAccount(19, { scheduleMode: 'cron' });

    expect(updateSetMock).toHaveBeenCalledWith(expect.objectContaining({ lastCheckinAt: expect.any(String) }));
  });

  it('does not advance lastCheckinAt for already checked in responses in interval mode', async () => {
    selectAllMock.mockReturnValue([
      {
        accounts: {
          id: 16,
          username: 'interval-user',
          accessToken: 'token',
          status: 'active',
          extraConfig: null,
        },
        sites: {
          id: 16,
          name: 'demo',
          url: 'https://example.com',
          platform: 'new-api',
        },
      },
    ]);

    adapterMock.checkin.mockResolvedValue({ success: false, message: '今天已经签到过啦' });

    const { checkinAccount } = await import('./checkinService.js');
    const result = await checkinAccount(16, { scheduleMode: 'interval' });

    expect(result).toMatchObject({ success: true, status: 'success' });
    expect(updateSetMock).not.toHaveBeenCalledWith(expect.objectContaining({ lastCheckinAt: expect.any(String) }));
  });

  it('advances lastCheckinAt when interval mode gets a direct success', async () => {
    selectAllMock.mockReturnValue([
      {
        accounts: {
          id: 17,
          username: 'interval-success',
          accessToken: 'token',
          status: 'active',
          extraConfig: null,
        },
        sites: {
          id: 17,
          name: 'demo',
          url: 'https://example.com',
          platform: 'new-api',
        },
      },
    ]);

    adapterMock.checkin.mockResolvedValue({ success: true, message: '签到成功' });

    const { checkinAccount } = await import('./checkinService.js');
    const result = await checkinAccount(17, { scheduleMode: 'interval' });

    expect(result.success).toBe(true);
    expect(updateSetMock).toHaveBeenCalledWith(expect.objectContaining({ lastCheckinAt: expect.any(String) }));
  });

  it('签到成功的消息提到不支持补签时，仍按成功处理', async () => {
    selectAllMock.mockReturnValue([{
      accounts: { id: 31, username: 'alice', accessToken: 'token', status: 'active', extraConfig: null },
      sites: { id: 31, name: 'demo', url: 'https://example.com', platform: 'new-api' },
    }]);
    adapterMock.checkin.mockResolvedValue({ success: true, message: '签到成功，本站不支持签到补签' });

    const { checkinAccount } = await import('./checkinService.js');
    expect(await checkinAccount(31, { scheduleMode: 'interval' })).toMatchObject({ status: 'success' });
    expect(updateSetMock).toHaveBeenCalledWith(expect.objectContaining({ lastCheckinAt: expect.any(String) }));
  });

  it('失败消息同时提到不支持签到和令牌过期时，提醒凭据失效', async () => {
    selectAllMock.mockReturnValue([{
      accounts: { id: 32, username: 'alice', accessToken: 'token', status: 'active', extraConfig: null },
      sites: { id: 32, name: 'demo', url: 'https://example.com', platform: 'new-api' },
    }]);
    adapterMock.checkin.mockResolvedValue({ success: false, message: '不支持签到：令牌已过期' });

    const { checkinAccount } = await import('./checkinService.js');
    expect(await checkinAccount(32)).toMatchObject({ status: 'failed' });
    expect(recordTokenExpiredMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ accountId: 32 }));
  });

  it.each(['Cloudflare challenge：不支持签到', 'error 1033：不支持签到'])('“%s”算签到失败，不因为提到不支持签到就跳过', async (message) => {
    selectAllMock.mockReturnValue([{
      accounts: { id: 34, username: 'alice', accessToken: 'token', status: 'active', extraConfig: null },
      sites: { id: 34, name: 'demo', url: 'https://example.com', platform: 'new-api' },
    }]);
    adapterMock.checkin.mockResolvedValue({ success: false, message });

    const { checkinAccount } = await import('./checkinService.js');
    expect(await checkinAccount(34)).toMatchObject({ status: 'failed' });
  });

  it.each([
    [{ success: false, message: 'Sub2API 不支持签到' }, false],
    [{ success: false, message: 'Turnstile token 为空' }, false],
    [{ success: true, message: '签到成功' }, true],
    [{ success: false, message: '今日已签到' }, true],
  ])('过期的连接签到得到 %o 时，是否恢复为可用：%s', async (reply, recovered) => {
    selectAllMock.mockReturnValue([{
      accounts: { id: 33, username: 'alice', accessToken: 'token', status: 'expired', extraConfig: null },
      sites: { id: 33, name: 'demo', url: 'https://example.com', platform: 'new-api' },
    }]);
    selectGetMock.mockReturnValue({ status: 'expired', extraConfig: null });
    adapterMock.checkin.mockResolvedValue(reply);

    const { checkinAccount } = await import('./checkinService.js');
    await checkinAccount(33);
    const restored = updateSetMock.mock.calls.some(([value]) => (value as { status?: string }).status === 'active');
    expect(restored).toBe(recovered);
  });

  it('treats unsupported checkin endpoint responses as skipped', async () => {
    selectAllMock.mockReturnValue([
      {
        accounts: {
          id: 10,
          username: 'fixture_131936',
          accessToken: 'token',
          status: 'active',
          extraConfig: null,
        },
        sites: {
          id: 10,
          name: 'panel',
          url: 'https://new-api.example.com',
          platform: 'new-api',
        },
      },
    ]);

    adapterMock.checkin.mockResolvedValue({
      success: false,
      message: 'HTTP 404: {"error":{"message":"Invalid URL (POST /api/user/checkin)"}}',
    });

    const { checkinAccount } = await import('./checkinService.js');
    const result = await checkinAccount(10);

    expect(result).toMatchObject({ success: true, status: 'skipped' });
    const firstInsertPayload = insertValuesMock.mock.calls[0]?.[0] as Record<string, unknown>;
    expect(firstInsertPayload?.status).toBe('skipped');
    expect(refreshBalanceMock).not.toHaveBeenCalled();
    expect(notifyMock).not.toHaveBeenCalled();
  });

  it('only records runtime health when unsupported checkin leaves account state unchanged', async () => {
    selectAllMock.mockReturnValue([
      {
        accounts: {
          id: 18,
          username: 'plain-user',
          accessToken: 'token',
          status: 'active',
          extraConfig: null,
        },
        sites: {
          id: 18,
          name: 'panel',
          url: 'https://panel.example.test',
          platform: 'new-api',
        },
      },
    ]);

    adapterMock.checkin.mockResolvedValue({
      success: false,
      message: 'checkin endpoint not found',
    });

    const { checkinAccount } = await import('./checkinService.js');
    const result = await checkinAccount(18);

    expect(result).toMatchObject({ success: true, status: 'skipped' });
    expect(updateSetMock).toHaveBeenCalledOnce();
    expect(updateSetMock).toHaveBeenCalledWith({
      extraConfig: expect.stringContaining('站点不支持签到接口'),
      updatedAt: expect.any(String),
    });
    const firstInsertPayload = insertValuesMock.mock.calls[0]?.[0] as Record<string, unknown>;
    expect(firstInsertPayload?.status).toBe('skipped');
  });

  it('treats sub2api checkin unsupported message as skipped', async () => {
    selectAllMock.mockReturnValue([
      {
        accounts: {
          id: 15,
          username: 'sub2_user',
          accessToken: 'token',
          status: 'active',
          extraConfig: null,
        },
        sites: {
          id: 15,
          name: 'sub2',
          url: 'https://sub2.example.com',
          platform: 'sub2api',
        },
      },
    ]);

    adapterMock.checkin.mockResolvedValue({
      success: false,
      message: 'Check-in is not supported by Sub2API',
    });

    const { checkinAccount } = await import('./checkinService.js');
    const result = await checkinAccount(15);

    expect(result).toMatchObject({ success: true, status: 'skipped' });
    const firstInsertPayload = insertValuesMock.mock.calls[0]?.[0] as Record<string, unknown>;
    expect(firstInsertPayload?.status).toBe('skipped');
    expect(refreshBalanceMock).not.toHaveBeenCalled();
    expect(notifyMock).not.toHaveBeenCalled();
  });

  it('records Cloudflare challenge as a failure with warning and error notifications', async () => {
    selectAllMock.mockReturnValue([
      {
        accounts: { id: 20, username: 'cloudflare-user', accessToken: 'token', status: 'active', extraConfig: null },
        sites: { id: 20, name: 'demo', url: 'https://example.com', platform: 'new-api' },
      },
    ]);
    adapterMock.checkin.mockResolvedValue({ success: false, message: 'Cloudflare challenge detected (HTTP 403)' });

    const { checkinAccount } = await import('./checkinService.js');
    const result = await checkinAccount(20);

    expect(result).toMatchObject({ status: 'failed' });
    expectCheckinLog(20, { status: 'failed' });
    expect(notifyMock).toHaveBeenCalledWith('触发 Cloudflare 验证', expect.any(String), 'warning');
    expect(notifyMock).toHaveBeenCalledWith('签到失败', expect.any(String), 'error');
  });

  it('reports token-expired checkin failures and sends an error notification', async () => {
    selectAllMock.mockReturnValue([
      {
        accounts: { id: 21, username: 'expired-user', accessToken: 'token', status: 'active', extraConfig: null },
        sites: { id: 21, name: 'demo', url: 'https://example.com', platform: 'new-api' },
      },
    ]);
    adapterMock.checkin.mockResolvedValue({ success: false, message: 'token expired' });

    const { checkinAccount } = await import('./checkinService.js');
    const result = await checkinAccount(21);

    expect(result).toMatchObject({ status: 'failed' });
    expect(recordTokenExpiredMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ accountId: 21 }));
    expect(notifyMock).toHaveBeenCalledWith('签到失败', expect.any(String), 'error');
  });

  it('records a generic checkin failure and sends an error notification', async () => {
    selectAllMock.mockReturnValue([
      {
        accounts: { id: 22, username: 'failed-user', accessToken: 'token', status: 'active', extraConfig: null },
        sites: { id: 22, name: 'demo', url: 'https://example.com', platform: 'new-api' },
      },
    ]);
    adapterMock.checkin.mockResolvedValue({ success: false, message: 'temporary upstream failure' });

    const { checkinAccount } = await import('./checkinService.js');
    const result = await checkinAccount(22);

    expect(result).toMatchObject({ status: 'failed' });
    expect(notifyMock).toHaveBeenCalledWith('签到失败', expect.any(String), 'error');
  });

  it('records a disabled site as skipped without checking in', async () => {
    selectAllMock.mockReturnValue([
      {
        accounts: { id: 25, username: 'disabled-user', accessToken: 'token', status: 'active', extraConfig: null },
        sites: { id: 25, name: 'demo', url: 'https://example.com', platform: 'new-api', status: 'disabled' },
      },
    ]);

    const { checkinAccount } = await import('./checkinService.js');
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(new Date('2026-01-01T12:00:00Z'));
    selectGetMock.mockImplementation(() => {
      vi.setSystemTime(new Date('2026-01-01T12:00:01Z'));
      return { extraConfig: null };
    });
    try {
      const result = await checkinAccount(25);
      expect(result).toEqual({ success: true, status: 'skipped', skipped: true, reason: 'site_disabled', message: '站点已禁用' });
    } finally {
      vi.useRealTimers();
    }

    expect(insertValuesMock).toHaveBeenCalledWith(expect.objectContaining({
      status: 'skipped', message: '站点已禁用', createdAt: '2026-01-01 12:00:00',
    }));
    expect(insertValuesMock).toHaveBeenCalledWith(expect.objectContaining({
      title: '跳过签到', level: 'info', createdAt: '2026-01-01 12:00:00',
    }));
    expect(updateSetMock).toHaveBeenCalledWith(expect.objectContaining({
      extraConfig: expect.stringContaining('"state":"disabled"'),
    }));
    expect(adapterMock.checkin).not.toHaveBeenCalled();
    expect(refreshBalanceMock).not.toHaveBeenCalled();
    expect(updateSetMock).not.toHaveBeenCalledWith(expect.objectContaining({ lastCheckinAt: expect.any(String) }));
    expect(notifyMock).not.toHaveBeenCalled();
  });

  it('preserves skip reasons and balance refresh when legacy reply signals overlap', async () => {
    const message = 'Check-in is not supported: already checked in; Turnstile token required';
    selectAllMock.mockReturnValue([
      {
        accounts: { id: 24, username: 'legacy-user', accessToken: 'fixture-24', status: 'active', extraConfig: null },
        sites: { id: 24, name: 'demo', url: 'https://example.com', platform: 'new-api' },
      },
    ]);
    adapterMock.checkin.mockResolvedValue({ success: false, message });

    const { checkinAccount } = await import('./checkinService.js');
    selectGetMock.mockReturnValue({ extraConfig: null });
    const result = await checkinAccount(24, { scheduleMode: 'cron' });

    expect(result).toEqual({ success: true, status: 'skipped', skipped: true, message });
    expect(insertValuesMock).toHaveBeenCalledWith(expect.objectContaining({
      status: 'skipped',
      message: '今日已签到',
    }));
    expect(updateSetMock).toHaveBeenCalledWith(expect.objectContaining({
      extraConfig: expect.stringContaining('"reason":"站点不支持签到接口"'),
    }));
    expect(refreshBalanceMock).toHaveBeenCalledWith(24, undefined, selectAllMock()[0].sites);
    expect(updateSetMock).toHaveBeenCalledWith(expect.objectContaining({ lastCheckinAt: expect.any(String) }));
    expect(notifyMock).not.toHaveBeenCalled();
  });

  it('preserves legacy balance and timing updates on a successful reply that mentions Turnstile', async () => {
    const message = 'Turnstile token required';
    selectAllMock.mockReturnValue([
      {
        accounts: { id: 26, username: 'legacy-user', accessToken: 'fixture-26', status: 'active', balance: 10, lastBalanceRefresh: new Date().toISOString(), extraConfig: null },
        sites: { id: 26, name: 'demo', url: 'https://example.com', platform: 'new-api' },
      },
    ]);
    adapterMock.checkin.mockResolvedValue({ success: true, message });
    refreshBalanceMock.mockResolvedValue({ balance: 12.5, used: 0, quota: 12.5 });

    const { checkinAccount } = await import('./checkinService.js');
    const result = await checkinAccount(26, { scheduleMode: 'interval' });

    expect(result).toEqual({ success: true, status: 'skipped', skipped: true, message });
    expectCheckinLog(26, { status: 'skipped', reward: '2.5' });
    expect(updateSetMock).toHaveBeenCalledWith(expect.objectContaining({ lastCheckinAt: expect.any(String) }));
    expect(notifyMock).not.toHaveBeenCalled();
  });

  it('preserves the legacy error for a non-string upstream message', async () => {
    selectAllMock.mockReturnValue([
      {
        accounts: { id: 27, username: 'legacy-user', accessToken: 'token', status: 'active', extraConfig: null },
        sites: { id: 27, name: 'demo', url: 'https://example.com', platform: 'new-api' },
      },
    ]);
    adapterMock.checkin.mockResolvedValue({ success: true, message: { detail: 'not text' } });

    const { checkinAccount } = await import('./checkinService.js');
    await expect(checkinAccount(27)).rejects.toThrow('message.toLowerCase is not a function');
    expect(insertValuesMock).not.toHaveBeenCalled();
  });

  it('treats turnstile-required responses as skipped', async () => {
    selectAllMock.mockReturnValue([
      {
        accounts: {
          id: 14,
          username: 'fixture_10277',
          accessToken: 'token',
          status: 'active',
          extraConfig: null,
        },
        sites: {
          id: 14,
          name: 'demo',
          url: 'https://new-api.example.com',
          platform: 'new-api',
        },
      },
    ]);

    adapterMock.checkin.mockResolvedValue({
      success: false,
      message: 'Turnstile token 为空',
    });

    const { checkinAccount } = await import('./checkinService.js');
    selectGetMock.mockReturnValue({ extraConfig: null });
    const result = await checkinAccount(14);

    expect(result).toMatchObject({ success: true, status: 'skipped' });
    expectCheckinLog(14, { status: 'skipped', message: '站点开启了 Turnstile 校验，需要人工签到' });
    expect(refreshBalanceMock).not.toHaveBeenCalled();
    expect(notifyMock).not.toHaveBeenCalled();
    expect(updateSetMock).toHaveBeenCalledWith(expect.objectContaining({
      extraConfig: expect.stringContaining('"state":"degraded"'),
    }));
  });
});
