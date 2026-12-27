import { fetchMock } from '../test-fixtures/undiciMock.js';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const adapterMock = {
  getBalance: vi.fn(),
  login: vi.fn(),
};

const selectAllMock = vi.fn();
const selectGetMock = vi.fn();
const updateSetMock = vi.fn();
const insertValuesMock = vi.fn();
const recordTokenExpiredMock = vi.fn();
const sendNotificationMock = vi.fn();
const decryptPasswordMock = vi.fn();
const setAccountRuntimeHealthMock = vi.fn();
const extractRuntimeHealthMock = vi.fn();

vi.mock('../db/index.js', () => {
  const sites = { id: 'id' };
  const currentSite = () => selectAllMock()[0].sites;
  const selectChain = {
    all: () => selectAllMock(),
    get: () => ({ siteId: currentSite().id, ...selectGetMock() }),
    where: () => selectChain,
    innerJoin: () => selectChain,
    from: (table: unknown) => table === sites ? { where: () => ({ get: currentSite }) } : selectChain,
  };

  const updateWhereChain = {
    run: () => ({ changes: 1 }),
  };

  const updateSetChain = {
    where: () => updateWhereChain,
  };

  const insertChain = {
    run: () => ({}),
    values: (...args: unknown[]) => {
      insertValuesMock(...args);
      return insertChain;
    },
  };

  const database = {
      select: () => selectChain,
      update: () => ({
        set: (updates: Record<string, unknown>) => {
          updateSetMock(updates);
          return updateSetChain;
        },
      }),
      insert: () => insertChain,

    transaction: async (operation: (tx: object) => unknown) => operation(database),
  };
  return {
    runtimeDbDialect: 'sqlite',
    db: database,
    schema: {
      accounts: { id: 'id', siteId: 'siteId', status: 'status', extraConfig: 'extraConfig' },
      sites,
      events: {},
    },
  };
});

vi.mock('./platforms/index.js', () => ({
  getAdapter: () => adapterMock,
}));

vi.mock('./alertService.js', () => ({
  recordTokenExpired: (...args: unknown[]) => recordTokenExpiredMock(...args),
}));

vi.mock('./notifyService.js', () => ({
  sendNotification: (...args: unknown[]) => sendNotificationMock(...args),
}));

vi.mock('./accountCredentialService.js', () => ({
  decryptAccountPassword: (...args: unknown[]) => decryptPasswordMock(...args),
}));

vi.mock('./accountHealthService.js', () => ({
  setAccountRuntimeHealth: (...args: unknown[]) => setAccountRuntimeHealthMock(...args),
  extractRuntimeHealth: (...args: unknown[]) => extractRuntimeHealthMock(...args),
}));

describe('balanceService auto relogin', () => {
  beforeEach(() => {
    adapterMock.getBalance.mockReset();
    adapterMock.login.mockReset();
    selectAllMock.mockReset();
    selectGetMock.mockReset();
    selectGetMock.mockImplementation(() => selectAllMock()?.[0]?.accounts);
    updateSetMock.mockReset();
    insertValuesMock.mockReset();
    recordTokenExpiredMock.mockReset();
    sendNotificationMock.mockReset();
    decryptPasswordMock.mockReset();
    setAccountRuntimeHealthMock.mockReset();
    extractRuntimeHealthMock.mockReset();
    fetchMock.mockReset();

    extractRuntimeHealthMock.mockReturnValue(null);
    fetchMock.mockResolvedValue({
      ok: false,
      json: async () => ({}),
    });
  });

  it('retries balance fetch once after successful auto relogin', async () => {
    selectAllMock.mockReturnValue([
      {
        accounts: {
          id: 1,
          username: 'fixture_40002',
          accessToken: 'stale-token',
          status: 'active',
          extraConfig: JSON.stringify({
            platformUserId: 40002,
            autoRelogin: { username: 'fixture_40002', passwordCipher: 'cipher' },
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

    adapterMock.getBalance
      .mockRejectedValueOnce(new Error('HTTP 401: access token required'))
      .mockResolvedValueOnce({ balance: 12, used: 1, quota: 13 });
    decryptPasswordMock.mockReturnValue('plain-password');
    adapterMock.login.mockResolvedValue({ success: true, accessToken: 'fresh-token' });

    const { refreshBalance } = await import('./balanceService.js');
    const result = await refreshBalance(1);

    expect(result).toEqual({ balance: 12, used: 1, quota: 13 });
    expect(adapterMock.login).toHaveBeenCalledTimes(1);
    expect(adapterMock.getBalance).toHaveBeenCalledTimes(2);
    expect(adapterMock.getBalance.mock.calls[0][1]).toBe('stale-token');
    expect(adapterMock.getBalance.mock.calls[1][1]).toBe('fresh-token');
    expect(updateSetMock.mock.calls.some((call) => call[0]?.accessToken === 'fresh-token')).toBe(true);
    expect(recordTokenExpiredMock).not.toHaveBeenCalled();
  });

  it('does not replay the relogin config snapshot after the balance retry', async () => {
    const autoRelogin = { username: 'alice@example.com', passwordCipher: 'cipher' };
    let currentExtraConfig = JSON.stringify({
      autoRelogin,
      proxyUrl: 'http://old-proxy.example',
    });
    selectAllMock.mockReturnValue([
      {
        accounts: {
          id: 14,
          username: 'alice@example.com',
          accessToken: 'stale-token',
          status: 'active',
          extraConfig: currentExtraConfig,
        },
        sites: {
          id: 14,
          name: 'concurrent-settings',
          url: 'https://example.com',
          platform: 'new-api',
        },
      },
    ]);
    selectGetMock.mockImplementation(() => ({ extraConfig: currentExtraConfig }));

    adapterMock.getBalance
      .mockRejectedValueOnce(new Error('HTTP 401: access token required'))
      .mockImplementationOnce(async () => {
        currentExtraConfig = JSON.stringify({
          autoRelogin,
          platformUserId: 500123,
          proxyUrl: 'http://changed-during-retry.example',
        });
        return { balance: 12, used: 1, quota: 13 };
      });
    decryptPasswordMock.mockReturnValue('plain-password');
    adapterMock.login.mockImplementation(async () => {
      currentExtraConfig = JSON.stringify({
        autoRelogin,
        proxyUrl: 'http://changed-during-login.example',
      });
      return {
        success: true,
        accessToken: 'fresh-token',
        platformUserId: 500123,
      };
    });

    const { refreshBalance } = await import('./balanceService.js');
    await refreshBalance(14);

    expect(selectGetMock).toHaveBeenCalledTimes(2);
    const reloginWrite = updateSetMock.mock.calls
      .map((call) => call[0] as Record<string, unknown>)
      .find((payload) => typeof payload.extraConfig === 'string' && !('balance' in payload));
    expect(JSON.parse(String(reloginWrite?.extraConfig))).toMatchObject({
      autoRelogin,
      platformUserId: 500123,
      proxyUrl: 'http://changed-during-login.example',
    });

    const finalBalanceWrite = updateSetMock.mock.calls
      .map((call) => call[0] as Record<string, unknown>)
      .find((payload) => payload.balance === 12);
    expect(JSON.parse(String(finalBalanceWrite?.extraConfig))).toMatchObject({ platformUserId: 500123, proxyUrl: 'http://changed-during-retry.example' });
  });

  it('merges final balance metadata into configuration changed during the retry', async () => {
    const autoRelogin = { username: 'alice@example.com', passwordCipher: 'cipher' };
    let currentExtraConfig = JSON.stringify({
      autoRelogin,
      proxyUrl: 'http://old-proxy.example',
    });
    selectAllMock.mockReturnValue([
      {
        accounts: {
          id: 16,
          username: 'alice@example.com',
          accessToken: 'stale-token',
          status: 'active',
          extraConfig: currentExtraConfig,
        },
        sites: {
          id: 16,
          name: 'concurrent-settings-with-income',
          url: 'https://example.com',
          platform: 'new-api',
        },
      },
    ]);
    selectGetMock.mockImplementation(() => ({ extraConfig: currentExtraConfig }));

    adapterMock.getBalance
      .mockRejectedValueOnce(new Error('HTTP 401: access token required'))
      .mockImplementationOnce(async () => {
        currentExtraConfig = JSON.stringify({
          autoRelogin,
          platformUserId: 500123,
          proxyUrl: 'http://changed-during-retry.example',
        });
        return { balance: 12, used: 1, quota: 13, todayIncome: 2.5 };
      });
    decryptPasswordMock.mockReturnValue('plain-password');
    adapterMock.login.mockImplementation(async () => {
      currentExtraConfig = JSON.stringify({
        autoRelogin,
        proxyUrl: 'http://changed-during-login.example',
      });
      return {
        success: true,
        accessToken: 'fresh-token',
        platformUserId: 500123,
      };
    });

    const { refreshBalance } = await import('./balanceService.js');
    await refreshBalance(16);

    expect(selectGetMock).toHaveBeenCalledTimes(2);
    const finalBalanceWrite = updateSetMock.mock.calls
      .map((call) => call[0] as Record<string, unknown>)
      .find((payload) => payload.balance === 12);
    const finalExtraConfig = JSON.parse(String(finalBalanceWrite?.extraConfig));
    expect(finalExtraConfig).toMatchObject({
      autoRelogin,
      platformUserId: 500123,
      proxyUrl: 'http://changed-during-retry.example',
    });
    expect(finalExtraConfig.todayIncomeSnapshot?.latest).toBe(2.5);
  });

  it('reports token expired when relogin is unavailable', async () => {
    selectAllMock.mockReturnValue([
      {
        accounts: {
          id: 2,
          username: 'fixture_4001',
          accessToken: 'stale-token',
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

    adapterMock.getBalance.mockRejectedValueOnce(new Error('HTTP 401: access token required'));

    const { refreshBalance } = await import('./balanceService.js');
    await expect(refreshBalance(2)).rejects.toThrow('access token');

    expect(adapterMock.login).not.toHaveBeenCalled();
    expect(recordTokenExpiredMock).toHaveBeenCalledTimes(1);
  });

  it('does not report token expired for generic forbidden balance errors', async () => {
    selectAllMock.mockReturnValue([
      {
        accounts: {
          id: 12,
          username: 'demo_forbidden',
          accessToken: 'stale-token',
          status: 'active',
          extraConfig: null,
        },
        sites: {
          id: 12,
          name: 'demo',
          url: 'https://new-api.example.com',
          platform: 'new-api',
        },
      },
    ]);

    adapterMock.getBalance.mockRejectedValueOnce(new Error('HTTP 403: forbidden'));

    const { refreshBalance } = await import('./balanceService.js');
    await expect(refreshBalance(12)).rejects.toThrow('forbidden');

    expect(recordTokenExpiredMock).not.toHaveBeenCalled();
  });

  it('does not report token expired for missing new-api-user errors', async () => {
    selectAllMock.mockReturnValue([
      {
        accounts: {
          id: 13,
          username: 'demo_missing_user',
          accessToken: 'stale-token',
          status: 'active',
          extraConfig: null,
        },
        sites: {
          id: 13,
          name: 'demo',
          url: 'https://new-api.example.com',
          platform: 'new-api',
        },
      },
    ]);

    adapterMock.getBalance.mockRejectedValueOnce(new Error('HTTP 400: new-api-user required'));

    const { refreshBalance } = await import('./balanceService.js');
    await expect(refreshBalance(13)).rejects.toThrow('new-api-user');

    expect(recordTokenExpiredMock).not.toHaveBeenCalled();
  });

  it('proactively refreshes sub2api token when managed refresh token is near expiry', async () => {
    selectAllMock.mockReturnValue([
      {
        accounts: {
          id: 5,
          username: 'sub2-user',
          accessToken: 'old-access-token',
          status: 'active',
          extraConfig: JSON.stringify({
            sub2apiAuth: {
              refreshToken: 'refresh-token-1',
              tokenExpiresAt: Date.now() + 60_000,
            },
          }),
        },
        sites: {
          id: 7,
          name: 'sub2',
          url: 'https://sub2.example.com',
          platform: 'sub2api',
        },
      },
    ]);

    fetchMock.mockResolvedValueOnce(Response.json({
      code: 0,
      message: 'success',
      data: {
        access_token: 'new-access-token',
        refresh_token: 'refresh-token-2',
        expires_in: 3600,
      },
    }));
    adapterMock.getBalance.mockResolvedValueOnce({ balance: 20, used: 1, quota: 21 });

    const { refreshBalance } = await import('./balanceService.js');
    const result = await refreshBalance(5);

    expect(result).toEqual({ balance: 20, used: 1, quota: 21 });
    expect(adapterMock.getBalance).toHaveBeenCalledTimes(1);
    expect(adapterMock.getBalance.mock.calls[0]?.[1]).toBe('new-access-token');
    expect(updateSetMock.mock.calls.some((call) => call[0]?.accessToken === 'new-access-token')).toBe(true);
    const updateWithSub2ApiAuth = updateSetMock.mock.calls
      .map((call) => call[0] as Record<string, unknown>)
      .find((payload) => typeof payload.extraConfig === 'string' && String(payload.extraConfig).includes('refresh-token-2'));
    expect(updateWithSub2ApiAuth).toBeDefined();
    const parsedExtra = JSON.parse(String(updateWithSub2ApiAuth?.extraConfig)) as {
      sub2apiAuth?: { refreshToken?: string; tokenExpiresAt?: number };
    };
    expect(parsedExtra.sub2apiAuth?.refreshToken).toBe('refresh-token-2');
    expect(typeof parsedExtra.sub2apiAuth?.tokenExpiresAt).toBe('number');
  });

  it('retries once via sub2api managed refresh token when balance returns 401', async () => {
    selectAllMock.mockReturnValue([
      {
        accounts: {
          id: 6,
          username: 'sub2-user',
          accessToken: 'expired-access-token',
          status: 'active',
          extraConfig: JSON.stringify({
            sub2apiAuth: {
              refreshToken: 'refresh-token-3',
            },
          }),
        },
        sites: {
          id: 8,
          name: 'sub2',
          url: 'https://sub2.example.com',
          platform: 'sub2api',
        },
      },
    ]);

    adapterMock.getBalance
      .mockRejectedValueOnce(new Error('HTTP 401: unauthorized'))
      .mockResolvedValueOnce({ balance: 8, used: 1, quota: 9 });
    adapterMock.login.mockResolvedValue({ success: false });
    fetchMock.mockResolvedValueOnce(Response.json({
      code: 0,
      message: 'success',
      data: {
        access_token: 'retried-access-token',
        refresh_token: 'refresh-token-4',
        expires_in: 3600,
      },
    }));

    const { refreshBalance } = await import('./balanceService.js');
    const result = await refreshBalance(6);

    expect(result).toEqual({ balance: 8, used: 1, quota: 9 });
    expect(adapterMock.getBalance).toHaveBeenCalledTimes(2);
    expect(adapterMock.getBalance.mock.calls[0]?.[1]).toBe('expired-access-token');
    expect(adapterMock.getBalance.mock.calls[1]?.[1]).toBe('retried-access-token');
    expect(adapterMock.login).not.toHaveBeenCalled();
    expect(recordTokenExpiredMock).not.toHaveBeenCalled();
  });

  it('surfaces upstream sub2api refresh failure detail when managed refresh is rejected', async () => {
    selectAllMock.mockReturnValue([
      {
        accounts: {
          id: 8,
          username: 'sub2-user',
          accessToken: 'expired-access-token',
          status: 'active',
          extraConfig: JSON.stringify({
            sub2apiAuth: {
              refreshToken: 'refresh-token-invalid',
            },
          }),
        },
        sites: {
          id: 9,
          name: 'sub2',
          url: 'https://sub2.example.com',
          platform: 'sub2api',
        },
      },
    ]);

    adapterMock.getBalance.mockRejectedValueOnce(new Error('HTTP 401: unauthorized'));
    fetchMock.mockResolvedValueOnce({
      ok: false,
      status: 401,
      text: async () => JSON.stringify({
        code: 401,
        message: 'invalid refresh token',
        reason: 'REFRESH_TOKEN_INVALID',
      }),
      json: async () => ({
        code: 401,
        message: 'invalid refresh token',
        reason: 'REFRESH_TOKEN_INVALID',
      }),
    });

    const { refreshBalance } = await import('./balanceService.js');
    await expect(refreshBalance(8)).rejects.toThrow(
      'Sub2API 令牌刷新失败（HTTP 401）：invalid refresh token（REFRESH_TOKEN_INVALID）',
    );

    expect(adapterMock.login).not.toHaveBeenCalled();
  });

  it('skips balance refresh for api-key-only accounts without expiring them', async () => {
    selectAllMock.mockReturnValue([
      {
        accounts: {
          id: 10,
          username: 'demo-key',
          accessToken: '',
          apiToken: 'sk-only-token',
          balance: 5,
          balanceUsed: 1,
          quota: 6,
          status: 'active',
          extraConfig: JSON.stringify({
            credentialMode: 'apikey',
          }),
        },
        sites: {
          id: 10,
          name: 'demo',
          url: 'https://new-api.example.com',
          platform: 'new-api',
        },
      },
    ]);

    const { refreshBalance } = await import('./balanceService.js');
    const result = await refreshBalance(10);

    expect(result).toEqual({
      balance: 5,
      used: 1,
      quota: 6,
      skipped: true,
      reason: 'proxy_only',
    });
    expect(adapterMock.getBalance).not.toHaveBeenCalled();
    expect(adapterMock.login).not.toHaveBeenCalled();
    expect(recordTokenExpiredMock).not.toHaveBeenCalled();
    expect(setAccountRuntimeHealthMock).not.toHaveBeenCalled();
  });

  it('keeps degraded health when checkin is unsupported but balance refresh succeeds', async () => {
    selectAllMock.mockReturnValue([
      {
        accounts: {
          id: 3,
          username: 'ld6jl3djexjf',
          accessToken: 'active-token',
          status: 'active',
          extraConfig: JSON.stringify({
            runtimeHealth: {
              state: 'degraded',
              reason: 'checkin endpoint not found',
              source: 'checkin',
            },
          }),
        },
        sites: {
          id: 5,
          name: 'API',
          url: 'https://synthetic.example.test',
          platform: 'openai',
        },
      },
    ]);

    adapterMock.getBalance.mockResolvedValueOnce({ balance: 100, used: 2, quota: 102 });
    extractRuntimeHealthMock.mockReturnValue({
      state: 'degraded',
      reason: 'checkin endpoint not found',
      source: 'checkin',
      checkedAt: '2026-02-25T12:00:00.000Z',
    });

    const { refreshBalance } = await import('./balanceService.js');
    const result = await refreshBalance(3);

    expect(result).toEqual({ balance: 100, used: 2, quota: 102 });
    expect(setAccountRuntimeHealthMock).toHaveBeenCalledWith(
      3,
      expect.objectContaining({
        state: 'degraded',
        reason: 'checkin endpoint not found',
      }),
      expect.anything(),
    );
  });

  it('fills today income snapshot from log endpoint when balance api lacks today_income', async () => {
    selectAllMock.mockReturnValue([
      {
        accounts: {
          id: 4,
          username: 'fixture_4001',
          accessToken: 'active-token',
          status: 'active',
          extraConfig: null,
        },
        sites: {
          id: 6,
          name: 'demo',
          url: 'https://new-api.example.com',
          platform: 'new-api',
        },
      },
    ]);

    adapterMock.getBalance.mockResolvedValueOnce({ balance: 12, used: 1, quota: 13 });
    fetchMock
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ data: { items: [], total: 0 } }),
      })
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          data: {
            items: [{ quota: 0, content: '签到奖励 2.083650 额度' }],
            total: 1,
          },
        }),
      });

    const { refreshBalance } = await import('./balanceService.js');
    const result = await refreshBalance(4);

    expect(result).toEqual({ balance: 12, used: 1, quota: 13, todayIncome: 2.08365 });
    const updateWithSnapshot = updateSetMock.mock.calls
      .map((call) => call[0] as Record<string, unknown>)
      .find((payload) => typeof payload.extraConfig === 'string');
    expect(updateWithSnapshot).toBeDefined();
    const parsedExtra = JSON.parse(String(updateWithSnapshot?.extraConfig));
    expect(parsedExtra.todayIncomeSnapshot?.latest).toBeCloseTo(2.08365, 6);
  });

  it.each([
    [1_000_000, 0.5], [500_000, 1], [undefined, 1], [0, 1], [-1, 1], [Number.POSITIVE_INFINITY, 1],
  ])('今日收入按本次余额的额度单位 %s 计算', async (quotaPerUnit, expected) => {
    selectAllMock.mockReturnValue([{
      accounts: { id: 8, username: 'test', accessToken: 'session', status: 'active', extraConfig: null },
      sites: { id: 10, name: 'panel', url: 'https://example.test', platform: 'new-api' },
    }]);
    adapterMock.getBalance.mockResolvedValueOnce({ balance: 12, used: 1, quota: 13, quotaPerUnit });
    fetchMock
      .mockResolvedValueOnce(Response.json({ data: { items: [{ quota: 500_000 }], total: 1 } }))
      .mockResolvedValueOnce(Response.json({ data: { items: [], total: 0 } }));

    const { refreshBalance } = await import('./balanceService.js');
    expect(await refreshBalance(8)).toMatchObject({ todayIncome: expected });
  });

  it('does not send low balance reminder notification when balance is below threshold', async () => {
    selectAllMock.mockReturnValue([
      {
        accounts: {
          id: 7,
          username: 'demo_low_balance',
          accessToken: 'active-token',
          status: 'active',
          extraConfig: null,
        },
        sites: {
          id: 9,
          name: 'demo',
          url: 'https://new-api.example.com',
          platform: 'new-api',
        },
      },
    ]);

    adapterMock.getBalance.mockResolvedValueOnce({ balance: 0.5, used: 1, quota: 1.5 });

    const { refreshBalance } = await import('./balanceService.js');
    const result = await refreshBalance(7);

    expect(result).toEqual({ balance: 0.5, used: 1, quota: 1.5 });
    expect(sendNotificationMock).not.toHaveBeenCalled();
    expect(insertValuesMock).not.toHaveBeenCalled();
  });
});
