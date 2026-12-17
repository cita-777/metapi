import { beforeEach, describe, expect, it, vi } from 'vitest';

const adapterMock = {
  checkin: vi.fn(),
  login: vi.fn(),
};

const notifyMock = vi.fn();
const reportTokenExpiredMock = vi.fn();
const refreshBalanceMock = vi.fn();
const runCustomCheckinMock = vi.fn();
const persistCustomMock = vi.fn();
const decryptPasswordMock = vi.fn();

const selectAllMock = vi.fn();
const insertValuesMock = vi.fn();
const updateSetMock = vi.fn();

vi.mock('../db/index.js', () => {
  const selectChain = {
    all: () => selectAllMock(),
    where: () => selectChain,
    innerJoin: () => selectChain,
    from: () => selectChain,
  };

  const insertChain = {
    run: () => ({}),
    values: (...args: unknown[]) => {
      insertValuesMock(...args);
      return insertChain;
    },
  };

  const updateWhereChain = {
    run: () => ({}),
  };

  const updateSetChain = {
    where: () => updateWhereChain,
  };

  return {
    db: {
      select: () => selectChain,
      insert: () => insertChain,
      update: () => ({
        set: (updates: Record<string, unknown>) => {
          updateSetMock(updates);
          return updateSetChain;
        },
      }),
    },
    schema: {
      accounts: { id: 'id', siteId: 'siteId', checkinEnabled: 'checkinEnabled', status: 'status' },
      sites: { id: 'id' },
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
  reportTokenExpired: (...args: unknown[]) => reportTokenExpiredMock(...args),
}));

vi.mock('./balanceService.js', () => ({
  refreshBalance: (...args: unknown[]) => refreshBalanceMock(...args),
}));

vi.mock('./customAccountCheckinService.js', () => ({
  runCustomAccountCheckin: (...args: unknown[]) => runCustomCheckinMock(...args),
}));

vi.mock('./customCheckinPersistenceService.js', () => ({
  persistCustomCheckinOutcome: (...args: unknown[]) => persistCustomMock(...args),
}));

vi.mock('./accountCredentialService.js', () => ({
  decryptAccountPassword: (...args: unknown[]) => decryptPasswordMock(...args),
}));

describe('checkinService auto relogin', () => {
  beforeEach(() => {
    adapterMock.checkin.mockReset();
    adapterMock.login.mockReset();
    notifyMock.mockReset();
    reportTokenExpiredMock.mockReset();
    refreshBalanceMock.mockReset();
    decryptPasswordMock.mockReset();
    runCustomCheckinMock.mockReset();
    persistCustomMock.mockReset();
    selectAllMock.mockReset();
    insertValuesMock.mockReset();
    updateSetMock.mockReset();
  });

  it('retries checkin once after auto relogin when access token is missing', async () => {
    selectAllMock.mockReturnValue([
      {
        accounts: {
          id: 1,
          username: 'linuxdo_7659',
          accessToken: 'expired-token',
          status: 'active',
          extraConfig: JSON.stringify({
            autoRelogin: { username: 'linuxdo_7659', passwordCipher: 'cipher' },
          }),
        },
        sites: {
          id: 3,
          name: 'kfc',
          url: 'https://kfc-api.sxxe.net',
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
    expect(adapterMock.checkin.mock.calls[0][2]).toBe(7659);
    expect(updateSetMock).toHaveBeenCalledWith(expect.objectContaining({ accessToken: 'fresh-token' }));
  });

  it('uses the stored login session for checkin instead of its management token', async () => {
    selectAllMock.mockReturnValue([{
      accounts: {
        id: 269, username: 'test_42', accessToken: 'stored-session', status: 'active',
        extraConfig: JSON.stringify({ platformUserId: 42, newApiManagedAuth: { managementToken: 'management-token' } }),
      },
      sites: { id: 269, name: 'session-only-checkin', url: 'https://upstream.example', platform: 'new-api' },
    }]);
    adapterMock.checkin.mockImplementation(async (_url, credential) => credential === 'stored-session'
      ? { success: true, message: 'checked in' }
      : { success: false, message: '无权进行此操作，未登录且未提供 access token' });

    const { checkinAccount } = await import('./checkinService.js');
    const result = await checkinAccount(269);

    expect(result.success).toBe(true);
    expect(adapterMock.checkin).toHaveBeenCalledTimes(1);
    expect(adapterMock.checkin).toHaveBeenCalledWith('https://upstream.example', 'stored-session', 42);
    expect(adapterMock.login).not.toHaveBeenCalled();
  });

  it('passes guessed platform user id when config does not include it', async () => {
    selectAllMock.mockReturnValue([
      {
        accounts: {
          id: 2,
          username: 'linuxdo_11494',
          accessToken: 'token',
          status: 'active',
          extraConfig: null,
        },
        sites: {
          id: 4,
          name: 'wong',
          url: 'https://wzw.pp.ua',
          platform: 'new-api',
        },
      },
    ]);

    adapterMock.checkin.mockResolvedValue({ success: true, message: 'checked in' });

    const { checkinAccount } = await import('./checkinService.js');
    await checkinAccount(2);

    expect(adapterMock.checkin).toHaveBeenCalledTimes(1);
    expect(adapterMock.checkin.mock.calls[0][2]).toBe(11494);
  });

  it('keeps successful checkin as success when message is 签到成功', async () => {
    selectAllMock.mockReturnValue([
      {
        accounts: {
          id: 12,
          username: 'linuxdo_5566',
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
    expect(JSON.parse(String(firstInsertPayload?.rewardDetails))).toMatchObject({ outcome: 'claimed', normalizedAmount: 0, aggregatable: false });
  });


  it('skips silently for a Sub2API site without a custom check-in config', async () => {
    selectAllMock.mockReturnValue([
      {
        accounts: { id: 43, username: 'plain-sub2api', accessToken: 'session-token', status: 'active', extraConfig: null },
        sites: {
          id: 43,
          name: 'plain-sub2api-site',
          url: 'https://plain.example.com',
          platform: 'sub2api',
          status: 'active',
          checkinConfig: null,
        },
      },
    ]);

    const { checkinAccount } = await import('./checkinService.js');
    const outcome = await checkinAccount(43) as any;

    expect(outcome.status).toBe('skipped');
    expect(outcome.reason).toBe('unsupported');
    expect(adapterMock.checkin).not.toHaveBeenCalled();
    expect(insertValuesMock).not.toHaveBeenCalled();
    expect(refreshBalanceMock).not.toHaveBeenCalled();
  });

  it('refreshes the balance after a custom check-in so the site balance column matches native sites', async () => {
    selectAllMock.mockReturnValue([
      {
        accounts: { id: 42, username: 'custom-user', accessToken: 'session-token', status: 'active', extraConfig: null },
        sites: {
          id: 42,
          name: 'custom-site',
          url: 'https://custom.example.com',
          platform: 'sub2api',
          status: 'active',
          checkinConfig: JSON.stringify({
            version: 1,
            mode: 'custom',
            statusRequest: { method: 'GET', path: '/api/checkin/status' },
            claimRequest: { method: 'POST', path: '/api/checkin' },
            response: { envelope: 'code-data', claimSuccess: { path: 'amount', op: 'gte', value: 0 } },
            timeZone: 'Asia/Shanghai',
            reward: { unit: 'credit', multiplier: null },
          }),
        },
      },
    ]);
    runCustomCheckinMock.mockResolvedValue({ success: true, outcome: 'claimed', message: 'ok', reward: '1' });
    persistCustomMock.mockResolvedValue({ success: true, status: 'success', message: 'ok' });
    refreshBalanceMock.mockResolvedValue({ balance: 11, used: 0, quota: 11 });

    const { checkinAccount } = await import('./checkinService.js');
    await checkinAccount(42);

    expect(runCustomCheckinMock).toHaveBeenCalledTimes(1);
    expect(refreshBalanceMock).toHaveBeenCalledWith(42);
  });

  it('infers reward from balance delta when checkin reward text is empty', async () => {
    selectAllMock.mockReturnValue([
      {
        accounts: {
          id: 13,
          username: 'linuxdo_7788',
          accessToken: 'token',
          status: 'active',
          balance: 10,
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
    refreshBalanceMock.mockResolvedValue({ balance: 12.5, used: 0, quota: 12.5 });

    const { checkinAccount } = await import('./checkinService.js');
    await checkinAccount(13);

    const firstInsertPayload = insertValuesMock.mock.calls[0]?.[0] as Record<string, unknown>;
    expect(Number(firstInsertPayload?.reward)).toBeCloseTo(2.5, 6);
    expect(JSON.parse(String(firstInsertPayload?.rewardDetails))).toMatchObject({ normalizedAmount: 2.5, aggregatable: true });
  });

  it('does not send a per-account failure alert — the run summary owns messaging', async () => {
    selectAllMock.mockReturnValue([{
      accounts: { id: 99, username: 'manual-user', accessToken: 'token', status: 'active', extraConfig: null },
      sites: { id: 99, name: 'manual-site', url: 'https://example.com', platform: 'new-api' },
    }]);
    adapterMock.checkin.mockResolvedValue({ success: false, message: 'upstream failed' });

    const { checkinAccount } = await import('./checkinService.js');
    await checkinAccount(99);

    expect(notifyMock).not.toHaveBeenCalled();
  });

  it('never notifies per site — a batch run stays silent and lets the summary speak', async () => {
    selectAllMock.mockReturnValue([
      { accounts: { id: 101, username: 'u1', accessToken: 't1', status: 'active', extraConfig: null }, sites: { id: 10, name: 'site-a', url: 'https://example.com', platform: 'new-api' } },
      { accounts: { id: 102, username: 'u2', accessToken: 't2', status: 'active', extraConfig: null }, sites: { id: 10, name: 'site-a', url: 'https://example.com', platform: 'new-api' } },
    ]);
    adapterMock.checkin.mockResolvedValue({ success: false, message: 'same error' });

    const { checkinAll } = await import('./checkinService.js');
    const results = await checkinAll({ scheduleMode: 'cron' });

    expect(results).toHaveLength(2);
    expect(notifyMock).not.toHaveBeenCalled();
  });

  it('treats already checked in responses as successful checkins', async () => {
    selectAllMock.mockReturnValue([
      {
        accounts: {
          id: 9,
          username: 'linuxdo_9999',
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

    expect(result.success).toBe(true);
    expect(result.status).toBe('success');
    const firstInsertPayload = insertValuesMock.mock.calls[0]?.[0] as Record<string, unknown>;
    expect(firstInsertPayload?.status).toBe('success');
    expect(notifyMock).not.toHaveBeenCalled();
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

    expect(result.success).toBe(true);
    expect(result.status).toBe('success');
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

  it('treats unsupported checkin endpoint responses as skipped', async () => {
    selectAllMock.mockReturnValue([
      {
        accounts: {
          id: 10,
          username: 'linuxdo_131936',
          accessToken: 'token',
          status: 'active',
          extraConfig: null,
        },
        sites: {
          id: 10,
          name: 'new-api',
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

    expect(result.success).toBe(true);
    expect(result.status).toBe('skipped');
    const firstInsertPayload = insertValuesMock.mock.calls[0]?.[0] as Record<string, unknown>;
    expect(firstInsertPayload?.status).toBe('skipped');
    expect(refreshBalanceMock).not.toHaveBeenCalled();
    expect(notifyMock).not.toHaveBeenCalled();
  });

  it('skips account updates when unsupported checkin responses do not change account state', async () => {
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
          name: 'new-api-2',
          url: 'https://done.example.com',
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

    expect(result.success).toBe(true);
    expect(result.status).toBe('skipped');
    expect(updateSetMock).not.toHaveBeenCalled();
    const firstInsertPayload = insertValuesMock.mock.calls[0]?.[0] as Record<string, unknown>;
    expect(firstInsertPayload?.status).toBe('skipped');
  });

  it('treats sign_in-spelling route-404 noise as skipped, not failed', async () => {
    selectAllMock.mockReturnValue([
      {
        accounts: {
          id: 19,
          username: 'plain-user-2',
          accessToken: 'token',
          status: 'active',
          extraConfig: null,
        },
        sites: {
          id: 19,
          name: 'new-api-3',
          url: 'https://legacy.example.com',
          platform: 'new-api',
        },
      },
    ]);

    adapterMock.checkin.mockResolvedValue({
      success: false,
      message: 'Invalid URL (POST /api/user/sign_in)',
    });

    const { checkinAccount } = await import('./checkinService.js');
    const result = await checkinAccount(19);

    expect(result.success).toBe(true);
    expect(result.status).toBe('skipped');
    const firstInsertPayload = insertValuesMock.mock.calls[0]?.[0] as Record<string, unknown>;
    expect(firstInsertPayload?.status).toBe('skipped');
  });

  it('skips sub2api check-in without a custom config before calling the native adapter', async () => {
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

    const { checkinAccount } = await import('./checkinService.js');
    const result = await checkinAccount(15) as any;

    expect(result.status).toBe('skipped');
    expect(result.reason).toBe('unsupported');
    expect(adapterMock.checkin).not.toHaveBeenCalled();
    expect(insertValuesMock).not.toHaveBeenCalled();
    expect(refreshBalanceMock).not.toHaveBeenCalled();
    expect(notifyMock).not.toHaveBeenCalled();
  });

  it('treats turnstile-required responses as skipped', async () => {
    selectAllMock.mockReturnValue([
      {
        accounts: {
          id: 14,
          username: 'linuxdo_10277',
          accessToken: 'token',
          status: 'active',
          extraConfig: null,
        },
        sites: {
          id: 14,
          name: 'run-anytime',
          url: 'https://runanytime.hxi.me',
          platform: 'new-api',
        },
      },
    ]);

    adapterMock.checkin.mockResolvedValue({
      success: false,
      message: 'Turnstile token 为空',
    });

    const { checkinAccount } = await import('./checkinService.js');
    const result = await checkinAccount(14);

    expect(result.success).toBe(true);
    expect(result.status).toBe('skipped');
    const firstInsertPayload = insertValuesMock.mock.calls[0]?.[0] as Record<string, unknown>;
    expect(firstInsertPayload?.status).toBe('skipped');
    expect(firstInsertPayload?.message).toBe('站点开启了 Turnstile 校验，需要人工签到');
    expect(refreshBalanceMock).not.toHaveBeenCalled();
    expect(notifyMock).not.toHaveBeenCalled();
  });
});
