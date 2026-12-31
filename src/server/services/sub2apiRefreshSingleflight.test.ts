import { beforeEach, describe, expect, it, vi } from 'vitest';
import { refreshSub2ApiManagedSession } from './sub2apiManagedAuth.js';
import {
  __resetSub2ApiManagedRefreshSingleflightForTests,
  refreshSub2ApiManagedSessionSingleflight as refreshOnce,
} from './sub2apiRefreshSingleflight.js';

vi.mock('./sub2apiManagedAuth.js', () => ({ refreshSub2ApiManagedSession: vi.fn() }));
const refresh = vi.mocked(refreshSub2ApiManagedSession);

const input = {
  account: { id: 42, identityRevision: 1 },
  site: { id: 7, platform: 'sub2api', url: 'https://panel.example.test' },
  currentAccessToken: 'stale-access-token',
  currentExtraConfig: '{"sub2apiAuth":{"refreshToken":"refresh-token"}}',
};
const fresh = {
  accessToken: 'fresh-access-token',
  extraConfig: '{"sub2apiAuth":{"refreshToken":"next-refresh-token"}}',
};

describe('sub2apiRefreshSingleflight', () => {
  beforeEach(() => {
    refresh.mockReset();
    __resetSub2ApiManagedRefreshSingleflightForTests();
  });

  it('coalesces concurrent refreshes for the same account id', async () => {
    const pending = Promise.withResolvers<typeof fresh>();
    refresh.mockReturnValueOnce(pending.promise);
    const first = refreshOnce(input);
    const second = refreshOnce(input);
    expect(refresh).toHaveBeenCalledTimes(1);

    pending.resolve(fresh);
    await expect(Promise.all([first, second])).resolves.toEqual([fresh, fresh]);
  });

  it.each(['连接身份', '站点地址', '站点平台'])('并发续期期间变更%s，不复用旧会话的请求', async (field) => {
    refresh.mockResolvedValueOnce({ accessToken: 'first', extraConfig: '{}' })
      .mockResolvedValueOnce({ accessToken: 'second', extraConfig: '{}' });
    const first = refreshOnce(input);
    const second = refreshOnce({
      ...input,
      account: field === '连接身份' ? { ...input.account, identityRevision: 2 } : input.account,
      site: {
        ...input.site,
        ...(field === '站点地址' ? { url: 'https://changed.example.test' } : {}),
        ...(field === '站点平台' ? { platform: 'openai' } : {}),
      },
    });
    await expect(Promise.all([first, second])).resolves.toMatchObject([{ accessToken: 'first' }, { accessToken: 'second' }]);
    expect(refresh).toHaveBeenCalledTimes(2);
  });

  it('cleans up in-flight state after a rejected refresh so the next attempt can retry', async () => {
    const pending = Promise.withResolvers<typeof fresh>();
    refresh.mockReturnValueOnce(pending.promise).mockResolvedValueOnce(fresh);
    const first = refreshOnce(input);
    const second = refreshOnce(input);
    expect(refresh).toHaveBeenCalledTimes(1);

    pending.reject(new Error('refresh rejected'));
    await Promise.all([first, second].map(result => expect(result).rejects.toThrow('refresh rejected')));
    await expect(refreshOnce(input)).resolves.toEqual(fresh);
    expect(refresh).toHaveBeenCalledTimes(2);
  });
});
