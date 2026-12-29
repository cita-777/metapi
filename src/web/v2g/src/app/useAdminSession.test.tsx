import { StrictMode } from 'react';
import { act, create } from 'react-test-renderer';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  clearAuthSession,
  getAuthToken,
  persistAuthSession,
} from '../../../authSession';
import { useAdminSession } from './useAdminSession';

function memoryStorage() {
  const entries = new Map<string, string>();
  return {
    getItem: (key: string) => entries.get(key) ?? null,
    setItem: (key: string, value: string) => {
      entries.set(key, value);
    },
    removeItem: (key: string) => {
      entries.delete(key);
    },
  };
}

let latest: ReturnType<typeof useAdminSession>;
let root: ReturnType<typeof create> | undefined;
function Harness() {
  latest = useAdminSession();
  return null;
}
async function mount(strict = false) {
  await act(async () => {
    root = create(
      strict ? (
        <StrictMode>
          <Harness />
        </StrictMode>
      ) : (
        <Harness />
      ),
    );
  });
}

describe('admin session lifecycle', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
    vi.stubGlobal('localStorage', memoryStorage());
  });
  afterEach(async () => {
    await act(async () => {
      root?.unmount();
    });
    root = undefined;
    vi.useRealTimers();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('does not request protected content before login and persists only a verified token', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValue(Response.json({ result: { data: { masked: 'test****' } } }));
    vi.stubGlobal('fetch', fetchMock);
    await mount();
    expect(fetchMock).not.toHaveBeenCalled();
    expect(latest.status).toBe('login');
    await act(async () => {
      expect(await latest.login(' token-a ')).toBe(true);
    });
    expect(fetchMock).toHaveBeenCalledOnce();
    expect(fetchMock.mock.calls[0][0]).toBe('/api/trpc/credentials.info');
    expect(getAuthToken()).toBe('token-a');
    expect(latest.authInfo?.masked).toBe('test****');
    expect(latest.status).toBe('authenticated');
  });

  it.each([
    [401, 'invalid token', '登录令牌无效'],
    [403, 'IP not allowed', '当前 IP 不在管理白名单中'],
  ])(
    'shows a %s login error without persisting the input',
    async (status, message, expected) => {
      vi.stubGlobal(
        'fetch',
        vi
          .fn()
          .mockResolvedValue(
            Response.json({ error: message }, { status: Number(status) }),
          ),
      );
      await mount();
      await act(async () => {
        expect(await latest.login('bad-token')).toBe(false);
      });
      expect(latest.status).toBe('login');
      expect(latest.error).toBe(expected);
      expect(getAuthToken()).toBeNull();
    },
  );

  it('requires server approval even for the demo token in the regular app', async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      Response.json({ error: 'invalid token' }, { status: 401 }),
    );
    vi.stubGlobal('fetch', fetchMock);
    await mount();
    await act(async () => {
      expect(await latest.login('metapi-demo-session')).toBe(false);
    });
    expect(fetchMock).toHaveBeenCalledOnce();
    expect(fetchMock.mock.calls[0][0]).toBe('/api/trpc/credentials.info');
    expect(getAuthToken()).toBeNull();
    expect(latest.status).toBe('login');
    expect(latest.authInfo).toBeNull();
  });

  it('aborts a login when input changes and ignores the old response', async () => {
    let finish!: (response: Response) => void;
    const fetchMock = vi.fn(
      (_url: string, _options: RequestInit) =>
        new Promise<Response>((resolve) => {
          finish = resolve;
        }),
    );
    vi.stubGlobal('fetch', fetchMock);
    await mount();
    let pending!: Promise<boolean>;
    await act(async () => {
      pending = latest.login('token-a');
    });
    await act(async () => {
      latest.cancelLogin();
    });
    expect(fetchMock.mock.calls[0][1].signal?.aborted).toBe(true);
    finish(Response.json({ result: { data: { masked: 'old****' } } }));
    await act(async () => {
      expect(await pending).toBe(false);
    });
    expect(latest.status).toBe('login');
    expect(getAuthToken()).toBeNull();
  });

  it('keeps a saved session behind a retry screen while offline', async () => {
    persistAuthSession(undefined, 'saved');
    const fetchMock = vi
      .fn()
      .mockRejectedValueOnce(new TypeError('offline'))
      .mockResolvedValueOnce(Response.json({ result: { data: { masked: 'saved****' } } }));
    vi.stubGlobal('fetch', fetchMock);
    await mount();
    expect(latest.status).toBe('error');
    expect(latest.authInfo).toBeNull();
    expect(latest.error).toBe('无法连接到服务器');
    expect(getAuthToken()).toBe('saved');
    await act(async () => {
      latest.retry();
    });
    expect(latest.status).toBe('authenticated');
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it.each([401, 403])(
    'clears a rejected saved session (%s) and shows the failure',
    async (status) => {
      persistAuthSession(undefined, 'saved');
      vi.stubGlobal(
        'fetch',
        vi
          .fn()
          .mockResolvedValue(
            Response.json(
              { error: status === 403 ? 'IP not allowed' : 'invalid token' },
              { status },
            ),
          ),
      );
      await mount();
      expect(latest.status).toBe('login');
      expect(latest.authInfo).toBeNull();
      expect(latest.error).toBe(
        status === 403 ? '当前 IP 不在管理白名单中' : '登录令牌无效',
      );
    },
  );

  it('uses a single bootstrap request under StrictMode and expires the session', async () => {
    persistAuthSession(undefined, 'saved', 1000);
    const fetchMock = vi
      .fn()
      .mockResolvedValue(Response.json({ result: { data: { masked: 'saved****' } } }));
    vi.stubGlobal('fetch', fetchMock);
    await mount(true);
    expect(fetchMock).toHaveBeenCalledOnce();
    expect(latest.status).toBe('authenticated');
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1000);
    });
    expect(latest.status).toBe('login');
    expect(latest.authInfo).toBeNull();
    expect(getAuthToken()).toBeNull();
  });

  it('cancels bootstrap and clears sensitive state on logout', async () => {
    persistAuthSession(undefined, 'saved');
    const fetchMock = vi.fn(
      (_url: string, _options: RequestInit) => new Promise<Response>(() => {}),
    );
    vi.stubGlobal('fetch', fetchMock);
    await mount();
    await act(async () => {
      latest.logout();
    });
    expect(fetchMock.mock.calls[0][1].signal?.aborted).toBe(true);
    expect(latest.status).toBe('login');
    expect(latest.authInfo).toBeNull();
    expect(vi.getTimerCount()).toBe(0);
  });

  it('cancels bootstrap on unmount without reporting an error', async () => {
    persistAuthSession(undefined, 'saved');
    const fetchMock = vi.fn(
      (_url: string, _options: RequestInit) => new Promise<Response>(() => {}),
    );
    vi.stubGlobal('fetch', fetchMock);
    await mount();
    await act(async () => {
      root?.unmount();
      root = undefined;
    });
    expect(fetchMock.mock.calls[0][1].signal?.aborted).toBe(true);
    expect(vi.getTimerCount()).toBe(0);
    clearAuthSession();
  });
});
