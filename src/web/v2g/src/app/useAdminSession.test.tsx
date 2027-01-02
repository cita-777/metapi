// @vitest-environment jsdom
import { act, cleanup, renderHook } from '@testing-library/react';
import { deferred } from '../../../test-utils/deferred';
import { resetBrowserStorage } from '../../../test-utils/browserStorage';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  clearAuthSession,
  getAuthToken,
  persistAuthSession,
} from '../../../authSession';
import { useAdminSession } from './useAdminSession';

function mount(reactStrictMode = false) {
  return act(async () => renderHook(useAdminSession, { reactStrictMode }));
}

describe('admin session lifecycle', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    resetBrowserStorage();
  });
  afterEach(() => {
    cleanup();
    clearAuthSession();
    vi.useRealTimers();
    vi.unstubAllGlobals();
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
  });

  it('does not request protected content before login and persists only a verified token', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValue(Response.json({ result: { data: { masked: 'test****' } } }));
    vi.stubGlobal('fetch', fetchMock);
    const { result } = await mount();
    expect(fetchMock).not.toHaveBeenCalled();
    expect(result.current.status).toBe('login');
    await act(async () => {
      expect(await result.current.login(' token-a ')).toBe(true);
    });
    expect(fetchMock).toHaveBeenCalledOnce();
    expect(fetchMock.mock.calls[0][0]).toBe('/api/trpc/credentials.info');
    expect(getAuthToken()).toBe('token-a');
    expect(result.current.authInfo?.masked).toBe('test****');
    expect(result.current.status).toBe('authenticated');
  });

  it.each(['auth_token', 'auth_token_expires_at'])('无法写入 %s 时不留下残缺的会话，释放空间后可以重试', async (key) => {
    const storage = localStorage;
    let full = true;
    const fetchMock = vi.fn(async () => Response.json({ result: { data: { masked: 'test****' } } }));
    vi.stubGlobal('fetch', fetchMock);
    vi.stubGlobal('localStorage', {
      getItem: storage.getItem.bind(storage),
      removeItem: storage.removeItem.bind(storage),
      setItem: (name: string, value: string) => {
        if (full && name === key) throw new DOMException('full', 'QuotaExceededError');
        storage.setItem(name, value);
      },
    });
    const { result } = await mount();
    await act(async () => {
      expect(await result.current.login('token-a')).toBe(false);
    });
    expect(result.current.status).toBe('login');
    expect(result.current.error).toContain('浏览器存储');
    expect(storage.getItem('auth_token')).toBeNull();
    expect(getAuthToken()).toBeNull();
    full = false;
    await act(async () => {
      expect(await result.current.login('token-a')).toBe(true);
    });
    expect(result.current.status).toBe('authenticated');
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
      const { result } = await mount();
      await act(async () => {
        expect(await result.current.login('bad-token')).toBe(false);
      });
      expect(result.current.status).toBe('login');
      expect(result.current.error).toBe(expected);
      expect(getAuthToken()).toBeNull();
    },
  );

  it.each(['production', 'demo'])('%s 的演示令牌也必须通过服务端校验', async mode => {
    const token = 'metapi-demo-session';
    vi.stubEnv('MODE', mode);
    vi.stubGlobal('__METAPI_DEMO__', mode === 'demo');
    const fetchMock = vi.fn().mockResolvedValue(Response.json({ error: 'invalid token' }, { status: 401 }));
    vi.stubGlobal('fetch', fetchMock);
    // 模式可能在模块加载时读取，两个模式使用同一份拒绝响应。
    vi.resetModules();
    const session = await import('./useAdminSession');
    const { result } = await act(async () => renderHook(session.useAdminSession));
    await act(async () => {
      expect(await result.current.login(token)).toBe(false);
    });
    expect(fetchMock).toHaveBeenCalledOnce();
    expect(fetchMock.mock.calls[0][0]).toBe('/api/trpc/credentials.info');
    expect(new Headers(fetchMock.mock.calls[0][1].headers).get('Authorization')).toBe(`Bearer ${token}`);
    expect(getAuthToken()).toBeNull();
    expect(result.current.status).toBe('login');
    expect(result.current.authInfo).toBeNull();
  });

  it('aborts a login when input changes and ignores the old response', async () => {
    const request = deferred<Response>();
    const fetchMock = vi.fn((_url: string, _options: RequestInit) => request.promise);
    vi.stubGlobal('fetch', fetchMock);
    const { result } = await mount();
    let pending!: Promise<boolean>;
    await act(async () => {
      pending = result.current.login('token-a');
    });
    await act(async () => {
      result.current.cancelLogin();
    });
    expect(fetchMock.mock.calls[0][1].signal?.aborted).toBe(true);
    request.resolve(Response.json({ result: { data: { masked: 'old****' } } }));
    await act(async () => {
      expect(await pending).toBe(false);
    });
    expect(result.current.status).toBe('login');
    expect(getAuthToken()).toBeNull();
  });

  it('keeps a saved session behind a retry screen while offline', async () => {
    persistAuthSession(undefined, 'saved');
    const fetchMock = vi
      .fn()
      .mockRejectedValueOnce(new TypeError('offline'))
      .mockResolvedValueOnce(Response.json({ result: { data: { masked: 'saved****' } } }));
    vi.stubGlobal('fetch', fetchMock);
    const { result } = await mount();
    expect(result.current.status).toBe('error');
    expect(result.current.authInfo).toBeNull();
    expect(result.current.error).toBe('无法连接到服务器');
    expect(getAuthToken()).toBe('saved');
    await act(async () => {
      result.current.retry();
    });
    expect(result.current.status).toBe('authenticated');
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
      const { result } = await mount();
      expect(getAuthToken()).toBeNull();
      expect(result.current.status).toBe('login');
      expect(result.current.authInfo).toBeNull();
      expect(result.current.error).toBe(
        status === 403 ? '当前 IP 不在管理白名单中' : '登录令牌无效',
      );
    },
  );

  it('保存的令牌收到明确拒绝，即使响应正文中断也会退出', async () => {
    persistAuthSession(undefined, 'saved');
    const body = new ReadableStream({ start(controller) { controller.error(new Error('interrupted')); } });
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(body, { status: 401 })));
    const { result } = await mount();
    expect(result.current.status).toBe('login');
    expect(result.current.error).toBe('登录令牌无效');
    expect(getAuthToken()).toBeNull();
  });

  it('切换身份后旧验证请求的拒绝不影响新会话', async () => {
    persistAuthSession(undefined, 'old');
    const request = deferred<Response>();
    vi.stubGlobal('fetch', vi.fn()
      .mockReturnValueOnce(request.promise)
      .mockResolvedValueOnce(Response.json({ result: { data: { masked: 'new****' } } })));
    const { result } = await mount();
    await act(async () => { persistAuthSession(undefined, 'new'); });
    await act(async () => { request.resolve(Response.json({ error: 'invalid token' }, { status: 401 })); });
    expect(result.current.authInfo?.masked).toBe('new****');
    expect(result.current.error).toBeNull();
    expect(getAuthToken()).toBe('new');
  });

  it('uses a single bootstrap request under StrictMode and expires the session', async () => {
    persistAuthSession(undefined, 'saved', 1000);
    const fetchMock = vi
      .fn()
      .mockResolvedValue(Response.json({ result: { data: { masked: 'saved****' } } }));
    vi.stubGlobal('fetch', fetchMock);
    const { result } = await mount(true);
    expect(fetchMock).toHaveBeenCalledOnce();
    expect(result.current.status).toBe('authenticated');
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1000);
    });
    expect(result.current.status).toBe('login');
    expect(result.current.authInfo).toBeNull();
    expect(getAuthToken()).toBeNull();
  });

  it('cancels bootstrap and clears sensitive state on logout', async () => {
    persistAuthSession(undefined, 'saved');
    const fetchMock = vi.fn(
      (_url: string, _options: RequestInit) => new Promise<Response>(() => {}),
    );
    vi.stubGlobal('fetch', fetchMock);
    const { result } = await mount();
    await act(async () => {
      result.current.logout();
    });
    expect(fetchMock.mock.calls[0][1].signal?.aborted).toBe(true);
    expect(result.current.status).toBe('login');
    expect(result.current.authInfo).toBeNull();
    await vi.advanceTimersByTimeAsync(0);
    expect(vi.getTimerCount()).toBe(0);
  });

  it('cancels bootstrap on unmount without reporting an error', async () => {
    persistAuthSession(undefined, 'saved');
    const fetchMock = vi.fn(
      (_url: string, _options: RequestInit) => new Promise<Response>(() => {}),
    );
    vi.stubGlobal('fetch', fetchMock);
    const { unmount } = await mount();
    unmount();
    expect(fetchMock.mock.calls[0][1].signal?.aborted).toBe(true);
    await vi.advanceTimersByTimeAsync(0);
    expect(vi.getTimerCount()).toBe(0);
  });
});
