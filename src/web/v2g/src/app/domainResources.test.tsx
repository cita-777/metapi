// @vitest-environment jsdom
import { act, cleanup, renderHook } from '@testing-library/react';
import { resetBrowserStorage } from '../../../test-utils/browserStorage';
import { deferred } from '../../../test-utils/deferred';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  getAuthSession,
  persistAuthSession,
  clearAuthSession,
} from '../../../authSession';
import type { AsyncLoader } from '../../../components/useAsyncResource';
import { invalidateDomains, useDomainResource } from './domainResources';

function mount(loader: AsyncLoader<string>, pollIntervalMs?: number, reactStrictMode = false) {
  return act(async () => renderHook(
    (resourceKey: string) => useDomainResource(['sites', 'accounts'], loader, { resourceKey, pollIntervalMs }),
    { initialProps: 'a', reactStrictMode },
  ));
}

describe('domain resource lifecycle', () => {
  let visibility: DocumentVisibilityState;
  function changeVisibility(state: DocumentVisibilityState) {
    visibility = state;
    document.dispatchEvent(new Event('visibilitychange'));
  }

  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(0);
    resetBrowserStorage();
    visibility = 'visible';
    vi.spyOn(document, 'visibilityState', 'get').mockImplementation(() => visibility);
    persistAuthSession(undefined, 'token-a');
  });
  afterEach(() => {
    cleanup();
    clearAuthSession();
    vi.useRealTimers();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('only loads authenticated resources and cleans StrictMode bootstrap', async () => {
    clearAuthSession();
    const loader = vi.fn<AsyncLoader<string>>().mockResolvedValue('server');
    const { result } = await mount(loader, undefined, true);
    expect(loader).not.toHaveBeenCalled();
    expect(result.current.status).toBe('idle');
    await act(async () => {
      persistAuthSession(undefined, 'token');
    });
    expect(loader).toHaveBeenCalledOnce();
    expect(result.current.data).toBe('server');
  });

  it('cancels a changed resource key and rejects its late result', async () => {
    const first = deferred<string>();
    const loader = vi
      .fn<AsyncLoader<string>>()
      .mockImplementationOnce(() => first.promise)
      .mockResolvedValue('b');
    const { result, rerender } = await mount(loader);
    await act(async () => {
      rerender('b');
    });
    expect(loader.mock.calls[0][0].aborted).toBe(true);
    await act(async () => {
      first.resolve('a');
      await first.promise;
    });
    expect(result.current.data).toBe('b');
  });

  it('drops protected state on logout and ignores invalidation from the previous identity', async () => {
    const pending = deferred<string>();
    const loader = vi
      .fn<AsyncLoader<string>>()
      .mockResolvedValueOnce('private-a')
      .mockImplementationOnce(() => pending.promise)
      .mockResolvedValue('private-b');
    const { result } = await mount(loader);
    const previous = getAuthSession();
    await act(async () => {
      void result.current.reload({ silent: true });
      clearAuthSession();
    });
    expect(result.current.data).toBeNull();
    expect(loader.mock.calls[1][0].aborted).toBe(true);
    await act(async () => {
      persistAuthSession(undefined, 'token-b');
    });
    expect(result.current.data).toBe('private-b');
    await act(async () => {
      invalidateDomains(['sites'], previous);
      pending.resolve('late-a');
      await pending.promise;
    });
    expect(result.current.data).toBe('private-b');
    expect(loader).toHaveBeenCalledTimes(3);
  });

  it('silently refreshes named domains and leaves unrelated resources alone', async () => {
    const refresh = deferred<string>();
    const loader = vi
      .fn<AsyncLoader<string>>()
      .mockResolvedValueOnce('old')
      .mockImplementationOnce(() => refresh.promise);
    const { result } = await mount(loader);
    await act(async () => {
      invalidateDomains(['usage']);
    });
    expect(loader).toHaveBeenCalledOnce();
    await act(async () => {
      invalidateDomains(['sites', 'accounts']);
    });
    expect(result.current.data).toBe('old');
    expect(result.current.refreshing).toBe(true);
    expect(loader).toHaveBeenCalledTimes(2);
    await act(async () => {
      refresh.resolve('new');
      await refresh.promise;
    });
    expect(result.current.data).toBe('new');
  });

  it.each([
    { interval: 2000, toggleDelay: 200 },
    { interval: 60_000, toggleDelay: 2000 },
  ])('does not refresh fresh data on repeated visibility changes with a $interval ms interval', async ({ interval, toggleDelay }) => {
    const loader = vi.fn<AsyncLoader<string>>().mockResolvedValue('server');
    await mount(loader, interval);
    for (let index = 0; index < 7; index += 1) {
      await act(async () => {
        changeVisibility('hidden');
        await vi.advanceTimersByTimeAsync(toggleDelay);
        changeVisibility('visible');
      });
    }
    expect(loader).toHaveBeenCalledOnce();
    await act(async () => {
      await vi.advanceTimersByTimeAsync(interval - 7 * toggleDelay - 1);
    });
    expect(loader).toHaveBeenCalledOnce();
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1);
    });
    expect(loader).toHaveBeenCalledTimes(2);
    await act(async () => {
      changeVisibility('hidden');
      await vi.advanceTimersByTimeAsync(100);
      changeVisibility('visible');
    });
    expect(loader).toHaveBeenCalledTimes(2);
  });

  it.each([1000, 3000])('refreshes exactly once when returning after %i ms hidden with a 1000 ms interval', async (hiddenMs) => {
    const loader = vi.fn<AsyncLoader<string>>().mockResolvedValue('server');
    await mount(loader, 1000);
    await act(async () => {
      changeVisibility('hidden');
      await vi.advanceTimersByTimeAsync(hiddenMs);
    });
    expect(loader).toHaveBeenCalledOnce();
    await act(async () => {
      changeVisibility('visible');
      document.dispatchEvent(new Event('visibilitychange'));
    });
    expect(loader).toHaveBeenCalledTimes(2);
    expect(loader.mock.calls[1][1]).toEqual({ silent: true, forceRefresh: false });
    await act(async () => {
      changeVisibility('hidden');
      changeVisibility('visible');
    });
    expect(loader).toHaveBeenCalledTimes(2);
  });

  it.each(['invalidation', 'manual reload', 'resource key', 'auth session'] as const)(
    'counts a successful %s load when checking freshness on visibility changes',
    async (source) => {
      const pending = deferred<string>();
      const loader = vi
        .fn<AsyncLoader<string>>()
        .mockResolvedValueOnce('server')
        .mockImplementationOnce(() => pending.promise)
        .mockResolvedValue('server');
      const { result, rerender } = await mount(loader, 1000);
      await act(async () => {
        changeVisibility('hidden');
        await vi.advanceTimersByTimeAsync(1500);
      });
      await act(async () => {
        if (source === 'invalidation') invalidateDomains(['sites']);
        else if (source === 'manual reload') void result.current.reload({ silent: true });
        else if (source === 'resource key')
          rerender('b');
        else persistAuthSession(undefined, 'token-b');
      });
      await act(async () => {
        changeVisibility('visible');
      });
      expect(loader).toHaveBeenCalledTimes(2);
      await act(async () => {
        pending.resolve('server');
        await pending.promise;
      });
      await act(async () => {
        changeVisibility('hidden');
        changeVisibility('visible');
      });
      expect(loader).toHaveBeenCalledTimes(2);
    },
  );

  it('does not let an aborted old result postpone a stale resource refresh', async () => {
    visibility = 'hidden';
    const pending = deferred<string>();
    const loader = vi
      .fn<AsyncLoader<string>>()
      .mockImplementationOnce(() => pending.promise)
      .mockResolvedValue('current');
    const { result, rerender } = await mount(loader, 1000);
    await act(async () => {
      rerender('b');
    });
    expect(loader.mock.calls[0][0].aborted).toBe(true);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1000);
      pending.resolve('old');
      await pending.promise;
    });
    expect(result.current.data).toBe('current');
    await act(async () => {
      changeVisibility('visible');
    });
    expect(loader).toHaveBeenCalledTimes(3);
  });

  it('keeps polling single-flight, stops when hidden, and cleans visibility listeners', async () => {
    const add = vi.spyOn(document, 'addEventListener');
    const remove = vi.spyOn(document, 'removeEventListener');
    const pending = deferred<string>();
    const loader = vi
      .fn<AsyncLoader<string>>()
      .mockImplementationOnce(() => pending.promise)
      .mockResolvedValue('next');
    const { unmount } = await mount(loader, 1000);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(5000);
    });
    expect(loader).toHaveBeenCalledOnce();
    await act(async () => {
      pending.resolve('initial');
      await pending.promise;
    });
    await act(async () => {
      changeVisibility('hidden');
      await vi.advanceTimersByTimeAsync(3000);
    });
    expect(loader).toHaveBeenCalledOnce();
    await act(async () => {
      changeVisibility('visible');
    });
    expect(loader).toHaveBeenCalledTimes(2);
    unmount();
    expect(remove).toHaveBeenCalledWith(
      'visibilitychange',
      expect.any(Function),
    );
    const visibilityListeners = ([event]: [string, ...unknown[]]) => event === 'visibilitychange';
    expect(remove.mock.calls.filter(visibilityListeners)).toEqual(add.mock.calls.filter(visibilityListeners));
    expect(vi.getTimerCount()).toBe(0);
    await act(async () => {
      document.dispatchEvent(new Event('visibilitychange'));
      await vi.advanceTimersByTimeAsync(3000);
    });
    expect(loader).toHaveBeenCalledTimes(2);
  });
});
