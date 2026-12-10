import { StrictMode } from 'react';
import { act, create } from 'react-test-renderer';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  getAuthSession,
  persistAuthSession,
  clearAuthSession,
} from '../../../authSession';
import type {
  AsyncLoader,
  AsyncResource,
} from '../../../components/useAsyncResource';
import { invalidateDomains, useDomainResource } from './domainResources';

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((accept) => {
    resolve = accept;
  });
  return { promise, resolve };
}
let latest: AsyncResource<string>;
let root: ReturnType<typeof create> | undefined;
function Harness({
  loader,
  resourceKey = 'a',
  pollIntervalMs,
}: {
  loader: AsyncLoader<string>;
  resourceKey?: string;
  pollIntervalMs?: number;
}) {
  latest = useDomainResource(['sites', 'accounts'], loader, {
    resourceKey,
    pollIntervalMs,
  });
  return null;
}

describe('domain resource lifecycle', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(0);
    vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
    const values = new Map<string, string>();
    vi.stubGlobal('localStorage', {
      getItem: (key: string) => values.get(key) ?? null,
      setItem: (key: string, value: string) => {
        values.set(key, value);
      },
      removeItem: (key: string) => {
        values.delete(key);
      },
    });
    persistAuthSession(undefined, 'token-a');
  });
  afterEach(async () => {
    await act(async () => {
      root?.unmount();
      root = undefined;
    });
    vi.useRealTimers();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('only loads authenticated resources and cleans StrictMode bootstrap', async () => {
    clearAuthSession();
    const loader = vi.fn<AsyncLoader<string>>().mockResolvedValue('server');
    await act(async () => {
      root = create(
        <StrictMode>
          <Harness loader={loader} />
        </StrictMode>,
      );
    });
    expect(loader).not.toHaveBeenCalled();
    expect(latest.status).toBe('idle');
    await act(async () => {
      persistAuthSession(undefined, 'token');
    });
    expect(loader).toHaveBeenCalledOnce();
    expect(latest.data).toBe('server');
  });

  it('cancels a changed resource key and rejects its late result', async () => {
    const first = deferred<string>();
    const loader = vi
      .fn<AsyncLoader<string>>()
      .mockImplementationOnce(() => first.promise)
      .mockResolvedValue('b');
    await act(async () => {
      root = create(<Harness loader={loader} />);
    });
    await act(async () => {
      root?.update(<Harness loader={loader} resourceKey="b" />);
    });
    expect(loader.mock.calls[0][0].aborted).toBe(true);
    await act(async () => {
      first.resolve('a');
      await first.promise;
    });
    expect(latest.data).toBe('b');
  });

  it('drops protected state on logout and ignores invalidation from the previous identity', async () => {
    const pending = deferred<string>();
    const loader = vi
      .fn<AsyncLoader<string>>()
      .mockResolvedValueOnce('private-a')
      .mockImplementationOnce(() => pending.promise)
      .mockResolvedValue('private-b');
    await act(async () => {
      root = create(<Harness loader={loader} />);
    });
    const previous = getAuthSession();
    await act(async () => {
      void latest.reload({ silent: true });
      clearAuthSession();
    });
    expect(latest.data).toBeNull();
    expect(loader.mock.calls[1][0].aborted).toBe(true);
    await act(async () => {
      persistAuthSession(undefined, 'token-b');
    });
    expect(latest.data).toBe('private-b');
    await act(async () => {
      invalidateDomains(['sites'], previous);
      pending.resolve('late-a');
      await pending.promise;
    });
    expect(latest.data).toBe('private-b');
    expect(loader).toHaveBeenCalledTimes(3);
  });

  it('silently refreshes named domains and leaves unrelated resources alone', async () => {
    const refresh = deferred<string>();
    const loader = vi
      .fn<AsyncLoader<string>>()
      .mockResolvedValueOnce('old')
      .mockImplementationOnce(() => refresh.promise);
    await act(async () => {
      root = create(<Harness loader={loader} />);
    });
    await act(async () => {
      invalidateDomains(['usage']);
    });
    expect(loader).toHaveBeenCalledOnce();
    await act(async () => {
      invalidateDomains(['sites', 'accounts']);
    });
    expect(latest.data).toBe('old');
    expect(latest.refreshing).toBe(true);
    expect(loader).toHaveBeenCalledTimes(2);
    await act(async () => {
      refresh.resolve('new');
      await refresh.promise;
    });
    expect(latest.data).toBe('new');
  });

  it.each([
    { interval: 2000, toggleDelay: 200 },
    { interval: 60_000, toggleDelay: 2000 },
  ])('does not refresh fresh data on repeated visibility changes with a $interval ms interval', async ({ interval, toggleDelay }) => {
    const page = Object.assign(new EventTarget(), {
      visibilityState: 'visible',
    });
    vi.stubGlobal('document', page);
    const loader = vi.fn<AsyncLoader<string>>().mockResolvedValue('server');
    await act(async () => {
      root = create(<Harness loader={loader} pollIntervalMs={interval} />);
    });
    for (let index = 0; index < 7; index += 1) {
      await act(async () => {
        page.visibilityState = 'hidden';
        page.dispatchEvent(new Event('visibilitychange'));
        await vi.advanceTimersByTimeAsync(toggleDelay);
        page.visibilityState = 'visible';
        page.dispatchEvent(new Event('visibilitychange'));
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
      page.visibilityState = 'hidden';
      page.dispatchEvent(new Event('visibilitychange'));
      await vi.advanceTimersByTimeAsync(100);
      page.visibilityState = 'visible';
      page.dispatchEvent(new Event('visibilitychange'));
    });
    expect(loader).toHaveBeenCalledTimes(2);
  });

  it.each([1000, 3000])('refreshes exactly once when returning after %i ms hidden with a 1000 ms interval', async (hiddenMs) => {
    const page = Object.assign(new EventTarget(), {
      visibilityState: 'visible',
    });
    vi.stubGlobal('document', page);
    const loader = vi.fn<AsyncLoader<string>>().mockResolvedValue('server');
    await act(async () => {
      root = create(<Harness loader={loader} pollIntervalMs={1000} />);
    });
    await act(async () => {
      page.visibilityState = 'hidden';
      page.dispatchEvent(new Event('visibilitychange'));
      await vi.advanceTimersByTimeAsync(hiddenMs);
    });
    expect(loader).toHaveBeenCalledOnce();
    await act(async () => {
      page.visibilityState = 'visible';
      page.dispatchEvent(new Event('visibilitychange'));
      page.dispatchEvent(new Event('visibilitychange'));
    });
    expect(loader).toHaveBeenCalledTimes(2);
    expect(loader.mock.calls[1][1]).toEqual({ silent: true, forceRefresh: false });
    await act(async () => {
      page.visibilityState = 'hidden';
      page.dispatchEvent(new Event('visibilitychange'));
      page.visibilityState = 'visible';
      page.dispatchEvent(new Event('visibilitychange'));
    });
    expect(loader).toHaveBeenCalledTimes(2);
  });

  it.each(['invalidation', 'manual reload', 'resource key', 'auth session'] as const)(
    'counts a successful %s load when checking freshness on visibility changes',
    async (source) => {
      const page = Object.assign(new EventTarget(), {
        visibilityState: 'visible',
      });
      vi.stubGlobal('document', page);
      const pending = deferred<string>();
      const loader = vi
        .fn<AsyncLoader<string>>()
        .mockResolvedValueOnce('server')
        .mockImplementationOnce(() => pending.promise)
        .mockResolvedValue('server');
      await act(async () => {
        root = create(<Harness loader={loader} pollIntervalMs={1000} />);
      });
      await act(async () => {
        page.visibilityState = 'hidden';
        page.dispatchEvent(new Event('visibilitychange'));
        await vi.advanceTimersByTimeAsync(1500);
      });
      await act(async () => {
        if (source === 'invalidation') invalidateDomains(['sites']);
        else if (source === 'manual reload') void latest.reload({ silent: true });
        else if (source === 'resource key')
          root?.update(<Harness loader={loader} resourceKey="b" pollIntervalMs={1000} />);
        else persistAuthSession(undefined, 'token-b');
      });
      await act(async () => {
        page.visibilityState = 'visible';
        page.dispatchEvent(new Event('visibilitychange'));
      });
      expect(loader).toHaveBeenCalledTimes(2);
      await act(async () => {
        pending.resolve('server');
        await pending.promise;
      });
      await act(async () => {
        page.visibilityState = 'hidden';
        page.dispatchEvent(new Event('visibilitychange'));
        page.visibilityState = 'visible';
        page.dispatchEvent(new Event('visibilitychange'));
      });
      expect(loader).toHaveBeenCalledTimes(2);
    },
  );

  it('does not let an aborted old result postpone a stale resource refresh', async () => {
    const page = Object.assign(new EventTarget(), {
      visibilityState: 'hidden',
    });
    vi.stubGlobal('document', page);
    const pending = deferred<string>();
    const loader = vi
      .fn<AsyncLoader<string>>()
      .mockImplementationOnce(() => pending.promise)
      .mockResolvedValue('current');
    await act(async () => {
      root = create(<Harness loader={loader} pollIntervalMs={1000} />);
    });
    await act(async () => {
      root?.update(<Harness loader={loader} resourceKey="b" pollIntervalMs={1000} />);
    });
    expect(loader.mock.calls[0][0].aborted).toBe(true);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1000);
      pending.resolve('old');
      await pending.promise;
    });
    expect(latest.data).toBe('current');
    await act(async () => {
      page.visibilityState = 'visible';
      page.dispatchEvent(new Event('visibilitychange'));
    });
    expect(loader).toHaveBeenCalledTimes(3);
  });

  it('keeps polling single-flight, stops when hidden, and cleans visibility listeners', async () => {
    const page = Object.assign(new EventTarget(), {
      visibilityState: 'visible',
    });
    const add = vi.spyOn(page, 'addEventListener');
    const remove = vi.spyOn(page, 'removeEventListener');
    vi.stubGlobal('document', page);
    const pending = deferred<string>();
    const loader = vi
      .fn<AsyncLoader<string>>()
      .mockImplementationOnce(() => pending.promise)
      .mockResolvedValue('next');
    await act(async () => {
      root = create(<Harness loader={loader} pollIntervalMs={1000} />);
    });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(5000);
    });
    expect(loader).toHaveBeenCalledOnce();
    await act(async () => {
      pending.resolve('initial');
      await pending.promise;
    });
    page.visibilityState = 'hidden';
    await act(async () => {
      page.dispatchEvent(new Event('visibilitychange'));
      await vi.advanceTimersByTimeAsync(3000);
    });
    expect(loader).toHaveBeenCalledOnce();
    page.visibilityState = 'visible';
    await act(async () => {
      page.dispatchEvent(new Event('visibilitychange'));
    });
    expect(loader).toHaveBeenCalledTimes(2);
    await act(async () => {
      root?.unmount();
      root = undefined;
    });
    expect(remove).toHaveBeenCalledWith(
      'visibilitychange',
      expect.any(Function),
    );
    expect(remove.mock.calls).toEqual(add.mock.calls);
    expect(vi.getTimerCount()).toBe(0);
    await act(async () => {
      page.dispatchEvent(new Event('visibilitychange'));
      await vi.advanceTimersByTimeAsync(3000);
    });
    expect(loader).toHaveBeenCalledTimes(2);
  });
});
