// @vitest-environment jsdom
import { act, StrictMode } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  useAsyncResource,
  type AsyncLoader,
  type AsyncResource,
  type UseAsyncResourceOptions,
} from './useAsyncResource.js';

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((done) => { resolve = done; });
  return { promise, resolve };
}

describe('useAsyncResource', () => {
  let root: Root;
  let mounted = false;
  let latest!: AsyncResource<string>;

  function Harness({ loader, options }: { loader: AsyncLoader<string>; options?: UseAsyncResourceOptions<string> }) {
    latest = useAsyncResource(loader, { autoLoad: false, ...options });
    return null;
  }

  const render = (loader: AsyncLoader<string>, options?: UseAsyncResourceOptions<string>) => act(async () => {
    mounted = true;
    root.render(<StrictMode><Harness loader={loader} options={options} /></StrictMode>);
  });
  const unmount = () => {
    mounted = false;
    act(() => root.unmount());
  };

  beforeEach(() => {
    vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
    root = createRoot(document.createElement('div'));
  });

  afterEach(() => {
    if (mounted) unmount();
    vi.unstubAllGlobals();
  });

  it('aborts the previous request and ignores its late result', async () => {
    const first = deferred<string>();
    const second = deferred<string>();
    const signals: AbortSignal[] = [];
    await render((signal) => {
      signals.push(signal);
      return signals.length === 1 ? first.promise : second.promise;
    });

    let stale!: Promise<string | undefined>;
    let fresh!: Promise<string | undefined>;
    await act(async () => {
      stale = latest.reload();
      fresh = latest.reload();
    });
    expect(signals.map((signal) => signal.aborted)).toEqual([true, false]);

    await act(async () => {
      first.resolve('stale');
      second.resolve('fresh');
      await Promise.all([stale, fresh]);
    });
    await expect(stale).resolves.toBeUndefined();
    expect(latest).toMatchObject({ data: 'fresh', error: null, errorKind: 'none', status: 'ready' });
  });

  it('keeps data visible during a silent refresh and dedupes polling calls', async () => {
    const calls: Array<ReturnType<typeof deferred<string>>> = [];
    await render(() => {
      const call = deferred<string>();
      calls.push(call);
      return call.promise;
    });
    await act(async () => {
      const request = latest.reload();
      calls[0].resolve('cached');
      await request;
    });

    let refresh!: Promise<string | undefined>;
    await act(async () => { refresh = latest.reload({ silent: true, dedupe: true }); });
    expect(latest).toMatchObject({ data: 'cached', loading: false, refreshing: true, status: 'ready' });
    expect(latest.reload({ silent: true, dedupe: true })).toBe(refresh);

    await act(async () => {
      calls[1].resolve('updated');
      await refresh;
    });
    expect(latest).toMatchObject({ data: 'updated', refreshing: false });
    expect(calls).toHaveLength(2);
  });

  it('classifies timeouts as errors but treats cancellation as a non-error', async () => {
    const onError = vi.fn();
    const loader = vi.fn<AsyncLoader<string>>()
      .mockRejectedValueOnce(new Error('请求超时（15s）'))
      .mockRejectedValueOnce(Object.assign(new Error('aborted'), { name: 'AbortError' }));
    await render(loader, { onError });

    await act(async () => { await latest.reload(); });
    expect(latest).toMatchObject({ errorKind: 'timeout', cancelled: false, status: 'error' });
    expect(latest.error?.message).toContain('超时');

    await act(async () => { await latest.reload(); });
    expect(latest).toMatchObject({ errorKind: 'abort', error: null, cancelled: true, status: 'idle' });
    expect(onError).toHaveBeenCalledTimes(1);
  });

  it('aborts in-flight work on unmount and never commits the late result', async () => {
    const pending = deferred<string>();
    let signal!: AbortSignal;
    await render((next) => {
      signal = next;
      return pending.promise;
    });
    let request!: Promise<string | undefined>;
    await act(async () => { request = latest.reload(); });

    unmount();
    expect(signal.aborted).toBe(true);
    pending.resolve('late');
    await expect(request).resolves.toBeUndefined();
  });

  it('starts exactly one automatic load under StrictMode', async () => {
    const loader = vi.fn<AsyncLoader<string>>().mockResolvedValue('ready');
    await render(loader, { autoLoad: true });
    await act(async () => { await Promise.resolve(); });

    expect(loader).toHaveBeenCalledTimes(1);
    expect(latest).toMatchObject({ data: 'ready', loading: false, status: 'ready' });
  });

  it('reset aborts the current request and discards loaded data', async () => {
    const signals: AbortSignal[] = [];
    const pending = deferred<string>();
    await render((signal) => {
      signals.push(signal);
      return signals.length === 1 ? Promise.resolve('secret') : pending.promise;
    });
    await act(async () => { await latest.reload(); });
    expect(latest.data).toBe('secret');

    let request!: Promise<string | undefined>;
    await act(async () => { request = latest.reload({ silent: true }); });
    await act(async () => { latest.reset(); });
    expect(signals[1].aborted).toBe(true);
    expect(latest).toMatchObject({
      data: null, loading: false, refreshing: false, error: null, errorKind: 'none', cancelled: false, status: 'idle',
    });

    await act(async () => {
      pending.resolve('late');
      await request;
    });
    expect(latest.data).toBeNull();
  });

  it('stays idle while disabled without inventing an abort state', async () => {
    const loader = vi.fn<AsyncLoader<string>>().mockResolvedValue('unused');
    await render(loader, { enabled: false, autoLoad: true });
    await act(async () => { await expect(latest.reload()).resolves.toBeUndefined(); });

    expect(loader).not.toHaveBeenCalled();
    expect(latest).toMatchObject({ loading: false, errorKind: 'none', cancelled: false, status: 'idle' });
  });
});
