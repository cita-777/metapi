import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { probeSiteSpeeds } from './siteSpeedProbe.js';

const sites = Array.from({ length: 9 }, (_, i) => ({ url: `/site-${i}` }));

describe('probeSiteSpeeds', () => {
  beforeEach(() => { vi.useFakeTimers(); });
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.useRealTimers();
  });

  it.each([[undefined, 4], [2, 2], [8, 4]])('limits concurrency with option %s', async (concurrency, limit) => {
    let active = 0;
    let peak = 0;
    const responses: Array<() => void> = [];
    const fetch = vi.fn(async () => {
      peak = Math.max(peak, ++active);
      await new Promise<void>((resolve) => responses.push(resolve));
      active--;
      return { type: 'opaque', ok: false };
    });
    vi.stubGlobal('fetch', fetch);
    const onResult = vi.fn();
    const pending = probeSiteSpeeds(sites, { signal: new AbortController().signal, concurrency, onResult });
    expect(fetch).toHaveBeenCalledTimes(limit);
    expect(fetch).toHaveBeenCalledWith('/site-0/v1/models', expect.objectContaining({ method: 'GET', mode: 'no-cors' }));
    // 分批完成当前请求，每批只推进虚拟时钟。
    for (let i = 0; i < sites.length; i += limit) {
      expect(responses).toHaveLength(Math.min(limit, sites.length - i));
      vi.advanceTimersByTime(20);
      responses.splice(0).forEach(resolve => resolve());
      await vi.advanceTimersByTimeAsync(0);
    }
    await pending;
    expect(peak).toBe(limit);
    expect(onResult).toHaveBeenCalledTimes(sites.length);
    sites.forEach((_, index) => expect(onResult).toHaveBeenCalledWith(index, { status: 'done', ms: 20 }));
    expect(vi.getTimerCount()).toBe(0);
  });

  it('aborts each timed out site and gives the next one its own deadline', async () => {
    const fetch = vi.fn().mockImplementation(() => new Promise(() => {}));
    vi.stubGlobal('fetch', fetch);
    const onResult = vi.fn();
    const pending = probeSiteSpeeds(sites.slice(0, 2), {
      signal: new AbortController().signal, concurrency: 1, timeoutMs: 50, onResult,
    });
    await vi.advanceTimersByTimeAsync(50);
    expect(fetch.mock.calls[0][1].signal.aborted).toBe(true);
    expect(fetch.mock.calls[1][1].signal.aborted).toBe(false);
    expect(onResult).toHaveBeenCalledExactlyOnceWith(0, { status: 'timeout' });
    await vi.advanceTimersByTimeAsync(50);
    await pending;
    expect(onResult).toHaveBeenLastCalledWith(1, { status: 'timeout' });
    expect(vi.getTimerCount()).toBe(0);
  });

  it('aborts active requests without publishing results or starting queued sites', async () => {
    const fetch = vi.fn().mockImplementation(() => new Promise(() => {}));
    vi.stubGlobal('fetch', fetch);
    const controller = new AbortController();
    const onResult = vi.fn();
    const pending = probeSiteSpeeds(sites, { signal: controller.signal, onResult });
    controller.abort();
    await pending;
    expect(fetch).toHaveBeenCalledTimes(4);
    for (const [, options] of fetch.mock.calls) expect(options.signal.aborted).toBe(true);
    expect(onResult).not.toHaveBeenCalled();
    expect(vi.getTimerCount()).toBe(0);
  });

  it('publishes network and HTTP failures independently and continues probing', async () => {
    vi.stubGlobal('fetch', vi.fn()
      .mockRejectedValueOnce(new Error('offline'))
      .mockResolvedValueOnce({ ok: false, type: 'basic' })
      .mockResolvedValueOnce({ ok: true }));
    const onResult = vi.fn();
    await probeSiteSpeeds(sites.slice(0, 3), { signal: new AbortController().signal, concurrency: 1, onResult });
    expect(onResult.mock.calls).toEqual([
      [0, { status: 'failed' }],
      [1, { status: 'failed' }],
      [2, { status: 'done', ms: 0 }],
    ]);
    expect(vi.getTimerCount()).toBe(0);
  });

  it('aborts the per-probe signal after headers arrive before starting the next site', async () => {
    const observedSignals: AbortSignal[] = [];
    const fetch = vi.fn(async (_url: string, init: { signal: AbortSignal }) => {
      for (const prev of observedSignals) expect(prev.aborted).toBe(true);
      observedSignals.push(init.signal);
      return { type: 'opaque', ok: false };
    });
    vi.stubGlobal('fetch', fetch);
    const onResult = vi.fn();
    await probeSiteSpeeds(sites.slice(0, 2), { signal: new AbortController().signal, concurrency: 1, onResult });
    expect(observedSignals).toHaveLength(2);
    for (const sig of observedSignals) expect(sig.aborted).toBe(true);
    expect(onResult.mock.calls).toEqual([
      [0, { status: 'done', ms: 0 }],
      [1, { status: 'done', ms: 0 }],
    ]);
  });

  it('works when AbortSignal.any is unavailable (e.g. older Safari)', async () => {
    const originalAny = AbortSignal.any;
    Object.defineProperty(AbortSignal, 'any', { value: undefined, configurable: true, writable: true });
    try {
      const parent = new AbortController();
      vi.stubGlobal('fetch', vi.fn(async (_url: string, init: { signal: AbortSignal }) => {
        expect(init.signal.aborted).toBe(false);
        return { type: 'opaque', ok: false };
      }));
      const onResult = vi.fn();
      await probeSiteSpeeds(sites.slice(0, 1), { signal: parent.signal, onResult });
      expect(onResult).toHaveBeenCalledWith(0, { status: 'done', ms: 0 });
    } finally {
      Object.defineProperty(AbortSignal, 'any', { value: originalAny, configurable: true, writable: true });
    }
  });
});
