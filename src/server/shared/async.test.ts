import { describe, expect, it, vi } from 'vitest';
import { mapWithConcurrency, withTimeout } from './async.js';

describe('共享并发与超时', () => {
  it('按并发上限执行并按输入顺序返回', async () => {
    let active = 0;
    let peak = 0;
    const completions: Array<() => void> = [];
    const result = mapWithConcurrency([1, 2, 3], 2, async (value) => {
      active += 1;
      peak = Math.max(peak, active);
      await new Promise<void>((resolve) => completions.push(resolve));
      active -= 1;
      return value * 10;
    });
    expect(completions).toHaveLength(2);
    completions[1]();
    await vi.waitFor(() => expect(completions).toHaveLength(3));
    completions[2]();
    completions[0]();
    expect(await result).toEqual([10, 20, 30]);
    expect(peak).toBe(2);
  });

  it('仅在超时后的迟到结算时清理一次', async () => {
    vi.useFakeTimers();
    try {
      let settle!: () => void;
      const onLateSettlement = vi.fn();
      const request = new Promise<void>((resolve) => { settle = resolve; });
      const timeout = withTimeout(() => request, 10, 'timeout', { onLateSettlement });
      const rejected = expect(timeout).rejects.toThrow('timeout');
      await vi.advanceTimersByTimeAsync(10);
      await rejected;
      expect(onLateSettlement).not.toHaveBeenCalled();
      settle();
      await request;
      expect(onLateSettlement).toHaveBeenCalledTimes(1);

      await withTimeout(() => Promise.resolve('ok'), 10, 'timeout', { onLateSettlement });
      expect(onLateSettlement).toHaveBeenCalledTimes(1);
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });
});
