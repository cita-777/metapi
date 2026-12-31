// @vitest-environment jsdom
import { act, cleanup, renderHook } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { useIsMobile } from './useIsMobile.js';

describe('useIsMobile', () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('没有 resize 监听器时仍能读出初始宽度', () => {
    vi.stubGlobal('innerWidth', 767);
    vi.stubGlobal('addEventListener', undefined);
    const { result } = renderHook(() => useIsMobile());
    expect(result.current).toBe(true);
  });

  it('断点切换时退订旧媒体查询，卸载后不再监听', () => {
    const first = Object.assign(new EventTarget(), { matches: true });
    const second = Object.assign(new EventTarget(), { matches: false });
    const removeFirst = vi.spyOn(first, 'removeEventListener');
    const removeSecond = vi.spyOn(second, 'removeEventListener');
    vi.stubGlobal('matchMedia', vi.fn().mockReturnValueOnce(first).mockReturnValueOnce(second));
    const { result, rerender, unmount } = renderHook((width) => useIsMobile(width), { initialProps: 768 });
    expect(result.current).toBe(true);
    rerender(600);
    expect(removeFirst).toHaveBeenCalledWith('change', expect.any(Function));
    expect(result.current).toBe(false);
    second.matches = true;
    act(() => { second.dispatchEvent(new Event('change')); });
    expect(result.current).toBe(true);
    unmount();
    expect(removeSecond).toHaveBeenCalledWith('change', expect.any(Function));
  });

  it('媒体查询只有注册方法时也能卸载', () => {
    vi.stubGlobal('matchMedia', () => ({ matches: true, addEventListener() {} }));
    const { result, unmount } = renderHook(() => useIsMobile());
    expect(result.current).toBe(true);
    unmount();
  });

  it('没有媒体查询时以 768px 为界，并在卸载时取消窗口监听', () => {
    vi.stubGlobal('innerWidth', 768);
    const add = vi.spyOn(window, 'addEventListener');
    const remove = vi.spyOn(window, 'removeEventListener');
    const { result, unmount } = renderHook(() => useIsMobile());
    expect(result.current).toBe(true);
    for (const width of [767, 769, 768]) {
      window.innerWidth = width;
      act(() => { window.dispatchEvent(new Event('resize')); });
      expect(result.current).toBe(width <= 768);
    }
    unmount();
    const listener = add.mock.calls.find(([event]) => event === 'resize')?.[1];
    expect(listener).toBeTypeOf('function');
    expect(remove).toHaveBeenCalledWith('resize', listener);
  });
});
