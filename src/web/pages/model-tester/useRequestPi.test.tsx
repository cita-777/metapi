import { act, create, type ReactTestRenderer } from 'react-test-renderer';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { useRequestPi, REQUEST_PI_SUCCESS, REQUEST_PI_STOPPED } from './useRequestPi.js';

let current: ReturnType<typeof useRequestPi>;
function Harness() { current = useRequestPi(); return null; }
let root: ReactTestRenderer;
afterEach(() => { act(() => root?.unmount()); vi.useRealTimers(); });

describe('请求状态反馈', () => {
  it('does not infer success on mount and resets confirmed success after two seconds', () => {
    vi.useFakeTimers();
    act(() => { root = create(<Harness />); });
    expect(current.presentation.state).toBe('idle');
    act(() => { current.begin()(REQUEST_PI_SUCCESS); });
    expect(current.presentation.state).toBe('success');
    act(() => { vi.advanceTimersByTime(2_000); });
    expect(current.presentation.state).toBe('idle');
  });

  it('preserves cancellation and ignores a previous request completing after retry', () => {
    vi.useFakeTimers();
    act(() => { root = create(<Harness />); });
    let first!: ReturnType<typeof current.begin>;
    act(() => { first = current.begin(); });
    act(() => { current.reset(REQUEST_PI_STOPPED); first(REQUEST_PI_SUCCESS); });
    expect(current.presentation).toEqual(REQUEST_PI_STOPPED);
    act(() => { current.begin(); first(REQUEST_PI_SUCCESS); vi.advanceTimersByTime(3_000); });
    expect(current.presentation.state).toBe('working');
    act(() => { root.unmount(); });
    expect(vi.getTimerCount()).toBe(0);
  });
});
