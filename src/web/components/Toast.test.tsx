// @vitest-environment jsdom
import { act, StrictMode, useEffect, useRef } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ToastProvider, useToast } from './Toast.js';

function Reminder() {
  const toast = useToast();
  const sent = useRef(false);
  useEffect(() => {
    if (sent.current) return;
    sent.current = true;
    toast.info('首次提醒');
  }, [toast]);
  return <button onClick={() => toast.success('已完成')}>发送</button>;
}

describe('ToastProvider lifecycle', () => {
  let host: HTMLDivElement;
  let root: Root;

  beforeEach(async () => {
    vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
    vi.useFakeTimers();
    host = document.createElement('div');
    root = createRoot(host);
    await act(async () => {
      root.render(<StrictMode><ToastProvider><Reminder /></ToastProvider></StrictMode>);
    });
  });

  afterEach(() => {
    act(() => root.unmount());
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it('keeps independent deadlines when StrictMode replays effects and new toasts arrive', () => {
    expect(host.querySelector('[aria-live="polite"]')?.textContent).toBe('首次提醒');
    act(() => { vi.advanceTimersByTime(1000); });
    act(() => host.querySelector('button')!.click());
    act(() => { vi.advanceTimersByTime(2200); });
    expect(host.querySelector('[role="status"]')?.textContent).toBe('首次提醒已完成');
    act(() => { vi.advanceTimersByTime(250); });
    expect(host.querySelector('[role="button"]')?.textContent).toBe('已完成');
    act(() => { vi.advanceTimersByTime(750); });
    act(() => { vi.advanceTimersByTime(250); });
    expect(host.querySelector('[role="button"]')).toBeNull();
  });

  it('dismisses once from the keyboard and cancels both timer phases on unmount', () => {
    act(() => host.querySelector('button')!.click());
    const first = host.querySelector<HTMLElement>('[role="button"]')!;
    act(() => { first.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true })); });
    act(() => { vi.advanceTimersByTime(125); });
    act(() => first.click());
    act(() => { vi.advanceTimersByTime(125); });
    expect(host.querySelector('[role="status"]')?.textContent).toBe('已完成');
    act(() => host.querySelector('button')!.click());
    act(() => host.querySelector<HTMLElement>('[role="button"]')!.click());
    expect(vi.getTimerCount()).toBe(2);
    act(() => root.render(null));
    expect(vi.getTimerCount()).toBe(0);
  });
});
