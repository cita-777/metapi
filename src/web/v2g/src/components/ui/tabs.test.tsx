// @vitest-environment jsdom
import { act, type ReactNode } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { MotionGlobalConfig } from 'motion/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Tabs, TabsList, TabsTrigger } from './tabs';

vi.hoisted(() => vi.stubGlobal('CSS', { supports: () => false, escape: (value: string) => value }));
let host: HTMLDivElement;
let root: Root;
let resizeCallbacks: Array<() => void>;

beforeEach(() => {
  vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
  vi.stubGlobal('CSS', { supports: () => false, escape: (value: string) => value });
  vi.stubGlobal('matchMedia', (query: string) => ({
    matches: true, media: query, onchange: null,
    addListener() {}, removeListener() {}, addEventListener() {}, removeEventListener() {},
    dispatchEvent: () => true,
  }));
  resizeCallbacks = [];
  vi.stubGlobal('ResizeObserver', class {
    constructor(callback: () => void) { resizeCallbacks.push(callback); }
    observe() {}
    unobserve() {}
    disconnect() {}
  });
  MotionGlobalConfig.skipAnimations = true;
  host = document.createElement('div');
  document.body.appendChild(host);
  root = createRoot(host);
});

afterEach(async () => {
  await act(async () => root.unmount());
  host.remove();
  MotionGlobalConfig.skipAnimations = false;
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

async function render(node: ReactNode) {
  await act(async () => root.render(node));
  await nextFrame();
}

async function nextFrame() {
  await act(async () => { await new Promise(requestAnimationFrame); });
}

function tabs(value?: string, orientation: 'horizontal' | 'vertical' = 'horizontal') {
  return <Tabs value={value} defaultValue="first" orientation={orientation}>
    <TabsList><TabsTrigger value="first">通用</TabsTrigger><TabsTrigger value="last">管理员与维护</TabsTrigger></TabsList>
  </Tabs>;
}

describe('共享 Tabs 可达性', () => {
  it('受控选择、翻译与缩窄视口会露出选中项，且只滚动标签栏', async () => {
    await render(tabs('first'));
    const list = host.querySelector<HTMLDivElement>('[role="tablist"]')!;
    const items = host.querySelectorAll<HTMLButtonElement>('[role="tab"]');
    let width = 320;
    let labelWidth = 120;
    vi.spyOn(list, 'getBoundingClientRect').mockImplementation(() => ({ left: 0, right: width, width }) as DOMRect);
    items.forEach((item, index) => vi.spyOn(item, 'getBoundingClientRect').mockImplementation(() => ({
      left: 4 + index * 240 - list.scrollLeft,
      right: 4 + index * 240 + labelWidth - list.scrollLeft,
      width: labelWidth,
    }) as DOMRect));
    const scrollPage = vi.spyOn(window, 'scrollTo');
    host.scrollTop = 80;

    await render(tabs('last'));
    expect(list.scrollLeft).toBe(48);
    expect(items[1].getAttribute('aria-selected')).toBe('true');
    labelWidth = 180;
    await act(async () => { items[1].firstChild!.textContent = 'Admin and maintenance'; });
    await nextFrame();
    expect(list.scrollLeft).toBe(108);
    width = 240;
    await act(async () => { resizeCallbacks.forEach((callback) => callback()); });
    await nextFrame();
    expect(list.scrollLeft).toBe(188);
    await render(tabs('first'));
    expect(list.scrollLeft).toBe(0);
    expect(host.scrollTop).toBe(80);
    expect(scrollPage).not.toHaveBeenCalled();
  });

  it('左右键保留 Base UI 的焦点循环与自动选择', async () => {
    await render(tabs());
    const items = host.querySelectorAll<HTMLButtonElement>('[role="tab"]');
    await act(async () => items[0].focus());
    for (const [key, expected] of [['ArrowRight', 1], ['ArrowRight', 0], ['ArrowLeft', 1]] as const) {
      await act(async () => document.activeElement?.dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true })));
      expect(document.activeElement).toBe(items[expected]);
      expect(items[expected].getAttribute('aria-selected')).toBe('true');
    }
  });

  it('竖向模式把 orientation 传给原语，并保留上下键导航', async () => {
    await render(tabs(undefined, 'vertical'));
    const list = host.querySelector('[role="tablist"]')!;
    const items = host.querySelectorAll<HTMLButtonElement>('[role="tab"]');
    expect(list.getAttribute('aria-orientation')).toBe('vertical');
    await act(async () => {
      items[0].focus();
      items[0].dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true }));
    });
    expect(document.activeElement).toBe(items[1]);
    expect(items[1].getAttribute('aria-selected')).toBe('true');
  });
});
