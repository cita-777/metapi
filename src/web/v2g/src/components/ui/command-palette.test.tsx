// @vitest-environment jsdom
import { act } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { App } from '../../App';
import { toast } from './toast';
import { persistAuthSession } from '../../../../authSession';

vi.hoisted(() => vi.stubGlobal('CSS', { supports: () => false, escape: (value: string) => value }));

// 使用真实认证壳与快捷键/弹层；只隔离认证端点及吉祥物 canvas。
vi.mock('@/components/shared/PiMascot', async (importOriginal) => ({
  ...await importOriginal<typeof import('@/components/shared/PiMascot')>(),
  PiMascot: () => null,
  PiButton: () => null,
}));

let host: HTMLDivElement;
let root: Root;
let previousClass: string;

beforeEach(async () => {
  vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
  const storage = new Map<string, string>();
  vi.stubGlobal('localStorage', {
    getItem: (key: string) => storage.get(key) ?? null,
    setItem: (key: string, value: string) => { storage.set(key, value); },
    removeItem: (key: string) => { storage.delete(key); },
    clear: () => storage.clear(),
  });
  vi.stubGlobal('CSS', { supports: () => false, escape: (value: string) => value });
  vi.stubGlobal('SVGGeometryElement', window.SVGElement);
  if (!Element.prototype.animate) {
    Element.prototype.animate = (() => {
      const anim = {
        finished: Promise.resolve(),
        // 立即完成的桩必须同步 playState，避免被当成仍在运行的标签动画。
        playState: 'finished',
        cancel() {},
        finish() {},
        pause() {},
        play() {},
        addEventListener() {},
        removeEventListener() {},
        onfinish: null as (() => void) | null,
      };
      queueMicrotask(() => anim.onfinish?.());
      return anim;
    }) as unknown as typeof Element.prototype.animate;
  }
  if (!Element.prototype.getAnimations) {
    Element.prototype.getAnimations = () => [];
  }
  vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} });
  vi.stubGlobal('matchMedia', (query: string) => ({
    matches: false,
    media: query, onchange: null,
    addListener() {}, removeListener() {}, addEventListener() {}, removeEventListener() {}, dispatchEvent: () => true,
  }));
  vi.spyOn(window, 'scrollTo').mockImplementation(() => {});
  previousClass = document.documentElement.className;
  localStorage.clear();
  localStorage.setItem('app_language', 'zh');
  persistAuthSession(localStorage, 'test-token');
  vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input);
    const data = url.includes('settings.workspace') ? { workspaceName: 'Metapi' } : { masked: 'test****' };
    return Response.json({ result: { data } });
  }));
  window.history.replaceState(null, '', '/about');
  host = document.createElement('div');
  document.body.appendChild(host);
  root = createRoot(host);
  await act(async () => {
    root.render(<App />);
    await Promise.resolve();
  });
});

afterEach(async () => {
  await act(async () => root.unmount());
  host.remove();
  document.documentElement.className = previousClass;
  document.documentElement.removeAttribute('data-theme');
  document.documentElement.removeAttribute('data-palette');
  document.documentElement.removeAttribute('data-clarity');
  localStorage.clear();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

async function hotkey(extra: KeyboardEventInit = {}) {
  await act(async () => {
    window.dispatchEvent(new KeyboardEvent('keydown', {
      key: 'k', metaKey: true, bubbles: true, cancelable: true, ...extra,
    }));
    if (!extra.isComposing && extra.keyCode !== 229) {
      await import('@/components/shared/GlobalCommandPalette');
    }
  });
}

function paletteInput() {
  return document.querySelector<HTMLInputElement>('input[aria-label="搜索页面与操作"]');
}

async function settleLazyPalette() {
  // lazy import 在下一轮任务完成，不依赖固定的网络或计时延迟。
  await vi.waitFor(async () => {
    await act(async () => {});
    expect(paletteInput()).not.toBeNull();
  });
}

it('首次快捷键加载命令面板，重复快捷键关闭；IME 组合输入不打开', async () => {
  await hotkey({ isComposing: true });
  expect(paletteInput()).toBeNull();
  await hotkey({ keyCode: 229 });
  expect(paletteInput()).toBeNull();
  await hotkey();
  await settleLazyPalette();
  expect(document.querySelectorAll('[role="dialog"]')).toHaveLength(1);
  await hotkey();
  expect(paletteInput()).toBeNull();
  await hotkey({ metaKey: false, ctrlKey: true });
  await settleLazyPalette();
  expect(document.querySelectorAll('[role="dialog"]')).toHaveLength(1);
});

it('Toast 不阻止快捷键，已有模态说明面板会阻止另开命令面板', async () => {
  await act(async () => { toast.success('保存成功'); });
  expect(document.body.textContent).toContain('保存成功');
  await hotkey();
  await settleLazyPalette();
  await hotkey();
  const info = document.querySelector<HTMLButtonElement>('button[aria-label="当前会话"]')!;
  await act(async () => info.click());
  expect(document.querySelector('button[aria-label="关闭会话信息"]')).not.toBeNull();
  await hotkey();
  expect(paletteInput()).toBeNull();
  const close = document.querySelector<HTMLButtonElement>('button[aria-label="关闭会话信息"]')!;
  await act(async () => close.click());
  await vi.waitFor(() => {
    expect(document.querySelector('[data-workbench-modal]')).toBeNull();
  });
  await hotkey();
  await settleLazyPalette();
});

it('主题选择、顶栏切换与持久化使用同一个外观状态', async () => {
  const picker = document.querySelector<HTMLButtonElement>('button[aria-label^="主题配色："]')!;
  await act(async () => picker.click());
  expect(document.querySelector('[role="dialog"][aria-label="主题配色"]')).not.toBeNull();
  expect(document.querySelector('[role="tablist"][aria-label="外观模式"]')).not.toBeNull();
  const dark = Array.from(document.querySelectorAll<HTMLButtonElement>('[role="tab"]')).find((tab) => tab.textContent?.trim() === '深色')!;
  await act(async () => dark.click());
  expect(localStorage.getItem('theme_mode')).toBe('dark');
  expect(document.documentElement.classList.contains('dark')).toBe(true);
  expect(dark.getAttribute('aria-selected')).toBe('true');

  const ocean = Array.from(document.querySelectorAll<HTMLButtonElement>('button[aria-pressed]')).find((option) => option.textContent?.includes('深海蔚蓝'))!;
  await act(async () => ocean.click());
  expect(document.documentElement.getAttribute('data-palette')).toBe('ocean');
  expect(localStorage.getItem('metapi:corbel:palette')).toBe('ocean');
  expect(dark.getAttribute('aria-selected')).toBe('true');

  const system = Array.from(document.querySelectorAll<HTMLButtonElement>('[role="tab"]')).find((tab) => tab.textContent?.trim() === '跟随系统')!;
  await act(async () => system.click());
  expect(document.documentElement.classList.contains('dark')).toBe(false);
  expect(system.getAttribute('aria-selected')).toBe('true');
  expect(localStorage.getItem('theme_mode')).toBe('system');
});
