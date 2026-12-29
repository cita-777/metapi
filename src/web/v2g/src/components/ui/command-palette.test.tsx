// @vitest-environment jsdom
import { act, render } from '@testing-library/react';
import { setupBrowserTests } from '../../testing/browser';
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

setupBrowserTests();

let previousClass: string;

beforeEach(async () => {
  previousClass = document.documentElement.className;
  persistAuthSession(localStorage, 'test-token');
  vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input);
    const data = url.includes('settings.workspace') ? { workspaceName: 'Metapi' } : { masked: 'test****' };
    return Response.json({ result: { data } });
  }));
  window.history.replaceState(null, '', '/about');
  await act(async () => { render(<App />); });
});

afterEach(() => {
  document.documentElement.className = previousClass;
  document.documentElement.removeAttribute('data-theme');
  document.documentElement.removeAttribute('data-palette');
  document.documentElement.removeAttribute('data-clarity');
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
  expect(picker.getAttribute('aria-expanded')).toBe('true');
  expect(dark.getAttribute('aria-selected')).toBe('true');

  const ocean = Array.from(document.querySelectorAll<HTMLButtonElement>('button[aria-pressed]')).find((option) => option.textContent?.includes('深海蔚蓝'))!;
  await act(async () => ocean.click());
  expect(ocean.getAttribute('aria-pressed')).toBe('true');
  expect(picker.getAttribute('aria-label')).toContain('深海蔚蓝');
  expect(localStorage.getItem('metapi:corbel:palette')).toBe('ocean');
  expect(dark.getAttribute('aria-selected')).toBe('true');

  const system = Array.from(document.querySelectorAll<HTMLButtonElement>('[role="tab"]')).find((tab) => tab.textContent?.trim() === '跟随系统')!;
  await act(async () => system.click());
  expect(dark.getAttribute('aria-selected')).toBe('false');
  expect(system.getAttribute('aria-selected')).toBe('true');
  expect(localStorage.getItem('theme_mode')).toBe('system');
});
