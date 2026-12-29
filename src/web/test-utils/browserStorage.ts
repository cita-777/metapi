import { vi } from 'vitest';

declare const jsdom: { window: Window };

// Node 的同名全局不属于当前页面。测试使用本次 jsdom 实例自己的存储。
export function resetBrowserStorage(initial: Record<string, string> = {}) {
  vi.stubGlobal('localStorage', jsdom.window.localStorage);
  localStorage.clear();
  for (const [key, value] of Object.entries(initial)) localStorage.setItem(key, value);
}
