import { act as domAct, createElement, type ReactNode } from 'react';
import { createRoot } from 'react-dom/client';
import { act, create, type ReactTestInstance, type ReactTestRenderer } from 'react-test-renderer';
import { MemoryRouter } from 'react-router-dom';
import { onTestFinished, vi } from 'vitest';
import { ToastProvider } from '../components/Toast.js';

export function renderWithAct(...args: Parameters<typeof create>): ReactTestRenderer {
  let renderer!: ReactTestRenderer;
  act(() => { renderer = create(...args); });
  return renderer;
}

export function collectText(node: ReactTestInstance | null | undefined): string {
  return node?.children.map((child) =>
    typeof child === 'string' ? child : collectText(child),
  ).join('') ?? '';
}

export async function flushMicrotasks(turns: 2 | 3 = 2): Promise<void> {
  await act(async () => {
    for (let turn = 0; turn < turns; turn++) {
      await Promise.resolve();
    }
  });
}

export async function renderDom(element: ReactNode) {
  vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
  if (typeof globalThis.localStorage?.getItem !== 'function') {
    // Node 25 未配置存储文件时会遮住 jsdom 的 Storage。
    const items = new Map<string, string>();
    vi.stubGlobal('localStorage', {
      getItem: (key: string) => items.get(key) ?? null,
      setItem: (key: string, value: string) => { items.set(key, value); },
      removeItem: (key: string) => { items.delete(key); },
    });
  }
  const host = document.body.appendChild(document.createElement('div'));
  const root = createRoot(host);
  onTestFinished(async () => {
    await domAct(async () => root.unmount());
    host.remove();
    vi.unstubAllGlobals();
  });
  await domAct(async () => root.render(element));
  return host;
}

export function renderPage(element: ReactNode, path = '/') {
  const content = createElement(ToastProvider, { children: element });
  return renderDom(createElement(MemoryRouter, { initialEntries: [path] }, content));
}

export function buttonByText(container: ParentNode, text: string) {
  const button = Array.from(container.querySelectorAll('button'))
    .find((item) => item.textContent?.trim() === text);
  if (!button) throw new Error(`找不到按钮：${text}`);
  return button;
}

export async function resizeViewport(width: number) {
  vi.stubGlobal('innerWidth', width);
  await domAct(async () => { window.dispatchEvent(new Event('resize')); });
}

export function enclosingGrid(element: Element): HTMLElement {
  for (let parent = element.parentElement; parent; parent = parent.parentElement) {
    if (getComputedStyle(parent).display === 'grid') return parent;
  }
  throw new Error(`找不到网格容器：${element.outerHTML}`);
}

export function installStylesheet(css: string) {
  const style = document.createElement('style');
  style.textContent = css;
  document.head.append(style);
  onTestFinished(() => style.remove());
  return style.sheet!;
}
