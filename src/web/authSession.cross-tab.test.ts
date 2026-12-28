// @vitest-environment jsdom
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { api } from './api';
import { deferred } from './test-utils/deferred';
import {
  clearAuthSession,
  getAuthSession,
  getAuthToken,
  persistAuthSession,
} from './authSession';

declare const jsdom: { window: Window };

beforeEach(() => {
  vi.useFakeTimers();
  // Node 的同名全局不是浏览器 Storage，使用 Vitest 创建的真实 jsdom Storage。
  vi.stubGlobal('localStorage', jsdom.window.localStorage);
  localStorage.clear();
  persistAuthSession(undefined, 'token-a');
});

afterEach(() => {
  clearAuthSession();
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

it('cancels a raw stream on cross-tab identity change without a mounted app and releases its listener', async () => {
  const cancel = vi.fn();
  const body = new ReadableStream<Uint8Array>({ cancel });
  vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(body)));
  const removeListener = vi.spyOn(window, 'removeEventListener');
  const session = getAuthSession();
  const response = await api.testChatStream({ model: 'test', messages: [] });
  const reader = response.body!.getReader();
  const pending = reader.read().catch((error: Error) => error);

  localStorage.setItem('auth_token', 'token-b');
  window.dispatchEvent(new StorageEvent('storage', {
    key: 'auth_token',
    oldValue: 'token-a',
    newValue: 'token-b',
    storageArea: localStorage,
  }));

  expect(session.signal.aborted).toBe(true);
  await expect(pending).resolves.toMatchObject({ name: 'AbortError' });
  expect(getAuthToken()).toBe('token-b');
  expect(cancel).toHaveBeenCalledOnce();
  expect(body.locked).toBe(false);
  expect(removeListener).toHaveBeenCalledWith('storage', expect.any(Function));
  // 清空 jsdom 为 Storage 广播排队的零延迟任务；请求 deadline 仍应全部移除。
  await vi.advanceTimersByTimeAsync(0);
  expect(vi.getTimerCount()).toBe(0);
  reader.releaseLock();
});

it.each([200, 401, 403])('丢弃另一标签页切换身份之前的 RPC 响应（%s）', async (status) => {
  const { promise, resolve } = deferred<Response>();
  const started = deferred<void>();
  vi.stubGlobal('fetch', vi.fn(() => {
    started.resolve();
    return promise;
  }));
  const pending = api.routes.defaults().catch((error: Error) => error);
  await started.promise;
  localStorage.setItem('auth_token', 'token-b');
  window.dispatchEvent(new StorageEvent('storage', { key: 'auth_token', storageArea: localStorage }));
  resolve(Response.json({ result: { data: { preset: 'cost' } } }, { status }));
  await expect(pending).resolves.toMatchObject({ name: 'AbortError' });
  expect(getAuthToken()).toBe('token-b');
  await vi.advanceTimersByTimeAsync(0);
  expect(vi.getTimerCount()).toBe(0);
});
