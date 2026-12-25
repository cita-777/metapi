// @vitest-environment jsdom
import { createElement } from 'react';
import { act } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { useProxyExecution } from './useProxyExecution';
const mocks = vi.hoisted(() => ({
  start: vi.fn(),
  read: vi.fn(),
  remove: vi.fn(),
  proxy: vi.fn(),
  stream: vi.fn(),
  invalidate: vi.fn(),
  signal: new AbortController().signal,
}));
vi.mock('../../../../api', () => ({
  api: {
    startProxyTestJob: mocks.start,
    getProxyTestJob: mocks.read,
    deleteProxyTestJob: mocks.remove,
    proxyTest: mocks.proxy,
    consumeProxyTestEvents: mocks.stream,
  },
}));
vi.mock('../../../../authSession', () => ({
  getAuthSession: () => ({ signal: mocks.signal }),
  isCurrentAuthSession: () => true,
}));
vi.mock('@/app/domainResources', () => ({ invalidateDomains: mocks.invalidate }));
let root: Root;
let current: ReturnType<typeof useProxyExecution>;
function Harness() {
  current = useProxyExecution();
  return null;
}
beforeEach(() => {
  vi.useFakeTimers();
  vi.clearAllMocks();
  mocks.remove.mockResolvedValue({ success: true });
  Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true });
  Object.defineProperty(document, 'visibilityState', { configurable: true, value: 'visible' });
  root = createRoot(document.createElement('div'));
  act(() => root.render(createElement(Harness)));
});
afterEach(() => {
  act(() => root.unmount());
  vi.useRealTimers();
});
it('polls an actual job to terminal data and pauses requests while hidden', async () => {
  mocks.start.mockResolvedValue({ jobId: 'real-job', status: 'pending' });
  mocks.read.mockResolvedValue({
    jobId: 'real-job',
    status: 'succeeded',
    result: { asset: 'real' },
  });
  let done: Promise<void>;
  await act(async () => {
    done = current.run({
      method: 'POST',
      path: '/v1/images/generations',
      requestKind: 'json',
      jobMode: true,
      downstreamKeyId: 7,
      jsonBody: { model: 'image', prompt: 'test' },
    });
    await Promise.resolve();
  });
  expect(current.job?.jobId).toBe('real-job');
  expect(current.result).toBeNull();
  Object.defineProperty(document, 'visibilityState', { configurable: true, value: 'hidden' });
  await act(() => vi.advanceTimersByTimeAsync(2400));
  expect(mocks.read).not.toHaveBeenCalled();
  Object.defineProperty(document, 'visibilityState', { configurable: true, value: 'visible' });
  await act(async () => {
    await vi.advanceTimersByTimeAsync(1200);
    await done;
  });
  expect(current.result).toEqual({ asset: 'real' });
  expect(current.running).toBe(false);
  expect(mocks.start.mock.calls[0]?.[0]).toMatchObject({ downstreamKeyId: 7 });
});
it('stops a pending job on the server and ignores an unmounted late response', async () => {
  mocks.start.mockResolvedValue({ jobId: 'cancel-job', status: 'pending' });
  let done: Promise<void>;
  await act(async () => {
    done = current.run({ method: 'POST', path: '/v1/videos', jobMode: true, requestKind: 'json' });
    await Promise.resolve();
  });
  await act(async () => {
    await current.stop();
    await done;
  });
  expect(mocks.remove).toHaveBeenCalledWith('cancel-job');
  expect(current.job?.status).toBe('cancelled');
  expect(current.result).toBeNull();
  let resolve: (value: unknown) => void = () => undefined;
  mocks.proxy.mockImplementation(
    () =>
      new Promise((complete) => {
        resolve = complete;
      }),
  );
  act(() => {
    done = current.run({ method: 'POST', path: '/v1/search', requestKind: 'json' });
  });
  act(() => root.unmount());
  await act(async () => {
    resolve({ late: true });
    await done;
  });
  expect(mocks.proxy.mock.calls[0]?.[1].signal.aborted).toBe(true);
});

it('按编号查询的任务离开页面后不删除，也不留下上一次的请求内容', async () => {
  mocks.proxy.mockResolvedValue({ ok: true });
  await act(() => current.run({ method: 'POST', path: '/v1/search', requestKind: 'json' }));
  expect(current.request?.path).toBe('/v1/search');
  mocks.read.mockResolvedValue({ jobId: 'other-job', status: 'pending' });
  let done: Promise<void>;
  await act(async () => {
    done = current.run(undefined, 'other-job');
    await Promise.resolve();
  });
  expect(current.job?.jobId).toBe('other-job');
  expect(current.request).toBeNull();
  await act(async () => {
    root.unmount();
    await done;
  });
  expect(mocks.remove).not.toHaveBeenCalled();
});
it('流式事件一个不少，error 为 null 的事件不算失败', async () => {
  const events = Array.from({ length: 50 }, (_, index) => ({ index, error: null }));
  mocks.stream.mockImplementation(async (_envelope, { onEvent }) => events.forEach(onEvent));
  await act(() => current.run({ method: 'POST', path: '/v1/x', requestKind: 'json', stream: true }));
  expect(current.result).toEqual(events);
  expect(current.error).toBe('');
});
