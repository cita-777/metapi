// @vitest-environment jsdom
import { act, createElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { deferred } from '../../../../test-utils/deferred';
import { useProxyExecution } from './useProxyExecution';

const mocks = vi.hoisted(() => ({
  start: vi.fn(), read: vi.fn(), watch: vi.fn(), cancel: vi.fn(), run: vi.fn(), stream: vi.fn(),
  invalidate: vi.fn(), session: new AbortController(),
}));
vi.mock('../../../../api', () => ({ api: { playground: mocks } }));
vi.mock('../../../../authSession', () => ({
  getAuthSession: () => ({ signal: mocks.session.signal }),
  isCurrentAuthSession: (session: { signal: AbortSignal }) => !session.signal.aborted && session.signal === mocks.session.signal,
}));
vi.mock('@/app/domainResources', () => ({ invalidateDomains: mocks.invalidate }));

const jobId = 'image-task';
const input = { method: 'POST', path: '/v1/images/generations', requestKind: 'json', jobMode: true, downstreamKeyId: 7 } as const;
const snapshot = { jobId, status: 'pending', revision: 1 };
const ownership = { kind: 'page-owned', jobId, ownerToken: 'local-token' };
const terminal = { ...snapshot, status: 'succeeded', revision: 2 };
const receipt = { snapshot, ownership };
let root: Root;
let current: ReturnType<typeof useProxyExecution>;
function Harness() {
  current = useProxyExecution();
  return null;
}

beforeEach(() => {
  vi.useFakeTimers();
  vi.resetAllMocks();
  mocks.session = new AbortController();
  mocks.start.mockResolvedValue(receipt);
  mocks.read.mockResolvedValue({ snapshot });
  mocks.cancel.mockResolvedValue({ ...terminal, status: 'cancelled' });
  mocks.watch.mockImplementation((_snapshot, signal: AbortSignal) => new Promise((_, reject) => {
    signal.addEventListener('abort', () => reject(signal.reason), { once: true });
  }));
  Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true });
  root = createRoot(document.createElement('div'));
  act(() => root.render(createElement(Harness)));
});
afterEach(() => {
  act(() => root.unmount());
  vi.useRealTimers();
});

it('正常等待和切到后台均不定时查详情，只在成功终态后读取一次结果', async () => {
  const complete = deferred<typeof terminal>();
  mocks.watch.mockReturnValue(complete.promise);
  mocks.read.mockResolvedValue({ snapshot: terminal, result: { asset: 'real' } });
  let done!: Promise<void>;
  await act(async () => { done = current.run(input); });
  expect(current.job).toEqual(snapshot);
  expect(current.request).toEqual(input);
  expect(current.result).toBeNull();
  expect(mocks.watch).toHaveBeenCalledExactlyOnceWith(snapshot, expect.any(AbortSignal));
  await act(() => vi.advanceTimersByTimeAsync(6000));
  expect(mocks.read).not.toHaveBeenCalled();
  await act(async () => { complete.resolve(terminal); await done; });
  expect(current.job).toEqual(terminal);
  expect(current.result).toEqual({ asset: 'real' });
  expect(current.running).toBe(false);
  expect(mocks.read).toHaveBeenCalledOnce();
  expect(mocks.start).toHaveBeenCalledExactlyOnceWith(input, { signal: mocks.session.signal });
  act(() => root.unmount());
  expect(mocks.cancel).not.toHaveBeenCalled();
});

it.each(['停止', '卸载'])('按编号恢复的作业在%s时只退订，不取消远端执行', async action => {
  mocks.run.mockResolvedValue({ result: { ok: true }, status: 'succeeded' });
  await act(() => current.run({ method: 'POST', path: '/v1/search', requestKind: 'json' }));
  expect(current.request?.path).toBe('/v1/search');
  let done!: Promise<void>;
  await act(async () => { done = current.run(undefined, jobId); });
  expect(current.request).toBeNull();
  expect(current.job).toEqual(snapshot);
  await act(async () => {
    if (action === '停止') await current.stop();
    else root.unmount();
    await done;
  });
  expect(mocks.read).toHaveBeenCalledOnce();
  expect(mocks.watch.mock.calls[0][1].aborted).toBe(true);
  expect(mocks.cancel).not.toHaveBeenCalled();
});

it('本页作业主动停止时只提交一次取消，迟到的事件不可覆盖取消', async () => {
  const complete = deferred<typeof terminal>();
  mocks.watch.mockReturnValue(complete.promise);
  let done!: Promise<void>;
  await act(async () => { done = current.run(input); });
  await act(async () => {
    await Promise.all([current.stop(), current.stop()]);
    complete.resolve(terminal);
    await done;
  });
  expect(mocks.cancel).toHaveBeenCalledExactlyOnceWith({ jobId, ownerToken: ownership.ownerToken }, { signal: mocks.session.signal });
  expect(current.job?.status).toBe('cancelled');
  expect(current.running).toBe(false);
  expect(mocks.read).not.toHaveBeenCalled();
  act(() => root.unmount());
  expect(mocks.cancel).toHaveBeenCalledOnce();
});

it.each(['停止', '卸载', '换身份'])('创建回执晚于%s，原会话只释放本页作业，不用新的身份取消', async action => {
  const create = deferred<typeof receipt>();
  mocks.start.mockReturnValue(create.promise);
  let done!: Promise<void>;
  act(() => { done = current.run(input); });
  await act(async () => {
    if (action === '停止') void current.stop();
    else if (action === '卸载') root.unmount();
    else mocks.session.abort();
    create.resolve(receipt);
    await done;
  });
  expect(mocks.watch).not.toHaveBeenCalled();
  expect(mocks.cancel).toHaveBeenCalledTimes(action === '换身份' ? 0 : 1);
  expect(mocks.start).toHaveBeenCalledOnce();
});

it.each([true, false])('取消被拒时保留手动重试，离开时不重复发送，手动重试 %s', async retry => {
  mocks.cancel.mockRejectedValueOnce(new Error('无法核实取消结果'));
  await act(async () => { void current.run(input); });
  await act(async () => { await current.stop(); });
  expect(mocks.cancel).toHaveBeenCalledTimes(1);
  expect(current.job?.status).toBe('pending');
  expect(current.error).toBe('无法核实取消结果');
  expect(current.canCancel).toBe(true);
  if (retry) {
    await act(async () => { await current.stop(); });
    expect(current.job?.status).toBe('cancelled');
    expect(current.canCancel).toBe(false);
  }
  act(() => root.unmount());
  expect(mocks.cancel).toHaveBeenCalledTimes(retry ? 2 : 1);
});

it('断线不取消、不重发，仍可手动取消本页作业', async () => {
  mocks.watch.mockRejectedValue(new Error('连接中断'));
  await act(() => current.run(input));
  expect(current.error).toBe('连接中断');
  expect(current.canCancel).toBe(true);
  expect(mocks.cancel).not.toHaveBeenCalled();
  await act(async () => { await current.stop(); });
  expect(mocks.cancel).toHaveBeenCalledOnce();
  expect(mocks.start).toHaveBeenCalledOnce();
});

it.each(['停止', '卸载'])('作业已完成、正在取详情时%s只中止读取', async action => {
  const detail = deferred<unknown>();
  mocks.watch.mockResolvedValue(terminal);
  mocks.read.mockReturnValue(detail.promise);
  let done!: Promise<void>;
  await act(async () => { done = current.run(input); });
  expect(mocks.read).toHaveBeenCalledOnce();
  await act(async () => {
    if (action === '卸载') root.unmount();
    else await current.stop();
    detail.resolve({ snapshot: terminal, result: 'late' });
    await done;
  });
  expect(mocks.read.mock.calls[0][1].signal.aborted).toBe(true);
  expect(mocks.cancel).not.toHaveBeenCalled();
  expect(current.result).toBeNull();
});

it('取消到达前作业已完成时只读取对应的结果', async () => {
  mocks.cancel.mockResolvedValue(terminal);
  mocks.read.mockResolvedValue({ snapshot: terminal, result: 'finished first' });
  await act(async () => { void current.run(input); });
  await act(async () => { await current.stop(); });
  expect(mocks.cancel).toHaveBeenCalledOnce();
  expect(mocks.start).toHaveBeenCalledOnce();
  expect(mocks.read).toHaveBeenCalledOnce();
  expect(current.job).toEqual(terminal);
  expect(current.result).toBe('finished first');
  expect(current.running).toBe(false);
  expect(current.canCancel).toBe(false);
});

it('不把不同版本的详情当作已确认的终态', async () => {
  mocks.watch.mockResolvedValue(terminal);
  await act(() => current.run(input));
  expect(current.error).toContain('暂时无法确认');
  expect(current.result).toBeNull();
  expect(mocks.cancel).not.toHaveBeenCalled();
});

it('保留未完成的响应和明确的提醒', async () => {
  mocks.read.mockResolvedValue({ snapshot: { ...terminal, status: 'incomplete' }, result: { raw: 'partial' } });
  await act(() => current.run(undefined, jobId));
  expect(current.result).toEqual({ raw: 'partial' });
  expect(current.error).toContain('不完整');
  expect(mocks.watch).not.toHaveBeenCalled();
});

it('卸载时立即中止前台读取，忽略迟到的结果', async () => {
  const pending = deferred<unknown>();
  mocks.run.mockReturnValue(pending.promise);
  let done!: Promise<void>;
  act(() => { done = current.run({ method: 'POST', path: '/v1/search', requestKind: 'json' }); });
  act(() => root.unmount());
  pending.resolve({ status: 'succeeded', result: 'late' });
  await done;
  expect(mocks.run.mock.calls[0][1].signal.aborted).toBe(true);
  expect(mocks.cancel).not.toHaveBeenCalled();
});

it('流式事件一个不少，error 为 null 的事件不算失败', async () => {
  const events = Array.from({ length: 50 }, (_, index) => ({ index, error: null }));
  mocks.stream.mockImplementation(async (_envelope, { onEvent }) => events.forEach(onEvent));
  await act(() => current.run({ method: 'POST', path: '/v1/x', requestKind: 'json', stream: true }));
  expect(current.result).toEqual(events);
  expect(current.error).toBe('');
});
