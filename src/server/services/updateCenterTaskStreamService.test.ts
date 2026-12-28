/// <reference lib="es2024.promise" />
import { EventEmitter } from 'node:events';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../db/index.js', () => ({
  db: { insert: () => ({ values: () => ({ run: vi.fn() }) }) },
  schema: { events: {} },
}));
vi.mock('./notifyService.js', () => ({ sendNotification: vi.fn() }));

import {
  __getBackgroundTaskSubscriberCountForTests as subscriberCount,
  __resetBackgroundTasksForTests,
  appendBackgroundTaskLog,
  getBackgroundTask,
  shutdownBackgroundTaskSubscriptions,
  startBackgroundTask,
  waitForBackgroundTaskCompletion,
} from './backgroundTaskService.js';
import { streamUpdateCenterTask, type SseRawResponse } from './updateCenterTaskStreamService.js';

beforeEach(() => {
  vi.useFakeTimers();
});

afterEach(() => {
  __resetBackgroundTasksForTests();
  vi.restoreAllMocks();
  vi.useRealTimers();
});

function streams() {
  const request = new EventEmitter();
  const write = vi.fn((_chunk: string) => true);
  const end = vi.fn();
  const raw = Object.assign(new EventEmitter(), { write, end }) as unknown as SseRawResponse;
  const gate = Promise.withResolvers<void>();
  const { task } = startBackgroundTask({ type: 'update-center.update', title: '应用升级' }, () => gate.promise);
  return { request, raw, write, end, task, gate };
}

function expectReleased(request: EventEmitter, raw: SseRawResponse) {
  expect(request.listenerCount('close')).toBe(0);
  expect(raw.listenerCount('close')).toBe(0);
  expect(raw.listenerCount('error')).toBe(0);
  expect(raw.listenerCount('drain')).toBe(0);
  expect(subscriberCount()).toBe(0);
  expect(vi.getTimerCount()).toBe(0);
}

describe('update center task SSE lifecycle', () => {
  it('在回放期间追加的日志也按序交付，完成时仅发送一帧 done', async () => {
    const { task, request, raw, write, end, gate } = streams();
    const first = appendBackgroundTaskLog(task.id, '准备');
    const stale = getBackgroundTask(task.id)!;
    const second = appendBackgroundTaskLog(task.id, '安装');
    write.mockImplementationOnce(() => {
      appendBackgroundTaskLog(task.id, '确认');
      return true;
    });
    streamUpdateCenterTask(task.id, stale, request, raw);
    expect(write.mock.calls.map(([chunk]) => chunk)).toEqual(
      [first, second, getBackgroundTask(task.id)?.logs.at(-1)].map(entry => `event: log\ndata: ${JSON.stringify(entry)}\n\n`),
    );
    gate.resolve();
    await waitForBackgroundTaskCompletion(task.id);
    expect(write).toHaveBeenCalledTimes(4);
    expect(write).toHaveBeenLastCalledWith('event: done\ndata: {"status":"succeeded"}\n\n');
    expect(end).toHaveBeenCalledOnce();
    expectReleased(request, raw);
  });

  it.each(['request', 'raw'] as const)('空闲期间不轮询，%s 断开后释放监听且任务继续', async (side) => {
    const state = streams();
    const { request, raw, write, end, gate, task } = state;
    streamUpdateCenterTask(task.id, task, request, raw);
    expect(subscriberCount()).toBe(1);
    expect(vi.getTimerCount()).toBe(0);
    const reads = vi.spyOn(Map.prototype, 'get');
    await vi.advanceTimersByTimeAsync(90_000);
    const taskReads = reads.mock.calls.filter(([key]) => key === task.id);
    reads.mockRestore();
    expect(taskReads).toHaveLength(0);
    state[side].emit('close');
    expectReleased(request, raw);
    appendBackgroundTaskLog(task.id, '断开后写入');
    gate.resolve();
    expect((await waitForBackgroundTaskCompletion(task.id))?.status).toBe('succeeded');
    expect(write).not.toHaveBeenCalled();
    expect(end).not.toHaveBeenCalled();
  });

  it('回放时写入抛错立即清理，后续不再发送', () => {
    const { task, raw, request, write } = streams();
    const warning = vi.spyOn(console, 'warn').mockImplementation(() => {});
    appendBackgroundTaskLog(task.id, '准备');
    write.mockImplementation(() => { throw new Error('sensitive details'); });
    streamUpdateCenterTask(task.id, getBackgroundTask(task.id)!, request, raw);
    appendBackgroundTaskLog(task.id, '不应发送');
    expect(write).toHaveBeenCalledOnce();
    expect(warning.mock.calls.flat().join(' ')).not.toContain('sensitive details');
    expectReleased(request, raw);
  });

  it('回放中断开不会继续写入剩余日志或完成帧', async () => {
    const { request, raw, gate, task, write, end } = streams();
    appendBackgroundTaskLog(task.id, '第一条');
    appendBackgroundTaskLog(task.id, '第二条');
    gate.resolve();
    await waitForBackgroundTaskCompletion(task.id);
    write.mockImplementationOnce(() => raw.emit('close'));
    streamUpdateCenterTask(task.id, task, request, raw);
    expect(write).toHaveBeenCalledOnce();
    expect(end).not.toHaveBeenCalled();
    expectReleased(request, raw);
  });

  it('慢连接在 drain 时按原顺序继续，终态交付剩余日志后释放', async () => {
    const { request, raw, task, write, gate, end } = streams();
    streamUpdateCenterTask(task.id, task, request, raw);
    raw.writableNeedDrain = true;
    const first = appendBackgroundTaskLog(task.id, '第一条');
    expect(write).not.toHaveBeenCalled();
    raw.writableNeedDrain = false;
    raw.emit('drain');
    expect(write).toHaveBeenCalledExactlyOnceWith(`event: log\ndata: ${JSON.stringify(first)}\n\n`);
    raw.writableNeedDrain = true;
    const second = appendBackgroundTaskLog(task.id, '第二条');
    gate.resolve();
    await waitForBackgroundTaskCompletion(task.id);
    expect(write).toHaveBeenNthCalledWith(2, `event: log\ndata: ${JSON.stringify(second)}\n\n`);
    expect(write).toHaveBeenLastCalledWith('event: done\ndata: {"status":"succeeded"}\n\n');
    expect(end).toHaveBeenCalledOnce();
    expectReleased(request, raw);
  });

  it('晚连接先收到日志缺口，再按序回放保留的窗口并正常结束', async () => {
    const { request, raw, task, write, gate, end } = streams();
    for (let seq = 1; seq <= 205; seq++) appendBackgroundTaskLog(task.id, '进度 ' + seq);
    gate.resolve();
    const finished = (await waitForBackgroundTaskCompletion(task.id))!;
    streamUpdateCenterTask(task.id, finished, request, raw);
    expect(write.mock.calls.map(([chunk]) => chunk)).toEqual([
      'event: log-gap\ndata: {"firstLogSeq":6}\n\n',
      ...finished.logs.map(entry => 'event: log\ndata: ' + JSON.stringify(entry) + '\n\n'),
      'event: done\ndata: {"status":"succeeded"}\n\n',
    ]);
    expect(end).toHaveBeenCalledOnce();
    expectReleased(request, raw);
  });

  it('写入积压超过日志窗口时在关闭前发送错误帧，不发送虚假完成帧或取消任务', async () => {
    const { request, raw, task, write, end, gate } = streams();
    streamUpdateCenterTask(task.id, task, request, raw);
    raw.writableNeedDrain = true;
    for (let index = 0; index < 200; index++) appendBackgroundTaskLog(task.id, '进度');
    expect(write).not.toHaveBeenCalled();
    appendBackgroundTaskLog(task.id, '超出窗口');
    expect(write).toHaveBeenCalledExactlyOnceWith('event: error\ndata: {"code":"log_backpressure"}\n\n');
    expect(write).toHaveBeenCalledBefore(end);
    expect(end).toHaveBeenCalledOnce();
    expect(getBackgroundTask(task.id)?.status).toBe('running');
    expectReleased(request, raw);
    gate.resolve();
    expect((await waitForBackgroundTaskCompletion(task.id))?.status).toBe('succeeded');
    expect(write).toHaveBeenCalledOnce();
  });

  it('存在性检查后过期只发送 unknown', async () => {
    const { request, raw, gate, task, write, end } = streams();
    gate.resolve();
    const finished = await waitForBackgroundTaskCompletion(task.id);
    vi.setSystemTime(finished!.expiresAtMs);
    streamUpdateCenterTask(task.id, task, request, raw);
    expect(write).toHaveBeenCalledExactlyOnceWith('event: done\ndata: {"status":"unknown"}\n\n');
    expect(end).toHaveBeenCalledOnce();
    expectReleased(request, raw);
  });

  it('服务关闭释放连接，不为进行中的任务补完成帧', () => {
    const { request, raw, task, write, end } = streams();
    streamUpdateCenterTask(task.id, task, request, raw);
    shutdownBackgroundTaskSubscriptions();
    expect(write).not.toHaveBeenCalled();
    expect(end).toHaveBeenCalledOnce();
    expectReleased(request, raw);
  });
});
