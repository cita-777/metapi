/// <reference lib="es2024.promise" />
import { getEventListeners } from 'node:events';
import {
  backgroundTaskCursorSchema,
  backgroundTaskEventSchema,
  type BackgroundTaskEvent,
} from '../../shared/backgroundTaskEvents.js';
import { BackgroundTaskSubscriptions } from './backgroundTaskSubscriptions.js';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const { record, notify } = vi.hoisted(() => ({ record: vi.fn(), notify: vi.fn() }));
vi.mock('../db/index.js', () => ({
  db: { insert: () => ({ values: (row: unknown) => ({ run: () => record(row) }) }) },
  schema: { events: {} },
}));
vi.mock('./notifyService.js', () => ({ sendNotification: notify }));

import {
  __getBackgroundTaskSubscriberCountForTests as subscriberCount,
  __resetBackgroundTasksForTests,
  appendBackgroundTaskLog,
  getBackgroundTask,
  getRunningTaskByDedupeKey,
  listBackgroundTasks,
  shutdownBackgroundTaskSubscriptions,
  startBackgroundTask,
  subscribeToBackgroundTask,
  subscribeToBackgroundTaskLogs,
  waitForBackgroundTaskCompletion,
} from './backgroundTaskService.js';

const options = { type: 'test', title: '测试任务', dedupeKey: 'test-job' };

beforeEach(() => {
  vi.useFakeTimers();
  vi.spyOn(console, 'warn').mockImplementation(() => {});
  notify.mockResolvedValue({ failed: 0 });
});

afterEach(() => {
  __resetBackgroundTasksForTests();
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.resetAllMocks();
});

describe('后台任务的终态', () => {
  it('成功通知抛错后仍保留成功结果，只记一次完成事件', async () => {
    notify.mockRejectedValueOnce(new Error('notification unavailable'));
    const { task } = startBackgroundTask({ ...options, notifyOnSuccess: true }, async () => ({ saved: true }));
    await vi.advanceTimersByTimeAsync(0);
    expect(getBackgroundTask(task.id)).toMatchObject({ status: 'succeeded', result: { saved: true }, error: null });
    expect(notify).toHaveBeenCalledOnce();
    expect(record.mock.calls.map(([row]) => row.level)).toEqual(['info', 'info']);
  });

  it('最后一条日志保留在终态中，拒绝迟到的进度', async () => {
    const gate = Promise.withResolvers<void>();
    const { task } = startBackgroundTask(options, () => gate.promise);
    gate.resolve();
    appendBackgroundTaskLog(task.id, '最后一次写入');
    const finished = await waitForBackgroundTaskCompletion(task.id);
    expect(appendBackgroundTaskLog(task.id, '已过期的写入')).toBeNull();
    expect(getBackgroundTask(task.id)).toBe(finished);
    expect(finished?.logs.map(log => log.message)).toEqual(['最后一次写入']);
  });

  it('抛错的日志监听不影响其余监听和任务执行', async () => {
    const { task } = startBackgroundTask(options, async () => true);
    const received = vi.fn();
    subscribeToBackgroundTaskLogs(task.id, () => { throw new Error('listener unavailable'); });
    subscribeToBackgroundTaskLogs(task.id, async () => { throw new Error('rejected listener'); });
    subscribeToBackgroundTaskLogs(task.id, received);
    appendBackgroundTaskLog(task.id, '已保存');
    expect(received).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ message: '已保存' }));
    expect((await waitForBackgroundTaskCompletion(task.id))?.status).toBe('succeeded');
  });
});

describe('任务快照与补发', () => {
  it('一次发布完整终态，保留模板计算期间追加的最后一条日志', async () => {
    const result = { saved: [{ id: 1 }] };
    const events: BackgroundTaskEvent[] = [];
    const onComplete = vi.fn();
    const { task } = startBackgroundTask({
      ...options,
      successMessage(draft) {
        appendBackgroundTaskLog(draft.id, '最后一条日志');
        return '连接已保存';
      },
    }, async () => result);
    const unsubscribe = subscribeToBackgroundTask(task.id, event => events.push(event), { onComplete });
    const finished = await waitForBackgroundTaskCompletion(task.id);
    result.saved[0].id = 2;
    expect(events.map(event => backgroundTaskEventSchema.parse(event))).toMatchObject([
      { type: 'snapshot', snapshot: { revision: 2, status: 'running' }, logs: [] },
      { type: 'snapshot', snapshot: { revision: 3, status: 'running' }, logs: [{ seq: 1, message: '最后一条日志' }] },
      {
        type: 'snapshot',
        snapshot: {
          revision: 4, status: 'succeeded', message: '连接已保存', warning: null, error: null,
          result: { saved: [{ id: 1 }] }, finishedAt: expect.any(String), firstLogSeq: 1, lastLogSeq: 1,
        },
        logs: [],
      },
    ]);
    expect(record).toHaveBeenLastCalledWith(expect.objectContaining({
      message: '连接已保存', createdAt: finished?.finishedAt, level: 'info',
    }));
    expect(Reflect.set(finished!, 'status', 'running')).toBe(false);
    expect(Reflect.set(finished!.logs[0], 'message', '篡改')).toBe(false);
    expect(getBackgroundTask(task.id)).toMatchObject({
      status: 'succeeded', logs: [{ message: '最后一条日志' }], result: { saved: [{ id: 1 }] },
    });
    expect(subscriberCount()).toBe(0);
    unsubscribe();
    expect(onComplete).toHaveBeenCalledOnce();
  });

  it('监听异常、事件写入异常和渠道投递失败互不阻塞，警告与成功结果同时可见', async () => {
    const notification = Promise.withResolvers<{ failed: number }>();
    notify.mockReturnValueOnce(notification.promise);
    const { task } = startBackgroundTask({
      ...options, notifyOnSuccess: true, warningMessage: '连接已保存，余额待刷新',
    }, async () => ({ saved: true }));
    record.mockRejectedValueOnce(new Error('db error'));
    subscribeToBackgroundTask(task.id, () => { throw new Error('listener error'); });
    subscribeToBackgroundTask(task.id, async () => { throw new Error('reader error'); });
    const observed = vi.fn();
    subscribeToBackgroundTask(task.id, observed);
    const finished = await waitForBackgroundTaskCompletion(task.id);
    expect(observed).toHaveBeenCalledTimes(2);
    expect(observed).toHaveBeenLastCalledWith(expect.objectContaining({
      snapshot: expect.objectContaining({
        status: 'succeeded', message: '连接已保存，余额待刷新', warning: '连接已保存，余额待刷新',
        result: { saved: true }, error: null,
      }),
    }));
    expect(notify).toHaveBeenCalledExactlyOnceWith('测试任务 部分完成', finished?.message, 'warning');
    expect(getRunningTaskByDedupeKey(options.dedupeKey)).toBeNull();
    expect(subscriberCount()).toBe(0);
    notification.resolve({ failed: 1 });
    await notification.promise;
    expect(getBackgroundTask(task.id)).toBe(finished);
    expect(console.warn).toHaveBeenCalledWith(expect.stringContaining('通知投递失败'));
  });

  it('订阅晚于失败时立即送达唯一终态，已见版本仍能确认完成且不重复日志', async () => {
    const { task } = startBackgroundTask({
      ...options, failureMessage: '无法刷新', notifyOnFailure: false,
    }, async () => { throw new Error('HTTP 429'); });
    appendBackgroundTaskLog(task.id, '已尝试');
    const finished = await waitForBackgroundTaskCompletion(task.id);
    const observed = vi.fn();
    const onComplete = vi.fn();
    subscribeToBackgroundTask(task.id, observed, { sinceRevision: finished!.revision, sinceLogSeq: 1, onComplete });
    expect(observed).toHaveBeenCalledExactlyOnceWith({
      type: 'snapshot', logs: [], logGap: false,
      snapshot: expect.objectContaining({ status: 'failed', error: 'HTTP 429', result: null, message: '无法刷新' }),
    });
    expect(onComplete).toHaveBeenCalledOnce();
    expect(subscriberCount()).toBe(0);
    expect(await waitForBackgroundTaskCompletion(task.id, { timeoutMs: 10 })).toBe(finished);
    expect(vi.getTimerCount()).toBe(0);
  });

  it('登记后读取初值期间任务完成，合并旧快照、重复终态和乱序日志', async () => {
    const { task } = startBackgroundTask(options, async () => true);
    const running = getBackgroundTask(task.id)!;
    appendBackgroundTaskLog(task.id, '末条');
    const progress = getBackgroundTask(task.id)!;
    const finished = (await waitForBackgroundTaskCompletion(task.id))!;
    const read = vi.fn(() => {
      source.publish(progress);
      source.publish(finished);
      source.publish(finished);
      source.publish(running);
      return running;
    });
    const source = new BackgroundTaskSubscriptions(read);
    const received = vi.fn();
    source.subscribe(task.id, received);
    expect(read).toHaveBeenCalledOnce();
    expect(received).toHaveBeenCalledExactlyOnceWith({
      type: 'snapshot', snapshot: expect.objectContaining({ status: 'succeeded', revision: finished.revision }),
      logs: [progress.logs[0]], logGap: false,
    });
    expect(source.size).toBe(0);
  });

  it('实时监听重入时各版本和日志只前进一次，重连只补各自游标之后的内容', async () => {
    const gate = Promise.withResolvers<boolean>();
    const runner = vi.fn(() => gate.promise);
    const { task } = startBackgroundTask(options, runner);
    const first = vi.fn();
    const unsubscribe = subscribeToBackgroundTask(task.id, event => {
      if (event.type === 'snapshot' && event.snapshot.lastLogSeq === 1) appendBackgroundTaskLog(task.id, '第二条');
    });
    const stop = subscribeToBackgroundTask(task.id, first);
    appendBackgroundTaskLog(task.id, '第一条');
    unsubscribe();
    stop();
    expect(first.mock.calls.map(([event]) => [event.snapshot.revision, event.logs.map((log: { seq: number }) => log.seq)])).toEqual([
      [2, []], [4, [1, 2]],
    ]);
    expect(subscriberCount()).toBe(0);
    const current = getBackgroundTask(task.id)!;
    const observed = vi.fn();
    const synced = vi.fn();
    subscribeToBackgroundTask(task.id, observed, { sinceRevision: current.revision, sinceLogSeq: 1 });
    subscribeToBackgroundTask(task.id, synced, { sinceRevision: current.revision, sinceLogSeq: 2 });
    expect(observed).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ logs: [current.logs[1]], logGap: false }));
    expect(synced).not.toHaveBeenCalled();
    expect(startBackgroundTask(options, runner)).toMatchObject({ reused: true, task: { id: task.id } });
    gate.resolve(true);
    await waitForBackgroundTaskCompletion(task.id);
    expect(observed).toHaveBeenLastCalledWith(expect.objectContaining({
      logs: [], snapshot: expect.objectContaining({ status: 'succeeded', revision: 5 }),
    }));
    expect(synced).toHaveBeenCalledOnce();
    expect(runner).toHaveBeenCalledOnce();
    expect(subscriberCount()).toBe(0);
  });

  it('保留窗口只有 200 条，仅游标越过缺口才标记 logGap', async () => {
    const { task } = startBackgroundTask(options, async () => true);
    for (let seq = 1; seq <= 205; seq++) appendBackgroundTaskLog(task.id, `日志 ${seq}`);
    const finished = (await waitForBackgroundTaskCompletion(task.id))!;
    expect(finished).toMatchObject({ firstLogSeq: 6, lastLogSeq: 205, logsTruncated: true });
    for (const [sinceLogSeq, logGap, count] of [[2, true, 200], [5, false, 200], [204, false, 1]] as const) {
      const received = vi.fn();
      subscribeToBackgroundTask(task.id, received, { sinceRevision: 2, sinceLogSeq });
      expect(received).toHaveBeenCalledOnce();
      const event = backgroundTaskEventSchema.parse(received.mock.calls[0][0]);
      expect(event).toMatchObject({
        type: 'snapshot', logGap, snapshot: { firstLogSeq: 6, lastLogSeq: 205, logsTruncated: true, status: 'succeeded' },
        logs: finished.logs.slice(-count),
      });
    }
  });

  it('保留运行中的去重关系，完成六小时后返回 not_found，不臆测执行结果', async () => {
    const ttl = 6 * 60 * 60 * 1000;
    const gate = Promise.withResolvers<boolean>();
    const { task } = startBackgroundTask(options, () => gate.promise);
    vi.advanceTimersByTime(ttl);
    expect(startBackgroundTask(options, vi.fn())).toMatchObject({ reused: true, task: { id: task.id } });
    gate.resolve(true);
    await waitForBackgroundTaskCompletion(task.id);
    vi.advanceTimersByTime(ttl - 1);
    expect(getBackgroundTask(task.id)?.status).toBe('succeeded');
    vi.advanceTimersByTime(1);
    for (const taskId of [task.id, 'missing']) {
      const received = vi.fn();
      const onComplete = vi.fn();
      subscribeToBackgroundTask(taskId, received, { onComplete });
      expect(received).toHaveBeenCalledExactlyOnceWith({ type: 'not_found', taskId });
      expect(onComplete).toHaveBeenCalledOnce();
      expect(await waitForBackgroundTaskCompletion(taskId)).toBeNull();
    }
    expect(listBackgroundTasks()).toEqual([]);
    expect(subscriberCount()).toBe(0);
  });
});

describe('服务端等待与释放', () => {
  it('等待期间没有周期读取和计时器，旧轮询间隔参数仍可传入', async () => {
    const gate = Promise.withResolvers<boolean>();
    const { task } = startBackgroundTask(options, () => gate.promise);
    const waiting = waitForBackgroundTaskCompletion(task.id, 25);
    expect(subscriberCount()).toBe(1);
    expect(vi.getTimerCount()).toBe(0);
    const reads = vi.spyOn(Map.prototype, 'get');
    await vi.advanceTimersByTimeAsync(60_000);
    const taskReads = reads.mock.calls.filter(([key]) => key === task.id);
    reads.mockRestore();
    expect(taskReads).toHaveLength(0);
    gate.resolve(true);
    expect((await waiting)?.status).toBe('succeeded');
    expect(subscriberCount()).toBe(0);
    expect(vi.getTimerCount()).toBe(0);
  });

  it('超时和中止只释放各自的等待，预先中止的订阅不会收到初值', async () => {
    const gate = Promise.withResolvers<boolean>();
    const { task } = startBackgroundTask(options, () => gate.promise);
    const controller = new AbortController();
    const { signal } = controller;
    const observed = vi.fn();
    subscribeToBackgroundTask(task.id, observed, { signal });
    const aborted = waitForBackgroundTaskCompletion(task.id, { signal, timeoutMs: 100 });
    const timedOut = waitForBackgroundTaskCompletion(task.id, { timeoutMs: 10 });
    expect(subscriberCount()).toBe(3);
    expect(vi.getTimerCount()).toBe(2);
    vi.advanceTimersByTime(10);
    await expect(timedOut).rejects.toMatchObject({ name: 'TimeoutError' });
    expect(subscriberCount()).toBe(2);
    controller.abort();
    await expect(aborted).rejects.toMatchObject({ name: 'AbortError' });
    subscribeToBackgroundTask(task.id, observed, { signal });
    await expect(waitForBackgroundTaskCompletion(task.id, { signal })).rejects.toMatchObject({ name: 'AbortError' });
    expect(getEventListeners(signal, 'abort')).toHaveLength(0);
    expect(subscriberCount()).toBe(0);
    expect(vi.getTimerCount()).toBe(0);
    gate.resolve(true);
    expect((await waitForBackgroundTaskCompletion(task.id))?.result).toBe(true);
    expect(observed).toHaveBeenCalledOnce();
  });

  it('退订和服务关闭均释放读者与等待超时，不取消执行器或伪造任务终态', async () => {
    const { signal } = new AbortController();
    const gate = Promise.withResolvers<void>();
    const { task } = startBackgroundTask(options, () => gate.promise);
    const received = vi.fn();
    const onComplete = vi.fn();
    const unsubscribe = subscribeToBackgroundTask(task.id, received, { signal, onComplete });
    unsubscribe();
    unsubscribe();
    expect(getEventListeners(signal, 'abort')).toHaveLength(0);
    expect(onComplete).toHaveBeenCalledOnce();
    const waiting = waitForBackgroundTaskCompletion(task.id, { signal, timeoutMs: 500 });
    subscribeToBackgroundTaskLogs(task.id, received);
    expect(subscriberCount()).toBe(2);
    shutdownBackgroundTaskSubscriptions();
    expect(await waiting).toBeNull();
    expect(subscriberCount()).toBe(0);
    expect(getEventListeners(signal, 'abort')).toHaveLength(0);
    expect(vi.getTimerCount()).toBe(0);
    expect(getBackgroundTask(task.id)?.status).toBe('running');
    appendBackgroundTaskLog(task.id, '稍后提交');
    gate.resolve();
    expect((await waitForBackgroundTaskCompletion(task.id, { signal, timeoutMs: 500 }))?.status).toBe('succeeded');
    expect(getEventListeners(signal, 'abort')).toHaveLength(0);
    expect(vi.getTimerCount()).toBe(0);
    expect(received).toHaveBeenCalledOnce();
  });
});

describe('可展示的任务数据', () => {
  it('快照、日志、通知、事件和诊断都不暴露凭据，保留业务统计和标识', async () => {
    const { task } = startBackgroundTask({
      type: 'test', title: '应用升级 sk-fixture-title', dedupeKey: 'access_token=fixture-dedupe',
      warningMessage: 'cookie: sid=fixture-warning', notifyOnSuccess: true,
    }, async () => ({
      results: [{ accountId: 8, apiKey: 'fixture-api', accessToken: 'fixture-session', tokenId: 9, syncedTokenCount: 1 }],
      nested: { headers: { 'X-Goog-Api-Key': 'fixture-header' }, password: 'fixture-password', session: 'fixture-cookie' },
      message: 'Bearer fixture-token',
      url: 'https://fixture-host.example.test/',
    }));
    notify.mockRejectedValueOnce(new Error('fixture-notification'));
    record.mockRejectedValueOnce(new Error('fixture-event'));
    const observed = vi.fn();
    subscribeToBackgroundTask(task.id, observed);
    appendBackgroundTaskLog(task.id, 'token=fixture-log');
    appendBackgroundTaskLog(task.id, 'key=fixture-key');
    const finished = await waitForBackgroundTaskCompletion(task.id);
    await vi.advanceTimersByTimeAsync(0);
    expect(finished?.result).toMatchObject({ results: [{ accountId: 8, tokenId: 9, syncedTokenCount: 1 }] });
    for (const [event] of observed.mock.calls) {
      expect(backgroundTaskEventSchema.safeParse(event).success).toBe(true);
      expect(event.snapshot).not.toHaveProperty('dedupeKey');
      expect(event.snapshot).not.toHaveProperty('expiresAtMs');
    }
    const rendered = JSON.stringify([finished, task, observed.mock.calls, record.mock.calls, notify.mock.calls]);
    expect(rendered).not.toContain('fixture-');
    expect(vi.mocked(console.warn).mock.calls.flat().join(' ')).not.toContain('fixture-');
  });

  it.each([
    new Error('Failed query: update ... params: fixture-param'),
    new Error('x-api-key: fixture-credential'),
    { accessToken: 'fixture-object' },
  ])('失败文案和模板异常不序列化敏感错误 %#', async cause => {
    const { task } = startBackgroundTask({
      ...options,
      failureTitle: 'Authorization: Bearer fixture-title',
      failureMessage: () => { throw new Error('fixture-template'); },
    }, async () => { throw cause; });
    const finished = await waitForBackgroundTaskCompletion(task.id);
    expect(finished?.status).toBe('failed');
    expect(JSON.stringify([finished, record.mock.calls, notify.mock.calls])).not.toContain('fixture-');
    expect(vi.mocked(console.warn).mock.calls.flat().join(' ')).not.toContain('fixture-');
  });

  it('校验游标范围并拒绝不完整终态与多余字段', async () => {
    expect(backgroundTaskCursorSchema.safeParse({ sinceRevision: 1, sinceLogSeq: 0 }).success).toBe(true);
    for (const cursor of [{ sinceRevision: -1 }, { sinceLogSeq: 0.1 }, { token: 'private' }]) {
      expect(backgroundTaskCursorSchema.safeParse(cursor).success).toBe(false);
    }
    const { task } = startBackgroundTask(options, async () => true);
    const first = appendBackgroundTaskLog(task.id, '第一条');
    const second = appendBackgroundTaskLog(task.id, '第二条');
    const observed = vi.fn();
    subscribeToBackgroundTask(task.id, observed);
    await waitForBackgroundTaskCompletion(task.id);
    const event = observed.mock.lastCall![0];
    for (const logs of [[first, first], [second, first], [first]]) {
      expect(backgroundTaskEventSchema.safeParse({ ...event, logs }).success).toBe(false);
    }
    for (const patch of [{ finishedAt: null }, { error: '失败' }, { dedupeKey: '内部' }]) {
      expect(backgroundTaskEventSchema.safeParse({ ...event, snapshot: { ...event.snapshot, ...patch } }).success).toBe(false);
    }
  });
});
