/// <reference lib="es2024.promise" />
import { getEventListeners } from 'node:events';
import {
  backgroundTaskCursorSchema,
  backgroundTaskEventSchema,
  type BackgroundTaskEvent,
} from '../../shared/backgroundTaskEvents.js';
import { BackgroundTaskSubscriptions } from './backgroundTaskSubscriptions.js';
import { taskErrorText } from './backgroundTaskPresentation.js';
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
  it('批量任务失败时保留脱敏的已提交结果，照常写错误事件并发送失败通知', async () => {
    const taskResult = {
      saved: 1, results: [{ accountId: 7, status: 'saved', jwt: 'private-cookie', apiKey: 'private-key' }],
      detail: 'access_token=private-token',
    };
    const failure = Object.assign(new Error('后续探测中断'), { taskResult });
    const { task } = startBackgroundTask(options, async () => { throw failure; });
    const observed = vi.fn();
    subscribeToBackgroundTask(task.id, observed);
    const finished = await waitForBackgroundTaskCompletion(task.id);
    taskResult.results[0].accountId = 8;
    const expected = {
      saved: 1, results: [{ accountId: 7, status: 'saved' }], detail: '敏感内容已隐藏',
    };
    expect(finished).toMatchObject({ status: 'failed', error: failure.message, warning: null });
    expect(finished?.result).toEqual(expected);
    expect(observed).toHaveBeenCalledTimes(2);
    const event = observed.mock.lastCall![0];
    expect(backgroundTaskEventSchema.parse(event)).toMatchObject({
      type: 'snapshot', snapshot: { status: 'failed', error: failure.message, result: expected },
    });
    for (const patch of [{ warning: '提示' }, { result: '非结构化内容' }, { status: 'running', finishedAt: null, error: null }]) {
      expect(backgroundTaskEventSchema.safeParse({ ...event, snapshot: { ...event.snapshot, ...patch } }).success).toBe(false);
    }
    expect(record.mock.calls.map(([row]) => row.level)).toEqual(['info', 'error']);
    expect(notify).toHaveBeenCalledExactlyOnceWith('测试任务 失败', finished?.message, 'error');
    expect(JSON.stringify([observed.mock.calls, record.mock.calls, notify.mock.calls])).not.toContain('private-');
    expect(subscriberCount()).toBe(0);
    expect(getRunningTaskByDedupeKey(options.dedupeKey)).toBeNull();
  });

  it('失败任务不执行 taskResult 访问器，也不会因读取结果失败而卡在运行中', async () => {
    const getter = vi.fn(() => { throw new Error('无法读取'); });
    const failure = Object.defineProperty(new Error('探测失败'), 'taskResult', { get: getter });
    const { task } = startBackgroundTask(options, async () => { throw failure; });
    await vi.advanceTimersByTimeAsync(0);
    expect(getBackgroundTask(task.id)).toMatchObject({ status: 'failed', error: '探测失败', result: null });
    expect(getter).not.toHaveBeenCalled();
    expect(getRunningTaskByDedupeKey(options.dedupeKey)).toBeNull();
  });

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
    vi.setSystemTime(new Date('2026-03-08T08:00:00.123Z'));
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
    expect(finished?.finishedAt).toBe('2026-03-08T08:00:00.123Z');
    expect(record).toHaveBeenLastCalledWith(expect.objectContaining({
      message: '连接已保存', createdAt: '2026-03-08 08:00:00.123', level: 'info',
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
    const listenerClosed = Promise.withResolvers<void>();
    subscribeToBackgroundTask(task.id, async () => { throw new Error('reader error'); }, { onComplete: listenerClosed.resolve });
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
    await listenerClosed.promise;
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
  it('等待只有一个截止计时器，没有周期读取', async () => {
    const gate = Promise.withResolvers<boolean>();
    const { task } = startBackgroundTask(options, () => gate.promise);
    const waiting = waitForBackgroundTaskCompletion(task.id);
    expect(subscriberCount()).toBe(1);
    expect(vi.getTimerCount()).toBe(1);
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

  it('默认等待沿用任务创建时的期限，日志和复用不续期，超时不取消任务或放开去重', async () => {
    const gate = Promise.withResolvers<boolean>();
    const { task } = startBackgroundTask(options, () => gate.promise);
    const waiting = waitForBackgroundTaskCompletion(task.id);
    vi.advanceTimersByTime(6 * 60 * 60 * 1000 - 1);
    appendBackgroundTaskLog(task.id, '仍在执行');
    const late = waitForBackgroundTaskCompletion(task.id);
    expect(subscriberCount()).toBe(2);
    vi.advanceTimersByTime(1);
    expect(subscriberCount()).toBe(0);
    expect(vi.getTimerCount()).toBe(0);
    expect(await Promise.all([waiting, late])).toEqual([null, null]);
    expect(startBackgroundTask(options, vi.fn())).toMatchObject({ reused: true, task: { id: task.id, status: 'running' } });
    gate.resolve(true);
    expect((await waitForBackgroundTaskCompletion(task.id))?.status).toBe('succeeded');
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

describe('后台任务的敏感值和异常边界', () => {
  const panelToken = `nap_${'aB7'.repeat(14)}X`;

  it('重复的 eyJ 前缀不会反复扫描后缀，仍能发现长文本末尾的 JWT', () => {
    const prefix = 'eyJ-'.repeat(16_000);
    const jwt = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJmaXh0dXJlIn0.' + 'A'.repeat(43);
    const mixed = new Error(`${prefix} ${jwt}`);
    // 只计算当前线程的 CPU 时间，避免机器负载和虚拟时钟影响断言。
    const start = process.threadCpuUsage();
    const safe = taskErrorText(prefix);
    const masked = taskErrorText(mixed);
    const { user, system } = process.threadCpuUsage(start);
    expect(user + system).toBeLessThan(50_000);
    expect(safe).toBe(prefix);
    expect(masked).toBe('敏感内容已隐藏');
    expect(taskErrorText(`${prefix}${jwt}`)).toBe('敏感内容已隐藏');
    expect(taskErrorText('片段 EYJa.b')).toBe('敏感内容已隐藏');
    expect(taskErrorText('eyJa.')).toBe('eyJa.');
  });

  it('保留 Basic 套餐名称，同时隐藏独立的 Basic 凭据和鉴权头', async () => {
    const { task } = startBackgroundTask({
      ...options, successMessage: 'Basic plan 同步完成', notifyOnSuccess: true,
    }, async () => ({ accountName: 'Basic plan', siteName: 'Basic hosting' }));
    for (const text of ['Basic plan', 'Basic dXNlcjpwYXNz', 'basic YTpi', 'Authorization: Basic invalid']) {
      appendBackgroundTaskLog(task.id, text);
    }
    const finished = await waitForBackgroundTaskCompletion(task.id);
    expect(finished?.result).toEqual({ accountName: 'Basic plan', siteName: 'Basic hosting' });
    expect(finished?.logs.map(log => log.message)).toEqual([
      'Basic plan', '敏感内容已隐藏', '敏感内容已隐藏', '敏感内容已隐藏',
    ]);
    expect(finished?.message).toBe('Basic plan 同步完成');
    expect(notify).toHaveBeenCalledExactlyOnceWith('测试任务 已完成', 'Basic plan 同步完成', 'info');
  });

  it('更新结果只保留指定的候选版本标识，仍过滤凭据字段和标识中夹带的敏感值', async () => {
    const state = {
      lastResolvedCandidateKey: 'github-release:v2.1.0',
      lastNotifiedCandidateKey: 'github-release:v2.0.0',
      pendingNotification: { candidateKey: 'github-release:v2.1.0' },
    };
    const { task } = startBackgroundTask({ type: 'update-center.update', title: '应用升级' }, async () => ({
      state, apiKey: 'private-api', secretKey: 'private-secret', privateKey: 'private-key', accessKey: 'private-access',
      otherCandidateKey: 'private-other', candidateKey: 'Bearer private-token', nested: { candidateKey: { data: 'private' } },
    }));
    const finished = await waitForBackgroundTaskCompletion(task.id);
    expect(finished?.result).toEqual({ state, candidateKey: '敏感内容已隐藏', nested: {} });
  });

  it('隐藏 JWT 字段、凭据赋值和请求头，嵌套结果与各展示出口保持一致', async () => {
    const { task } = startBackgroundTask({
      ...options, warningMessage: 'jwt: private-warning', notifyOnSuccess: true,
    }, async () => ({
      details: [{ jwt: 'private-cookie', JWT: 'private-session', text: 'jwt=private-text', tokenId: 9 }],
    }));
    const received = vi.fn();
    subscribeToBackgroundTask(task.id, received);
    const inputs = [
      'jwt=private-cookie', 'JWT: private-header', 'jwt_token=private-token', 'token=private-token',
      'access_token=private-access', 'refreshToken=private-refresh', 'api_key=private-key',
      'Authorization: Bearer private-header', 'AuThOrIzAtIoN: private-header', 'jWt=private-cookie',
      'Cookie: private-header', 'Bearer private-token', 'clientSecret=private-value', 'session_id=private-session',
      'sk-private-key', panelToken, 'password=private-password', 'passwd=private-passwd', 'secret=private-secret',
    ];
    for (const text of inputs) appendBackgroundTaskLog(task.id, text);
    const finished = await waitForBackgroundTaskCompletion(task.id);
    expect(finished?.logs.map(log => log.message)).toEqual(inputs.map(() => '敏感内容已隐藏'));
    expect(finished?.result).toEqual({ details: [{ tokenId: 9, text: '敏感内容已隐藏' }] });
    expect(finished?.warning).toBe('敏感内容已隐藏');
    expect(record).toHaveBeenLastCalledWith(expect.objectContaining({ message: '敏感内容已隐藏', level: 'warning' }));
    expect(notify).toHaveBeenCalledExactlyOnceWith('测试任务 部分完成', '敏感内容已隐藏', 'warning');
    expect(JSON.stringify(received.mock.calls)).not.toContain('private-');
  });

  it('在任务、订阅、事件和通知中清除面板令牌、口令和嵌套凭据，保留安全统计', async () => {
    const counts = {
      tokenId: 9, defaultTokenId: null, pendingTokenIds: [8, 9], apiKeyId: 4,
      syncedTokenCount: 2, tokenScanned: 3, keyCount: 0, discoveredApiToken: true, tokenStatus: 'active',
    };
    const { task } = startBackgroundTask({
      ...options,
      title: `连接 ${panelToken}`,
      warningMessage: `警告 ${panelToken}`,
      notifyOnSuccess: true,
    }, async () => ({
      ...counts,
      details: [{
        passwd: 'private-password', cookieHeader: 'private-cookie', rawCookieData: 'private-cookie-data',
        authHeader: 'private-header', proxyAuthorizationValue: 'private-auth', clientSecretValue: 'private-secret',
        upstreamTokenText: 'private-token', rawKeyMaterial: 'private-key', nested: [`面板 ${panelToken}`],
      }],
    }));
    const received = vi.fn();
    subscribeToBackgroundTask(task.id, received);
    appendBackgroundTaskLog(task.id, `读取 ${panelToken} 失败`);
    appendBackgroundTaskLog(task.id, 'cookieHeader=private-log');
    const finished = await waitForBackgroundTaskCompletion(task.id);
    expect(finished?.result).toMatchObject(counts);
    expect(finished?.logs).toHaveLength(2);
    expect(finished?.warning).toBeTruthy();
    expect(record).toHaveBeenCalledTimes(2);
    expect(notify).toHaveBeenCalledOnce();
    for (const output of [task, finished, received.mock.calls, record.mock.calls, notify.mock.calls]) {
      expect(JSON.stringify(output)).not.toContain(panelToken);
      expect(JSON.stringify(output)).not.toContain('private-');
    }
  });

  it('执行器和模板异常中的面板令牌与鉴权头均不写入失败提示和通知', async () => {
    const { task } = startBackgroundTask({
      ...options,
      failureTitle: 'authHeader=private-header',
      failureMessage: current => `失败 ${current.error}，原始值 ${panelToken}`,
    }, async () => { throw new Error(`无法访问 ${panelToken}`); });
    const received = vi.fn();
    subscribeToBackgroundTask(task.id, received);
    const finished = await waitForBackgroundTaskCompletion(task.id);
    expect(finished?.status).toBe('failed');
    expect(notify).toHaveBeenCalledOnce();
    const output = JSON.stringify([finished, received.mock.calls, record.mock.calls, notify.mock.calls]);
    expect(output).not.toContain(panelToken);
    expect(output).not.toContain('private-header');
  });

  it('执行器和监听器抛出无法读取属性的错误时仍发布失败终态，释放等待器和去重键', async () => {
    const inaccessible = Object.defineProperties(new Error(), {
      message: { get() { throw new Error('读取 message 失败'); } },
      code: { get() { throw new Error('读取 code 失败'); } },
    });
    const { task } = startBackgroundTask(options, async () => { throw inaccessible; });
    subscribeToBackgroundTask(task.id, event => {
      if (event.type === 'snapshot' && event.snapshot.status === 'failed') throw inaccessible;
    });
    const received = vi.fn();
    subscribeToBackgroundTask(task.id, received);
    const waiting = waitForBackgroundTaskCompletion(task.id, { timeoutMs: 500 });
    await vi.advanceTimersByTimeAsync(0);
    expect(getBackgroundTask(task.id)).toMatchObject({ status: 'failed', error: '未知错误' });
    expect(received).toHaveBeenLastCalledWith(expect.objectContaining({
      snapshot: expect.objectContaining({ status: 'failed', error: '未知错误' }),
    }));
    expect(subscriberCount()).toBe(0);
    expect(vi.getTimerCount()).toBe(0);
    expect(await waiting).toBe(getBackgroundTask(task.id));
    expect(startBackgroundTask(options, async () => true).reused).toBe(false);
  });

  it('监听器抛出无法读取 code 的错误时，其他订阅和等待器照常结束', async () => {
    // 让该次异常通过诊断限频。
    vi.advanceTimersByTime(60_000);
    const { task } = startBackgroundTask(options, async () => true);
    subscribeToBackgroundTask(task.id, event => {
      if (event.type === 'snapshot' && event.snapshot.status === 'succeeded') {
        throw { get code() { throw new Error('读取 code 失败'); } };
      }
    });
    const received = vi.fn();
    subscribeToBackgroundTask(task.id, received);
    const waiting = waitForBackgroundTaskCompletion(task.id);
    await vi.advanceTimersByTimeAsync(0);
    expect(received).toHaveBeenLastCalledWith(expect.objectContaining({
      snapshot: expect.objectContaining({ status: 'succeeded', result: true }),
    }));
    expect(subscriberCount()).toBe(0);
    expect((await waiting)?.status).toBe('succeeded');
    expect(getRunningTaskByDedupeKey(options.dedupeKey)).toBeNull();
  });
});

describe('异步任务订阅', () => {
  it('异步写入按初值、进度、终态的顺序串行完成，最后才关闭', async () => {
    const initial = Promise.withResolvers<void>();
    const terminal = Promise.withResolvers<void>();
    const finished = Promise.withResolvers<void>();
    const order: Array<number | string> = [];
    const { task } = startBackgroundTask(options, async () => true);
    subscribeToBackgroundTask(task.id, async event => {
      if (event.type !== 'snapshot') return;
      if (event.snapshot.revision === 2) await initial.promise;
      if (event.snapshot.status === 'succeeded') await terminal.promise;
      order.push(event.snapshot.revision);
    }, {
      onComplete() {
        order.push('complete');
        finished.resolve();
      },
    });
    appendBackgroundTaskLog(task.id, '第一条');
    expect((await waitForBackgroundTaskCompletion(task.id))?.status).toBe('succeeded');
    expect(order).toEqual([]);
    initial.resolve();
    await vi.advanceTimersByTimeAsync(0);
    expect(order).toEqual([2, 3]);
    terminal.resolve();
    await finished.promise;
    expect(order).toEqual([2, 3, 4, 'complete']);
    expect(subscriberCount()).toBe(0);
  });

  it('阻塞时 205 条日志只挂起一次写入，恢复后补发当前窗口和缺口', async () => {
    const gate = Promise.withResolvers<void>();
    const completed = Promise.withResolvers<void>();
    const received: BackgroundTaskEvent[] = [];
    const { task } = startBackgroundTask(options, async () => true);
    subscribeToBackgroundTask(task.id, async event => {
      received.push(event);
      await gate.promise;
    }, { onComplete: completed.resolve });
    for (let seq = 1; seq <= 205; seq++) appendBackgroundTaskLog(task.id, `进度 ${seq}`);
    const finished = await waitForBackgroundTaskCompletion(task.id);
    expect(received).toHaveLength(1);
    gate.resolve();
    await completed.promise;
    expect(received).toHaveLength(3);
    expect(received[1]).toMatchObject({
      snapshot: { firstLogSeq: 6, lastLogSeq: 205 }, logGap: true, logs: finished?.logs,
    });
    expect(received[2]).toMatchObject({ snapshot: { status: 'succeeded' }, logGap: false, logs: [] });
    expect(subscriberCount()).toBe(0);
  });

  it.each(['abort', 'unsubscribe', 'shutdown'])('写入仍挂起时 %s 立即结束，不再交付排队的版本', async mode => {
    const gate = Promise.withResolvers<void>();
    const controller = new AbortController();
    const listener = vi.fn(() => gate.promise);
    const onComplete = vi.fn();
    const { task } = startBackgroundTask(options, async () => true);
    const stop = subscribeToBackgroundTask(task.id, listener, { signal: controller.signal, onComplete });
    appendBackgroundTaskLog(task.id, '待交付');
    if (mode === 'abort') controller.abort();
    if (mode === 'unsubscribe') stop();
    if (mode === 'shutdown') shutdownBackgroundTaskSubscriptions();
    expect(onComplete).toHaveBeenCalledOnce();
    expect(subscriberCount()).toBe(0);
    expect(getEventListeners(controller.signal, 'abort')).toHaveLength(0);
    gate.resolve();
    await vi.advanceTimersByTimeAsync(0);
    expect(listener).toHaveBeenCalledOnce();
    expect(onComplete).toHaveBeenCalledOnce();
  });

  it('异步 not_found 回调返回前不关闭订阅', async () => {
    const gate = Promise.withResolvers<void>();
    const onComplete = vi.fn();
    subscribeToBackgroundTask('missing', () => gate.promise, { onComplete });
    expect(onComplete).not.toHaveBeenCalled();
    gate.resolve();
    await vi.advanceTimersByTimeAsync(0);
    expect(onComplete).toHaveBeenCalledOnce();
    expect(subscriberCount()).toBe(0);
  });

  it('关闭回调中同步注册新等待器及监听时不遗留计时器，之后仍可正常订阅', async () => {
    const { signal } = new AbortController();
    const { task } = startBackgroundTask(options, async () => true);
    const nested = vi.fn();
    let waiting: ReturnType<typeof waitForBackgroundTaskCompletion> | undefined;
    subscribeToBackgroundTask(task.id, vi.fn(), {
      onComplete() {
        subscribeToBackgroundTask(task.id, nested, { signal });
        waiting = waitForBackgroundTaskCompletion(task.id, { timeoutMs: 500, signal });
      },
    });
    shutdownBackgroundTaskSubscriptions();
    expect(subscriberCount()).toBe(0);
    expect(getEventListeners(signal, 'abort')).toHaveLength(0);
    expect(vi.getTimerCount()).toBe(0);
    expect(nested).not.toHaveBeenCalled();
    expect(await waiting).toBeNull();
    expect((await waitForBackgroundTaskCompletion(task.id))?.status).toBe('succeeded');
  });
});

describe('日志游标与旧订阅接口', () => {
  it.each(['running', 'succeeded'])('初读返回 %s，旧监听重入发布第二条及终态时，新监听仍按序收到两条', async status => {
    const { task } = startBackgroundTask(options, async () => true);
    const running = getBackgroundTask(task.id)!;
    appendBackgroundTaskLog(task.id, '第一条');
    const first = getBackgroundTask(task.id)!;
    appendBackgroundTaskLog(task.id, '第二条');
    const second = getBackgroundTask(task.id)!;
    const finished = (await waitForBackgroundTaskCompletion(task.id))!;
    let readingNewSubscriber = false;
    const source = new BackgroundTaskSubscriptions(() => {
      if (!readingNewSubscriber) return running;
      source.publish(first, running.lastLogSeq);
      return status === 'running' ? running : finished;
    });
    source.subscribeLogs(task.id, entry => {
      if (entry.seq === 1) {
        source.publish(second, first.lastLogSeq);
        source.publish(finished, second.lastLogSeq);
      }
    });
    readingNewSubscriber = true;
    const received: number[] = [];
    source.subscribeLogs(task.id, entry => received.push(entry.seq));
    expect(received).toEqual([1, 2]);
    expect(source.size).toBe(0);
  });

  it('运行中尚无日志，版本相同但日志游标超前时仍纠正快照', () => {
    const { task } = startBackgroundTask(options, async () => true);
    const received = vi.fn();
    const stop = subscribeToBackgroundTask(task.id, received, { sinceRevision: 2, sinceLogSeq: 1 });
    expect(received).toHaveBeenCalledExactlyOnceWith({
      type: 'snapshot', snapshot: expect.objectContaining({ revision: 2, lastLogSeq: 0 }), logs: [], logGap: false,
    });
    stop();
  });

  it('一批补发两条日志，在第一条中退订立即停止交付', () => {
    const { task } = startBackgroundTask(options, async () => true);
    const logs: number[] = [];
    subscribeToBackgroundTaskLogs(task.id, entry => {
      if (entry.seq === 1) appendBackgroundTaskLog(task.id, '第二条');
    });
    const stop = subscribeToBackgroundTaskLogs(task.id, entry => {
      logs.push(entry.seq);
      stop();
    });
    appendBackgroundTaskLog(task.id, '第一条');
    expect(logs).toEqual([1]);
  });

  it('异步日志写入依次完成，退订后不会恢复未写完的批次', async () => {
    const { task } = startBackgroundTask(options, async () => true);
    const first = Promise.withResolvers<void>();
    const second = Promise.withResolvers<void>();
    const logs: number[] = [];
    const stop = subscribeToBackgroundTaskLogs(task.id, async entry => {
      logs.push(entry.seq);
      if (entry.seq === 1) await first.promise;
      if (entry.seq === 2) await second.promise;
    });
    for (const text of ['第一条', '第二条', '第三条']) appendBackgroundTaskLog(task.id, text);
    expect(logs).toEqual([1]);
    first.resolve();
    await vi.advanceTimersByTimeAsync(0);
    expect(logs).toEqual([1, 2]);
    stop();
    second.resolve();
    await vi.advanceTimersByTimeAsync(0);
    expect(logs).toEqual([1, 2]);
    expect(subscriberCount()).toBe(0);
  });

  it.each(['running', 'succeeded'])('初次读到 %s 期间收到末条日志和终态，仅交付注册后新增的日志', async status => {
    const { task } = startBackgroundTask(options, async () => true);
    appendBackgroundTaskLog(task.id, '旧日志');
    const running = getBackgroundTask(task.id)!;
    const last = appendBackgroundTaskLog(task.id, '末条日志');
    const progress = getBackgroundTask(task.id)!;
    const finished = (await waitForBackgroundTaskCompletion(task.id))!;
    const source = new BackgroundTaskSubscriptions(() => {
      source.publish(progress, running.lastLogSeq);
      source.publish(finished, progress.lastLogSeq);
      return status === 'running' ? running : finished;
    });
    const received = vi.fn();
    source.subscribeLogs(task.id, received);
    expect(received).toHaveBeenCalledExactlyOnceWith(last);
    expect(source.size).toBe(0);
    subscribeToBackgroundTaskLogs(task.id, received);
    expect(received).toHaveBeenCalledOnce();
  });
});
