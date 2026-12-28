/// <reference lib="es2024.promise" />
import { migrateTestDb } from '../test-fixtures/tempDb.js';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';

type BackgroundTaskModule = typeof import('./backgroundTaskService.js');

describe('background task log streaming', () => {
  let __resetBackgroundTasksForTests: BackgroundTaskModule['__resetBackgroundTasksForTests'];
  let appendBackgroundTaskLog: BackgroundTaskModule['appendBackgroundTaskLog'];
  let getBackgroundTask: BackgroundTaskModule['getBackgroundTask'];
  let startBackgroundTask: BackgroundTaskModule['startBackgroundTask'];
  let subscribeToBackgroundTaskLogs: BackgroundTaskModule['subscribeToBackgroundTaskLogs'];
  let subscribeToBackgroundTask: BackgroundTaskModule['subscribeToBackgroundTask'];
  let waitForBackgroundTaskCompletion: BackgroundTaskModule['waitForBackgroundTaskCompletion'];

  // 任务事件写入 events 表；先迁移临时库，再加载会打开连接的服务模块。
  beforeAll(async () => {
    await migrateTestDb();
    ({
      __resetBackgroundTasksForTests,
      appendBackgroundTaskLog,
      getBackgroundTask,
      startBackgroundTask,
      subscribeToBackgroundTaskLogs,
      subscribeToBackgroundTask,
      waitForBackgroundTaskCompletion,
    } = await import('./backgroundTaskService.js'));
  });

  afterEach(() => {
    __resetBackgroundTasksForTests();
    vi.restoreAllMocks();
  });

  it('失败通知也失败时保留原任务错误并释放去重键', async () => {
    const notify = await import('./notifyService.js');
    vi.spyOn(notify, 'sendNotification').mockRejectedValueOnce(new Error('notification failed'));
    const warning = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const options = { type: 'test', title: '测试任务', dedupeKey: 'failure-event' };
    const { task } = startBackgroundTask(options, async () => { throw new Error('task failed'); });
    await vi.waitFor(() => expect(warning).toHaveBeenCalledWith(expect.stringContaining('BackgroundTask')));
    expect(getBackgroundTask(task.id)).toMatchObject({ status: 'failed', error: 'task failed' });
    expect(startBackgroundTask(options, async () => true).reused).toBe(false);
  });

  it.each([
    ['会话', 'jwt=synthetic-cookie', true],
    ['同步统计', 'tokenId=9, syncedTokenCount=3', false],
    ['令牌总数', 'totalTokens=42', false],
    ['登录状态', 'HTTP 401 Unauthorized: login expired', false],
  ] as const)('%s在日志、失败快照、事件表和通知中使用相同的脱敏规则', async (title, text, sensitive) => {
    const { db, schema } = await import('../db/index.js');
    const notify = await import('./notifyService.js');
    const send = vi.spyOn(notify, 'sendNotification').mockResolvedValue({
      throttled: false, channels: [], attempted: 0, succeeded: 0, failed: 0, failedChannels: [],
    });
    const { task } = startBackgroundTask({
      type: 'test', title, failureMessage: current => current.error ?? '',
    }, async () => { throw new Error(text); });
    const received = vi.fn();
    subscribeToBackgroundTask(task.id, received);
    appendBackgroundTaskLog(task.id, text);
    const finished = await waitForBackgroundTaskCompletion(task.id);
    const expected = sensitive ? '敏感内容已隐藏' : text;
    const outcome = { status: 'failed', error: expected, message: expected };
    expect(finished).toMatchObject({ ...outcome, logs: [{ message: expected }] });
    expect(received.mock.lastCall?.[0].snapshot).toMatchObject(outcome);
    expect(received.mock.calls.flatMap(([event]) => event.logs)).toMatchObject([{ message: expected }]);
    const events = await db.select().from(schema.events).all();
    expect(events).toContainEqual(expect.objectContaining({ title: title + ' 失败', message: expected, level: 'error' }));
    expect(send).toHaveBeenCalledExactlyOnceWith(title + ' 失败', expected, 'error');
  });

  function startUpdateTask() {
    const runner = Promise.withResolvers<{ success: boolean }>();
    const { task } = startBackgroundTask({ type: 'update-center.update', title: '更新部署' }, () => runner.promise);
    return {
      task,
      finish() {
        runner.resolve({ success: true });
        return waitForBackgroundTaskCompletion(task.id);
      },
    };
  }

  it('appends log entries in order and exposes them through task lookups', async () => {
    const { task, finish } = startUpdateTask();

    appendBackgroundTaskLog(task.id, 'Resolving target version');
    appendBackgroundTaskLog(task.id, 'Switching local release');

    const currentTask = getBackgroundTask(task.id);
    expect(currentTask?.logs).toEqual([
      expect.objectContaining({ seq: 1, message: 'Resolving target version' }),
      expect.objectContaining({ seq: 2, message: 'Switching local release' }),
    ]);

    await finish();
  });

  it('notifies subscribers when new log entries arrive', async () => {
    const { task, finish } = startUpdateTask();

    const received: string[] = [];
    const unsubscribe = subscribeToBackgroundTaskLogs(task.id, (entry) => {
      received.push(entry.message);
    });

    appendBackgroundTaskLog(task.id, 'Waiting for rollout');
    appendBackgroundTaskLog(task.id, 'Deployment complete');

    expect(received).toEqual([
      'Waiting for rollout',
      'Deployment complete',
    ]);

    unsubscribe();
    await finish();
  });

  it('trims old log entries to a bounded buffer', async () => {
    const { task, finish } = startUpdateTask();

    for (let index = 1; index <= 250; index += 1) {
      appendBackgroundTaskLog(task.id, `line-${index}`);
    }

    const currentTask = getBackgroundTask(task.id);
    expect(currentTask?.logs).toHaveLength(200);
    expect(currentTask?.logs[0]).toMatchObject({
      seq: 51,
      message: 'line-51',
    });
    expect(currentTask?.logs.at(-1)).toMatchObject({
      seq: 250,
      message: 'line-250',
    });

    await finish();
  });
});
