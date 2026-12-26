import { migrateTestDb } from '../test-fixtures/tempDb.js';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';

type BackgroundTaskModule = typeof import('./backgroundTaskService.js');

describe('background task log streaming', () => {
  let __resetBackgroundTasksForTests: BackgroundTaskModule['__resetBackgroundTasksForTests'];
  let appendBackgroundTaskLog: BackgroundTaskModule['appendBackgroundTaskLog'];
  let getBackgroundTask: BackgroundTaskModule['getBackgroundTask'];
  let startBackgroundTask: BackgroundTaskModule['startBackgroundTask'];
  let subscribeToBackgroundTaskLogs: BackgroundTaskModule['subscribeToBackgroundTaskLogs'];

  // 任务事件写入 events 表；先迁移临时库，再加载会打开连接的服务模块。
  beforeAll(async () => {
    await migrateTestDb();
    ({
      __resetBackgroundTasksForTests,
      appendBackgroundTaskLog,
      getBackgroundTask,
      startBackgroundTask,
      subscribeToBackgroundTaskLogs,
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

  it('appends log entries in order and exposes them through task lookups', async () => {
    let releaseRunner: (() => void) | null = null;
    const runnerGate = new Promise<void>((resolve) => {
      releaseRunner = resolve;
    });

    const { task } = startBackgroundTask(
      {
        type: 'update-center.update',
        title: '更新部署',
      },
      async () => {
        await runnerGate;
        return { success: true };
      },
    );

    appendBackgroundTaskLog(task.id, 'Resolving target version');
    appendBackgroundTaskLog(task.id, 'Switching local release');

    const currentTask = getBackgroundTask(task.id);
    expect(currentTask?.logs).toEqual([
      expect.objectContaining({ seq: 1, message: 'Resolving target version' }),
      expect.objectContaining({ seq: 2, message: 'Switching local release' }),
    ]);

    releaseRunner?.();
  });

  it('notifies subscribers when new log entries arrive', async () => {
    let releaseRunner: (() => void) | null = null;
    const runnerGate = new Promise<void>((resolve) => {
      releaseRunner = resolve;
    });

    const { task } = startBackgroundTask(
      {
        type: 'update-center.update',
        title: '更新部署',
      },
      async () => {
        await runnerGate;
        return { success: true };
      },
    );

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
    releaseRunner?.();
  });

  it('trims old log entries to a bounded buffer', async () => {
    let releaseRunner: (() => void) | null = null;
    const runnerGate = new Promise<void>((resolve) => {
      releaseRunner = resolve;
    });

    const { task } = startBackgroundTask(
      {
        type: 'update-center.update',
        title: '更新部署',
      },
      async () => {
        await runnerGate;
        return { success: true };
      },
    );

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

    releaseRunner?.();
  });
});
