import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import type { FastifyInstance } from 'fastify';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

const buildModelAvailabilityProbeTaskDedupeKeyMock = vi.fn();
const queueModelAvailabilityProbeTaskMock = vi.fn();
const getBackgroundTaskMock = vi.fn();
const getRunningTaskByDedupeKeyMock = vi.fn();
const waitForBackgroundTaskCompletionMock = vi.fn();

vi.mock('../../services/modelAvailabilityProbeService.js', async () => {
  const actual = await vi.importActual<typeof import('../../services/modelAvailabilityProbeService.js')>('../../services/modelAvailabilityProbeService.js');
  return {
    ...actual,
    buildModelAvailabilityProbeTaskDedupeKey: (...args: unknown[]) => buildModelAvailabilityProbeTaskDedupeKeyMock(...args),
    queueModelAvailabilityProbeTask: (...args: unknown[]) => queueModelAvailabilityProbeTaskMock(...args),
  };
});

vi.mock('../../services/backgroundTaskService.js', async () => {
  const actual = await vi.importActual<typeof import('../../services/backgroundTaskService.js')>('../../services/backgroundTaskService.js');
  return {
    ...actual,
    getBackgroundTask: (...args: unknown[]) => getBackgroundTaskMock(...args),
    getRunningTaskByDedupeKey: (...args: unknown[]) => getRunningTaskByDedupeKeyMock(...args),
    waitForBackgroundTaskCompletion: (...args: unknown[]) => waitForBackgroundTaskCompletionMock(...args),
  };
});

describe('/api/models/probe', () => {
  let app: FastifyInstance;

  beforeAll(async () => {
    await migrateTestDb();
    const routesModule = await import('./stats.js');
    app = await createRouteApp(routesModule.statsRoutes);
  });

  beforeEach(() => {
    buildModelAvailabilityProbeTaskDedupeKeyMock.mockReset();
    queueModelAvailabilityProbeTaskMock.mockReset();
    getBackgroundTaskMock.mockReset();
    getRunningTaskByDedupeKeyMock.mockReset();
    waitForBackgroundTaskCompletionMock.mockReset();
    getRunningTaskByDedupeKeyMock.mockReturnValue(null);
    queueModelAvailabilityProbeTaskMock.mockReturnValue({ task: { id: 'task-7' }, reused: false });
  });

  it('rejects non-object request bodies instead of defaulting to a full probe', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/models/probe',
      headers: {
        'content-type': 'application/json',
      },
      payload: '"oops"',
    });

    expect(response.statusCode).toBe(400);
    expect(queueModelAvailabilityProbeTaskMock).not.toHaveBeenCalled();
  });

  it('rejects loosely formatted account ids instead of truncating them', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/models/probe',
      payload: {
        accountId: '1e2',
      },
    });

    expect(response.statusCode).toBe(400);
    expect(queueModelAvailabilityProbeTaskMock).not.toHaveBeenCalled();
  });

  it('rejects account ids that exceed the safe integer range', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/models/probe',
      payload: {
        accountId: '9007199254740993',
      },
    });

    expect(response.statusCode).toBe(400);
    expect(queueModelAvailabilityProbeTaskMock).not.toHaveBeenCalled();
  });

  it.each([true, false])('等待失败时保持 500 和错误消息，按任务结果附带完整诊断回执（有回执 %s）', async (hasResult) => {
    const result = hasResult ? {
      outcome: 'infrastructure_error', rebuild: 'completed',
      summary: { totalAccounts: 1, failed: 1, updatedRows: 1, rebuiltRoutes: true },
      results: [{ accountId: 7, items: [
        { status: 'supported' }, { status: 'write_unconfirmed' }, { status: 'not_started' },
      ] }],
    } : null;
    waitForBackgroundTaskCompletionMock.mockResolvedValue({
      id: 'task-7', status: 'failed', error: '模型探测中断', result,
    });
    const response = await app.inject({
      method: 'POST', url: '/api/models/probe', payload: { accountId: 7, wait: true },
    });
    expect(response.statusCode).toBe(500);
    expect(response.json()).toEqual({
      success: false, status: 'failed', reused: false, jobId: 'task-7', message: '模型探测中断',
      ...(hasResult ? { result } : {}),
    });
  });

  it('reuses the running deduped task for wait=true requests', async () => {
    buildModelAvailabilityProbeTaskDedupeKeyMock.mockReturnValue('model-availability-probe-7');
    getRunningTaskByDedupeKeyMock.mockReturnValue({
      id: 'task-7',
      status: 'running',
    });
    const completedTask = {
      id: 'task-7',
      status: 'succeeded',
      result: {
        results: [],
        summary: {
          totalAccounts: 1,
          success: 1,
          failed: 0,
          skipped: 0,
          scanned: 3,
          supported: 2,
          unsupported: 1,
          inconclusive: 0,
          skippedModels: 0,
          updatedRows: 1,
          rebuiltRoutes: true,
        },
      },
    };
    waitForBackgroundTaskCompletionMock.mockResolvedValue(completedTask);

    const response = await app.inject({
      method: 'POST',
      url: '/api/models/probe',
      payload: {
        accountId: 7,
        wait: true,
      },
    });

    expect(response.statusCode).toBe(200);
    expect(queueModelAvailabilityProbeTaskMock).not.toHaveBeenCalled();
    expect(waitForBackgroundTaskCompletionMock).toHaveBeenCalledWith('task-7');
    expect(response.json()).toMatchObject({
      success: true,
      reused: true,
      jobId: 'task-7',
      summary: {
        totalAccounts: 1,
        scanned: 3,
        supported: 2,
        unsupported: 1,
      },
    });
  });
});
