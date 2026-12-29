import { createRouteApp, migrateTestDb } from '../test-fixtures/tempDb.js';
import { RELEASE_NODE_MAJOR } from '../../../scripts/runtime/update-contract.mjs';
import type { FastifyInstance } from 'fastify';
import { healthRoute } from '../routes/health.js';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

const mocks = vi.hoisted(() => ({
  getLocalStatus: vi.fn(),
  installRelease: vi.fn(),
  rollbackRelease: vi.fn(),
  getStatus: vi.fn(),
  refreshStatus: vi.fn(),
}));

vi.mock('../services/updateCenterLocalUpdateService.js', () => ({
  getUpdateCenterLocalStatus: (...args: unknown[]) => mocks.getLocalStatus(...args),
  installUpdateCenterRelease: (...args: unknown[]) => mocks.installRelease(...args),
  rollbackUpdateCenter: (...args: unknown[]) => mocks.rollbackRelease(...args),
}));

vi.mock('../services/updateCenterStatusService.js', () => ({
  getUpdateCenterStatus: (...args: unknown[]) => mocks.getStatus(...args),
  refreshUpdateCenterStatusCache: (...args: unknown[]) => mocks.refreshStatus(...args),
}));

type BackgroundTaskModule = typeof import('../services/backgroundTaskService.js');

const defaultRuntimeState = {
  schemaVersion: 1,
  updateState: 'healthy' as const,
  currentVersion: '1.2.3',
  previousVersion: '1.1.0',
  installedVersions: ['1.2.3', '1.1.0'],
  restartPending: false,
  taskId: null,
  lastError: null,
  updatedAt: null,
  lastCheckedAt: null,
  lastCheckError: null,
  lastResolvedSource: null,
  lastResolvedDisplayVersion: null,
  lastResolvedCandidateKey: null,
  lastNotifiedCandidateKey: null,
  lastNotifiedAt: null,
  statusSnapshot: null,
};

function supportedLocalStatus(overrides: Record<string, unknown> = {}) {
  return {
    capability: {
      supported: true,
      mode: 'local-bundle',
      reason: null,
      runtimeDir: '/tmp/metapi-runtime',
      architecture: 'amd64',
      platform: 'linux',
      nodeMajor: RELEASE_NODE_MAJOR,
      persistent: true,
      writable: true,
      currentVersion: '1.2.3',
    },
    state: { ...defaultRuntimeState },
    pending: null,
    installedVersions: [
      { version: '1.2.3', path: '/tmp/metapi-runtime/releases/1.2.3', manifest: {}, current: true, previous: false },
      { version: '1.1.0', path: '/tmp/metapi-runtime/releases/1.1.0', manifest: {}, current: false, previous: true },
    ],
    ...overrides,
  };
}

function successfulInstall() {
  return {
    success: true,
    taskId: 'task-placeholder',
    targetVersion: '1.3.0',
    previousVersion: '1.2.3',
    releasePath: '/tmp/metapi-runtime/releases/1.3.0',
    archiveSha256: 'a'.repeat(64),
    restartRequired: true,
    state: {
      ...defaultRuntimeState,
      updateState: 'restarting' as const,
      currentVersion: '1.3.0',
      previousVersion: '1.2.3',
      restartPending: true,
    },
  };
}

function successfulRollback() {
  return {
    success: true,
    taskId: 'task-placeholder',
    targetVersion: '1.1.0',
    previousVersion: '1.2.3',
    restartRequired: true,
    state: {
      ...defaultRuntimeState,
      updateState: 'restarting' as const,
      currentVersion: '1.1.0',
      previousVersion: '1.2.3',
      restartPending: true,
    },
  };
}

describe('update center routes', () => {
  let app: FastifyInstance;
  let settings: typeof import('../services/updateCenterConfigService.js');
  let resetBackgroundTasks: BackgroundTaskModule['__resetBackgroundTasksForTests'];
  let waitForBackgroundTaskCompletion: BackgroundTaskModule['waitForBackgroundTaskCompletion'];
  const call = (name: string, payload?: object) => app.inject({
    method: payload ? 'POST' : 'GET', url: '/api/trpc/updates.' + name, payload,
  });

  beforeAll(async () => {
    await migrateTestDb();
    settings = await import('../services/updateCenterConfigService.js');
    const backgroundTaskModule = await import('../services/backgroundTaskService.js');
    resetBackgroundTasks = backgroundTaskModule.__resetBackgroundTasksForTests;
    waitForBackgroundTaskCompletion = backgroundTaskModule.waitForBackgroundTaskCompletion;
    vi.stubEnv('UPDATE_CENTER_DISABLE_RESTART', '1');
    app = await createRouteApp();
    await app.register(healthRoute);
    await app.register((await import('./index.js')).registerAdminRpc);
  });

  beforeEach(async () => {
    await settings.saveUpdateCenterConfig(settings.getDefaultUpdateCenterConfig());
    mocks.getLocalStatus.mockReset().mockResolvedValue(supportedLocalStatus());
    mocks.installRelease.mockReset().mockResolvedValue(successfulInstall());
    mocks.rollbackRelease.mockReset().mockResolvedValue(successfulRollback());
    mocks.getStatus.mockReset().mockResolvedValue({ status: 'cached' });
    mocks.refreshStatus.mockReset().mockResolvedValue({ status: 'refreshed' });
    resetBackgroundTasks();
  });

  afterAll(async () => {
    vi.unstubAllEnvs();
    await app.close();
  });

  it('exposes a public health probe with the running release version', async () => {
    const response = await app.inject({ method: 'GET', url: '/healthz' });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({ status: 'ok', ready: true, version: expect.any(String) });
  });

  it('reports the version registered for this server throughout its lifetime', async () => {
    const initial = await app.inject({ method: 'GET', url: '/healthz' });
    const previous = process.env.METAPI_RELEASE_VERSION;
    process.env.METAPI_RELEASE_VERSION = '99.0.0';
    try {
      const response = await app.inject({ method: 'GET', url: '/healthz' });
      expect(response.json()).toEqual(initial.json());
    } finally {
      if (previous === undefined) delete process.env.METAPI_RELEASE_VERSION;
      else process.env.METAPI_RELEASE_VERSION = previous;
    }
  });

  it('只持久化已声明的配置，返回完整配置', async () => {
    const patch = { enabled: true, channel: 'development', autoCheck: true };
    expect((await call('configure', patch)).json()).toEqual({ result: { data: patch } });
    expect((await call('configure', { enabled: false, source: 'old' })).statusCode).toBe(400);
    expect(await settings.loadUpdateCenterConfig()).toEqual(patch);
  });

  it('读取缓存不触发发现，显式检查一次，响应不含本机路径', async () => {
    const cached = {
      supported: true, mode: 'local-bundle', reason: null, currentVersion: '1.2.3',
      latestRelease: null, installedVersions: [], updateState: 'idle', restartPending: false,
      canUpdate: false, canRollback: false, lastError: null, config: settings.getDefaultUpdateCenterConfig(),
    };
    const refreshed = { ...cached, currentVersion: '1.3.0' };
    mocks.getStatus.mockResolvedValue({ ...cached, runtimeDir: 'private-directory' });
    mocks.refreshStatus.mockResolvedValue({ status: refreshed });
    expect((await call('status')).json().result.data).toEqual(cached);
    expect(mocks.refreshStatus).not.toHaveBeenCalled();
    expect((await call('check', {})).json().result.data).toEqual(refreshed);
    const invalid = await call('check', { unexpected: true });
    expect(invalid.statusCode).toBe(400);
    expect(invalid.body).not.toContain('unexpected');
    expect(mocks.getStatus).toHaveBeenCalledTimes(1);
    expect(mocks.refreshStatus).toHaveBeenCalledTimes(1);
  });

  it('拒绝已移除的别名、旧字段和非发布版本，不执行切换', async () => {
    expect((await call('configure', { enabled: true })).statusCode).toBe(200);
    for (const payload of [
      { action: 'deploy', targetTag: '1.3.0' },
      { action: 'rollback', targetRevision: '1.1.0' },
      { action: 'deploy', targetVersion: '1.3.0-rc.1' },
      { action: 'deploy', targetVersion: '1.3.0', source: 'github-release' },
      { action: 'rollback', targetVersion: 11 },
    ]) expect((await call('submit', payload)).statusCode).toBe(400);
    expect(mocks.getLocalStatus).not.toHaveBeenCalled();
  });

  it('验证开关、通道、能力和待重启状态，不能在等待重启时重发', async () => {
    const payload = { action: 'deploy', targetVersion: '1.4.1-dev.12' };
    expect((await call('submit', payload)).statusCode).toBe(400);
    expect((await call('configure', { enabled: true })).statusCode).toBe(200);
    expect((await call('submit', payload)).statusCode).toBe(400);
    expect(mocks.getLocalStatus).not.toHaveBeenCalled();
    expect((await call('configure', { channel: 'development' })).json().result.data).toEqual({
      enabled: true, channel: 'development', autoCheck: false,
    });
    mocks.getLocalStatus.mockResolvedValueOnce(supportedLocalStatus({ capability: { supported: false, reason: 'private' } }));
    const unsupported = await call('submit', payload);
    expect(unsupported.statusCode).toBe(409);
    expect(unsupported.body).not.toContain('private');
    mocks.getLocalStatus.mockResolvedValueOnce(supportedLocalStatus({ pending: {} }));
    expect((await call('submit', payload)).statusCode).toBe(409);
    expect(mocks.installRelease).not.toHaveBeenCalled();
    const accepted = (await call('submit', payload)).json().result.data;
    await waitForBackgroundTaskCompletion(accepted.taskId);
    expect(mocks.installRelease).toHaveBeenCalledWith(expect.objectContaining({
      targetVersion: '1.4.1-dev.12', channel: 'development', taskId: accepted.taskId,
    }));
  });

  it('同一升级复用任务，回退有独立编号，只向调用者返回回执', async () => {
    expect((await call('configure', { enabled: true })).statusCode).toBe(200);
    const gate = Promise.withResolvers<void>();
    mocks.installRelease.mockImplementationOnce(async ({ onProgress }) => {
      onProgress({ downloadedBytes: 12, totalBytes: 24 });
      await gate.promise;
      return successfulInstall();
    });
    const payload = { action: 'deploy', targetVersion: 'v1.3.0' };
    try {
      const first = (await call('submit', payload)).json().result.data;
      expect(first).toEqual({ taskId: expect.any(String), reused: false });
      expect((await call('submit', payload)).json().result.data).toEqual({ ...first, reused: true });
      const rollback = (await call('submit', { action: 'rollback', targetVersion: 'v1.1.0' })).json().result.data;
      expect(rollback.taskId).not.toBe(first.taskId);
      expect((await waitForBackgroundTaskCompletion(rollback.taskId))?.status).toBe('succeeded');
      expect(mocks.rollbackRelease).toHaveBeenCalledExactlyOnceWith({ targetVersion: '1.1.0', taskId: rollback.taskId });
      gate.resolve();
      const task = await waitForBackgroundTaskCompletion(first.taskId);
      expect(task?.status).toBe('succeeded');
      expect(task?.logs).toEqual(expect.arrayContaining([
        expect.objectContaining({ message: '下载进度 12/24 bytes' }),
        expect.objectContaining({ message: expect.stringContaining('等待应用进程重启并确认健康状态') }),
      ]));
      expect(mocks.installRelease).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ targetVersion: '1.3.0', taskId: first.taskId }));
    } finally {
      gate.resolve();
    }
  });

  it('省略版本时由更新服务选择最新发布或上一个本地版本', async () => {
    expect((await call('configure', { enabled: true })).statusCode).toBe(200);
    for (const action of ['deploy', 'rollback']) {
      const { taskId } = (await call('submit', { action })).json().result.data;
      await waitForBackgroundTaskCompletion(taskId);
      const execute = action === 'deploy' ? mocks.installRelease : mocks.rollbackRelease;
      expect(execute).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ taskId }));
      expect(execute.mock.calls[0][0]).not.toHaveProperty('targetVersion');
    }
  });
});
