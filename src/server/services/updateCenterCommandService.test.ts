import { migrateTestDb } from '../test-fixtures/tempDb.js';
import { createTempDir } from '../test-fixtures/tempDir.js';
import { beforeAll, beforeEach, afterEach, expect, it, vi } from 'vitest';
import * as runtime from './updateCenterRuntimeStateService.js';

vi.mock('./notifyService.js', () => ({ sendNotification: vi.fn() }));

let stubLocalCommands: () => void;
let commands: typeof import('./updateCenterCommandService.js');
let local: typeof import('./updateCenterLocalUpdateService.js');
let tasks: typeof import('./backgroundTaskService.js');
let database: Awaited<ReturnType<typeof migrateTestDb>>;
const deploy = { action: 'deploy', targetVersion: 'v2.3.0' };
const rollback = { action: 'rollback' };

beforeAll(async () => {
  database = await migrateTestDb();
});

async function loadProcess() {
  [commands, local, tasks] = await Promise.all([
    import('./updateCenterCommandService.js'),
    import('./updateCenterLocalUpdateService.js'),
    import('./backgroundTaskService.js'),
  ]);
  // 每次模拟进程启动只读取一次原函数。重复安装测试替身也不会调用上一次的替身。
  const inspect = local.getUpdateCenterLocalStatus;
  return () => {
    vi.spyOn(local, 'getUpdateCenterLocalStatus').mockImplementation(async (runtimeDir) => {
      const status = await inspect(runtimeDir);
      status.capability.supported = true;
      return status;
    });
    vi.spyOn(local, 'installUpdateCenterRelease').mockRejectedValue(new Error('private-install-error'));
    vi.spyOn(local, 'rollbackUpdateCenter').mockRejectedValue(new Error('private-rollback-error'));
  };
}

beforeAll(async () => {
  stubLocalCommands = await loadProcess();
});

beforeEach(async () => {
  vi.stubEnv('UPDATE_CENTER_RUNTIME_DIR', createTempDir('metapi-ops-runtime-'));
  vi.stubEnv('UPDATE_CENTER_DISABLE_RESTART', 'false');
  stubLocalCommands();
  await database.db.delete(database.schema.settings).run();
  await commands.changeUpdateConfig({ enabled: true });
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  vi.doUnmock('../db/index.js');
});

it('并发保存的配置按提交顺序合并，前一次失败不会阻塞或覆盖后续写入', async () => {
  const storage = await import('./updateCenterConfigService.js');
  vi.spyOn(storage, 'saveUpdateCenterConfig').mockRejectedValueOnce(new Error('private-write-failure'));

  const [failed, disabled, updated] = await Promise.allSettled([
    commands.changeUpdateConfig({ channel: 'development' }),
    commands.changeUpdateConfig({ enabled: false }),
    commands.changeUpdateConfig({ autoCheck: true }),
  ]);

  expect(failed).toMatchObject({ status: 'rejected', reason: { statusCode: 500 } });
  expect(disabled).toMatchObject({ status: 'fulfilled', value: { enabled: false, autoCheck: false } });
  const expected = { enabled: false, autoCheck: true, channel: 'stable' };
  expect(updated).toEqual({ status: 'fulfilled', value: expected });
  expect(await storage.loadUpdateCenterConfig()).toEqual(expected);
});

it('拒绝旧参数、非发布版本、正式通道开发版、禁用和无法确认的持久状态', async () => {
  for (const input of [
    { ...deploy, targetTag: 'v2.3.0' }, { ...rollback, targetRevision: '2.1.0' }, { ...deploy, source: 'file' },
    { ...deploy, targetVersion: '2.3.0-rc.1' }, { ...deploy, targetVersion: '2.3.0-dev.3' },
  ]) {
    await expect(commands.submitUpdateCommand(input, vi.fn())).rejects.toMatchObject({ statusCode: 400 });
  }
  vi.mocked(local.getUpdateCenterLocalStatus).mockRejectedValueOnce(new Error('private-state-error'));
  await expect(commands.submitUpdateCommand(deploy, vi.fn())).rejects.toMatchObject({ statusCode: 409, message: expect.not.stringContaining('private') });
  await runtime.patchUpdateCenterRuntimeState({ startupBlocked: true });
  await expect(commands.submitUpdateCommand(rollback, vi.fn())).rejects.toMatchObject({ statusCode: 409 });
  await commands.changeUpdateConfig({ enabled: false, autoCheck: true });
  await expect(commands.submitUpdateCommand(rollback, vi.fn())).rejects.toMatchObject({ statusCode: 400 });
  expect(local.installUpdateCenterRelease).not.toHaveBeenCalled();
  expect(local.rollbackUpdateCenter).not.toHaveBeenCalled();
});

it.each([deploy, rollback])('$action 失败只执行一次，不请求重启，观察任务不会重发命令', async (input) => {
  const restart = vi.fn();
  const { taskId } = await commands.submitUpdateCommand(input, restart);
  await vi.waitFor(() => expect(tasks.getBackgroundTask(taskId)?.status).toBe('failed'));
  const task = tasks.getBackgroundTask(taskId);
  expect(JSON.stringify(task)).not.toContain('private');
  expect(restart).not.toHaveBeenCalled();
  expect(local.installUpdateCenterRelease).toHaveBeenCalledTimes(input.action === 'deploy' ? 1 : 0);
  expect(local.rollbackUpdateCenter).toHaveBeenCalledTimes(input.action === 'rollback' ? 1 : 0);
  expect(await runtime.observeUpdateCenterPendingState()).toBeNull();
});

it('回退已准备就绪时尊重禁用自动重启，观察日志异常不撤销切换', async () => {
  vi.stubEnv('UPDATE_CENTER_DISABLE_RESTART', 'on');
  vi.spyOn(tasks, 'appendBackgroundTaskLog').mockImplementation(() => { throw new Error('observer'); });
  vi.mocked(local.rollbackUpdateCenter).mockImplementation(async ({ taskId } = {}) => ({
    success: true, taskId: taskId!, targetVersion: '2.1.0', previousVersion: '2.2.0', restartRequired: true,
    state: await runtime.patchUpdateCenterRuntimeState({ restartPending: true, updateState: 'restarting' }),
  }));
  const restart = vi.fn();
  const { taskId } = await commands.submitUpdateCommand({ ...rollback, targetVersion: 'v2.1.0' }, restart);
  await vi.waitFor(() => expect(tasks.getBackgroundTask(taskId)?.status).toBe('succeeded'));
  expect(restart).not.toHaveBeenCalled();
  await expect(commands.submitUpdateCommand(rollback, restart)).rejects.toMatchObject({ statusCode: 409 });
  expect(local.rollbackUpdateCenter).toHaveBeenCalledExactlyOnceWith({ taskId, targetVersion: '2.1.0' });
});

it('同一升级复用准备任务。重启请求失败且进程任务丢失后仍由 pending 和 state 阻止重放', async () => {
  let release!: () => void;
  const gate = new Promise<void>((resolve) => { release = resolve; });
  const restart = vi.fn(async () => { throw new Error('private-restart-failure'); });
  const install = vi.mocked(local.installUpdateCenterRelease).mockImplementation(async ({ taskId, targetVersion, onProgress }) => {
    await gate;
    onProgress?.({ downloadedBytes: 120, totalBytes: 120 });
    const stamp = new Date().toISOString();
    await runtime.saveUpdateCenterPendingState({
      schemaVersion: 1, taskId: taskId!, phase: 'health-check', rollbackBudget: 1,
      targetVersion: targetVersion!, previousVersion: '2.2.0', createdAt: stamp, updatedAt: stamp, reason: 'install',
    });
    const state = await runtime.patchUpdateCenterRuntimeState({ taskId, updateState: 'restarting', restartPending: true, lastCheckedAt: stamp });
    return { success: true, taskId: taskId!, targetVersion: targetVersion!, previousVersion: '2.2.0',
      releasePath: 'private-path', archiveSha256: 'fixture', restartRequired: true, state };
  });
  const { taskId } = await commands.submitUpdateCommand(deploy, restart);
  try {
    expect(await commands.submitUpdateCommand(deploy, restart)).toEqual({ taskId, reused: true });
  } finally { release(); }
  await vi.waitFor(() => expect(tasks.getBackgroundTask(taskId)?.status).toBe('succeeded'));
  expect(restart).toHaveBeenCalledTimes(1);
  expect(install).toHaveBeenCalledTimes(1);
  expect(JSON.stringify(tasks.getBackgroundTask(taskId))).not.toContain('private');
  expect(tasks.getBackgroundTask(taskId)?.result).toEqual({ targetVersion: '2.3.0', restartRequired: true });
  expect(await commands.readUpdateStatus()).toMatchObject({ updateState: 'restarting', restartPending: true });

  // 新进程丢失 Map，数据库及 Runner 文件保留。模拟 Runner 已改写 state 但尚未移除 pending。
  vi.restoreAllMocks();
  vi.resetModules();
  vi.doMock('../db/index.js', () => database);
  stubLocalCommands = await loadProcess();
  stubLocalCommands();
  expect(tasks.getBackgroundTask(taskId)).toBeNull();
  await runtime.patchUpdateCenterRuntimeState({ restartPending: false, updateState: 'healthy' });
  await expect(commands.submitUpdateCommand(deploy, restart)).rejects.toMatchObject({ statusCode: 409 });
  await expect(commands.submitUpdateCommand(rollback, restart)).rejects.toMatchObject({ statusCode: 409 });
  expect(await commands.readUpdateStatus()).toMatchObject({ restartPending: true, runningTask: null, canUpdate: false });
  await runtime.clearUpdateCenterPendingState();
  expect(await commands.readUpdateStatus()).toMatchObject({ updateState: 'healthy', restartPending: false });
  expect(local.installUpdateCenterRelease).not.toHaveBeenCalled();
  expect(local.rollbackUpdateCenter).not.toHaveBeenCalled();
  expect(restart).toHaveBeenCalledTimes(1);
});
