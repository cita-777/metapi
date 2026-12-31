import { emptyCommandSchema, updateCommandSchema, updateConfigSchema } from '../../shared/adminOperations.js';
import { AdminOperationError, guardAdminOperation, parseAdminInput } from './adminOperationGuard.js';
import { appendBackgroundTaskLog, startBackgroundTask } from './backgroundTaskService.js';
import { serializeRuntimeSettingsWrite } from './runtimeSettingsWriteQueue.js';
import { loadUpdateCenterConfig, saveUpdateCenterConfig } from './updateCenterConfigService.js';
import { getUpdateCenterLocalStatus, installUpdateCenterRelease, rollbackUpdateCenter } from './updateCenterLocalUpdateService.js';
import { getUpdateCenterStatus, refreshUpdateCenterStatusCache } from './updateCenterStatusService.js';
import {
  UPDATE_CENTER_ROLLBACK_DEDUPE_KEY, UPDATE_CENTER_ROLLBACK_TASK_TYPE,
  UPDATE_CENTER_UPDATE_DEDUPE_KEY, UPDATE_CENTER_UPDATE_TASK_TYPE,
} from './updateCenterTaskConstants.js';
import { parseReleaseVersion } from '../../../scripts/runtime/update-contract.mjs';

export function readUpdateStatus() {
  return guardAdminOperation('读取更新状态失败', getUpdateCenterStatus);
}

export async function checkForUpdates(input: unknown) {
  parseAdminInput(emptyCommandSchema, input);
  return guardAdminOperation('检查更新失败', async () => (await refreshUpdateCenterStatusCache()).status);
}

export async function changeUpdateConfig(input: unknown) {
  const patch = parseAdminInput(updateConfigSchema, input);
  return guardAdminOperation('更新配置保存失败', () => serializeRuntimeSettingsWrite(async () =>
    saveUpdateCenterConfig({ ...await loadUpdateCenterConfig(), ...patch })));
}

function scheduleRestart() {
  setTimeout(() => {
    try { process.kill(process.pid, 'SIGTERM'); } catch { process.exitCode = 0; }
  }, 50).unref();
}

function logProgress(taskId: string, message: string) {
  try { appendBackgroundTaskLog(taskId, message); } catch { /* 观察者失败不能阻止切换或触发重放。 */ }
}

// 任务成功只表示已准备好重启。跨重启的状态和健康确认始终由持久化事务及 Runner 管理。
export async function submitUpdateCommand(input: unknown, restart: () => void | Promise<void> = scheduleRestart) {
  const { action, targetVersion } = parseAdminInput(updateCommandSchema, input);
  const deploy = action === 'deploy';
  const version = parseReleaseVersion(targetVersion);
  return guardAdminOperation('更新失败', async () => {
    const config = await loadUpdateCenterConfig();
    if (!config.enabled) throw new AdminOperationError('INVALID_INPUT', '更新中心未启用，请先在设置中开启');
    if (deploy && config.channel === 'stable' && version?.channel === 'development') {
      throw new AdminOperationError('INVALID_INPUT', '正式版通道不能安装开发版，请先切换发布通道');
    }
    const local = await getUpdateCenterLocalStatus().catch(() => {
      throw new AdminOperationError('CONFLICT', '读取更新状态失败');
    });
    if (!local.capability.supported || local.state.startupBlocked) {
      throw new AdminOperationError('CONFLICT', '当前运行环境不支持应用内升级');
    }
    if (local.pending || local.state.restartPending) {
      throw new AdminOperationError('CONFLICT', '已有更新待重启生效，请先等待重启完成');
    }
    const title = deploy ? '应用升级' : '应用回滚';
    const { task, reused } = startBackgroundTask({
      type: deploy ? UPDATE_CENTER_UPDATE_TASK_TYPE : UPDATE_CENTER_ROLLBACK_TASK_TYPE,
      title, dedupeKey: deploy ? UPDATE_CENTER_UPDATE_DEDUPE_KEY : UPDATE_CENTER_ROLLBACK_DEDUPE_KEY,
      successTitle: deploy ? '应用升级已准备完成' : '应用回滚已准备完成',
      failureTitle: deploy ? '应用升级失败' : '应用回滚失败',
      successMessage: '已准备完成，等待重启并确认健康状态',
    }, async () => {
      // startBackgroundTask 同步启动执行器，待返回后才能取得任务编号。
      await Promise.resolve();
      const taskId = task.id;
      const target = version ? { targetVersion: version.normalized } : {};
      logProgress(taskId, deploy
        ? (version ? `准备安装官方 Release ${version.normalized}` : `准备安装 ${config.channel} 通道最新官方 Release`)
        : (version ? `准备回滚到 ${version.normalized}` : '准备回滚到上一版本'));
      let prepared;
      try {
        prepared = deploy
          ? await installUpdateCenterRelease({
            taskId, channel: config.channel, ...target,
            onProgress: ({ downloadedBytes, totalBytes }) => {
              const total = totalBytes ? `/${totalBytes}` : '';
              logProgress(taskId, `下载进度 ${downloadedBytes}${total} bytes`);
            },
          })
          : await rollbackUpdateCenter({ taskId, ...target });
      } catch {
        throw new Error(deploy ? '应用升级失败' : '应用回滚失败');
      }
      logProgress(taskId, `已切换到 ${prepared.targetVersion}，等待应用进程重启并确认健康状态`);
      if (!/^(1|true|yes|on)$/i.test(process.env.UPDATE_CENTER_DISABLE_RESTART?.trim() ?? '')) {
        try { await restart(); } catch { logProgress(taskId, '重启请求未发送，请手动重启'); }
      }
      return { targetVersion: prepared.targetVersion, restartRequired: prepared.restartRequired };
    });
    return { taskId: task.id, reused };
  });
}
