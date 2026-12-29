import { tokenSyncResult } from '../../shared/keyAdminContracts.js';
import { syncAllAdminAccountTokens } from './accountTokenAdminService.js';
import { startBackgroundTask } from './backgroundTaskService.js';

export function startAccountTokenSync() {
  const { task, reused } = startBackgroundTask({
    type: 'token', title: '同步全部账号令牌', dedupeKey: 'sync-all-account-tokens', notifyOnFailure: true,
    successMessage: ({ result }) => {
      const { results, coverage } = tokenSyncResult.parse(result);
      const synced = results.filter(row => row.status === 'synced').length;
      const failed = results.filter(row => row.status === 'failed').length;
      const incomplete = coverage.rebuild === 'failed' || coverage.refresh.some(row => row.status !== 'success');
      return `全部账号令牌同步完成：成功 ${synced}，跳过 ${results.length - synced - failed}，失败 ${failed}`
        + (incomplete ? '。模型或路由刷新未完成，请单独刷新模型' : '');
    },
    failureMessage: '全部账号令牌同步结果未确认，请核对列表',
  }, async () => {
    try {
      return tokenSyncResult.parse(await syncAllAdminAccountTokens());
    } catch {
      throw new Error('全部账号令牌同步结果未确认，请核对列表');
    }
  });
  return { taskId: task.id, reused };
}
