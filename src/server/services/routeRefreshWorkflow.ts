import { startBackgroundTask } from './backgroundTaskService.js';
import {
  rebuildTokenRoutesFromAvailability,
  type RebuildTokenRoutesOptions,
  refreshModelsAndRebuildRoutes as refreshModelsAndRebuildRoutesViaModelService,
} from './modelService.js';

export async function rebuildRoutesOnly(options: RebuildTokenRoutesOptions = {}) {
  return rebuildTokenRoutesFromAvailability(options);
}

export async function rebuildRoutesBestEffort() {
  try {
    await rebuildRoutesOnly();
    return true;
  } catch (error) {
    console.warn('[route-refresh] 重建路由失败', error);
    return false;
  }
}

export async function refreshModelsAndRebuildRoutes(options: RebuildTokenRoutesOptions = {}) {
  return refreshModelsAndRebuildRoutesViaModelService(options);
}

/** 后台刷新全部模型并重建路由。同一时间只跑一个，重复触发时返回正在执行的任务。 */
export function queueModelRefreshAndRouteRebuild(options: RebuildTokenRoutesOptions = {}) {
  return startBackgroundTask(
    {
      type: 'route',
      title: '刷新模型并重建路由',
      dedupeKey: 'refresh-models-and-rebuild-routes',
      notifyOnFailure: true,
      successMessage: (currentTask) => {
        const rebuild = (currentTask.result as Partial<Awaited<ReturnType<typeof refreshModelsAndRebuildRoutes>>> | null)?.rebuild;
        if (!rebuild) return '刷新模型并重建路由已完成';
        return `刷新模型并重建路由完成：新增路由 ${rebuild.createdRoutes}，移除旧路由 ${rebuild.removedRoutes ?? 0}，新增通道 ${rebuild.createdChannels}，移除通道 ${rebuild.removedChannels}`;
      },
      failureMessage: (currentTask) => `刷新模型并重建路由失败：${currentTask.error || 'unknown error'}`,
    },
    async () => refreshModelsAndRebuildRoutes(options),
  );
}
