import { eq, inArray, or } from 'drizzle-orm';
import { db, schema } from '../db/index.js';
import { startBackgroundTask } from './backgroundTaskService.js';
import {
  rebuildTokenRoutesFromAvailability,
  type RebuildTokenRoutesOptions,
  refreshModelsAndRebuildRoutes as refreshModelsAndRebuildRoutesViaModelService,
} from './modelService.js';

export async function rebuildRoutesOnly(options: RebuildTokenRoutesOptions = {}) {
  return rebuildTokenRoutesFromAvailability(options);
}

/** 级联删除前记下受影响的群组来源。账号已经失效时，通道可能已被清空，只剩模型记录。 */
export async function listOwnerSourceRouteIds(owner: { accountId: number } | { siteId: number }, database = db): Promise<number[]> {
  const { accounts, accountTokens, routeChannels, tokenRoutes, routeGroupSources, modelAvailability, tokenModelAvailability } = schema;
  const owners = database.select({ id: accounts.id }).from(accounts)
    .where('siteId' in owner ? eq(accounts.siteId, owner.siteId) : eq(accounts.id, owner.accountId));
  const rows: Array<{ id: number }> = await database.selectDistinct({ id: tokenRoutes.id }).from(tokenRoutes)
    .innerJoin(routeGroupSources, eq(routeGroupSources.sourceRouteId, tokenRoutes.id))
    .where(or(
      inArray(tokenRoutes.id, database.select({ id: routeChannels.routeId }).from(routeChannels)
        .where(inArray(routeChannels.accountId, owners))),
      inArray(tokenRoutes.modelPattern, database.select({ name: modelAvailability.modelName }).from(modelAvailability)
        .where(inArray(modelAvailability.accountId, owners))),
      inArray(tokenRoutes.modelPattern, database.select({ name: tokenModelAvailability.modelName }).from(tokenModelAvailability)
        .innerJoin(accountTokens, eq(accountTokens.id, tokenModelAvailability.tokenId))
        .where(inArray(accountTokens.accountId, owners))),
    )).all();
  return rows.map((row) => row.id);
}

export async function rebuildRoutesBestEffort(options: RebuildTokenRoutesOptions = {}) {
  try {
    await rebuildRoutesOnly(options);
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
      failureMessage: (currentTask) => `刷新模型并重建路由失败：${currentTask.error || '未知错误'}`,
    },
    async () => refreshModelsAndRebuildRoutes(options),
  );
}
