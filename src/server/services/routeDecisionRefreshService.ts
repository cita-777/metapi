import type { z } from 'zod';
import type { modelDecisionsSchema, scopedDecisionsSchema, routeDecisionsSchema } from '../../shared/routingManagement.js';
import { appendBackgroundTaskLog, startBackgroundTask } from './backgroundTaskService.js';
import { isExactTokenRouteModelPattern, matchesTokenRouteModelPattern } from '../../shared/tokenRoutePatterns.js';
import { eq } from 'drizzle-orm';
import { db, schema } from '../db/index.js';
import { saveRouteDecisionSnapshots } from './routeDecisionSnapshotStore.js';
import { tokenRouter } from './tokenRouter.js';
import { ROUTE_DECISION_REFRESH_TASK_TYPE } from '../../shared/tokenRouteContract.js';

export { ROUTE_DECISION_REFRESH_TASK_TYPE };
export const ROUTE_DECISION_REFRESH_DEDUPE_KEY = 'refresh-route-decision-snapshots';

function normalizeModels(models: string[]): string[] {
  return Array.from(new Set(
    models
      .map((model) => model.trim())
      .filter(Boolean),
  ));
}

function normalizeRouteIds(routeIds: number[]): number[] {
  return Array.from(new Set(
    routeIds
      .map((routeId) => Math.trunc(routeId))
      .filter((routeId) => routeId > 0),
  ));
}

type RefreshOptions = {
  refreshPricingCatalog?: boolean;
  onProgress?: (message: string) => void;
};

export async function refreshAllRouteDecisionSnapshots(options: RefreshOptions = {}): Promise<{
  exactModelCount: number;
  wildcardRouteCount: number;
}> {
  const routes = await db.select({
    id: schema.tokenRoutes.id,
    modelPattern: schema.tokenRoutes.modelPattern,
  }).from(schema.tokenRoutes)
    .where(eq(schema.tokenRoutes.enabled, true))
    .all();

  const exactModels = normalizeModels(
    routes
      .filter((route) => isExactTokenRouteModelPattern(route.modelPattern))
      .map((route) => route.modelPattern),
  );
  const wildcardRouteIds = normalizeRouteIds(
    routes
      .filter((route) => !isExactTokenRouteModelPattern(route.modelPattern))
      .map((route) => route.id),
  );
  const refreshedKeys = options.refreshPricingCatalog ? new Set<string>() : undefined;

  options.onProgress?.(`开始刷新路由概率：精确模型 ${exactModels.length}，通配符路由 ${wildcardRouteIds.length}`);

  for (const [index, model] of exactModels.entries()) {
    options.onProgress?.(`刷新精确模型概率 ${index + 1}/${exactModels.length}：${model}`);
    const matchingRoutes = routes.filter((route) => (
      isExactTokenRouteModelPattern(route.modelPattern) && matchesTokenRouteModelPattern(model, route.modelPattern)
    ));
    const snapshotWrites: Array<{ routeId: number; snapshot: unknown }> = [];
    for (const route of matchingRoutes) {
      if (options.refreshPricingCatalog) {
        await tokenRouter.refreshPricingReferenceCostsForRoute(route.id, model, { refreshedKeys });
      }
      const decision = await tokenRouter.explainSelectionForRoute(route.id, model);
      snapshotWrites.push({
        routeId: route.id,
        snapshot: decision,
      });
    }
    if (snapshotWrites.length > 0) {
      await saveRouteDecisionSnapshots(snapshotWrites);
    }
  }

  for (const [index, routeId] of wildcardRouteIds.entries()) {
    options.onProgress?.(`刷新通配符路由概率 ${index + 1}/${wildcardRouteIds.length}：#${routeId}`);
    if (options.refreshPricingCatalog) {
      await tokenRouter.refreshRouteWidePricingReferenceCosts(routeId, { refreshedKeys });
    }

    const decision = await tokenRouter.explainSelectionRouteWide(routeId);
    await saveRouteDecisionSnapshots([
      {
        routeId,
        snapshot: decision,
      },
    ]);
  }

  return {
    exactModelCount: exactModels.length,
    wildcardRouteCount: wildcardRouteIds.length,
  };
}

export async function modelDecisions(parsed: z.output<typeof modelDecisionsSchema>) {
  const decisions: Record<string, Awaited<ReturnType<typeof tokenRouter.explainSelection>>> = Object.create(null);
  const routes = parsed.persistSnapshots
    ? await db.select({
      id: schema.tokenRoutes.id,
      modelPattern: schema.tokenRoutes.modelPattern,
    }).from(schema.tokenRoutes).all()
    : [];
  const refreshedKeys = parsed.refreshPricingCatalog ? new Set<string>() : undefined;
  for (const model of parsed.models) {
    if (parsed.refreshPricingCatalog) {
      await tokenRouter.refreshPricingReferenceCosts(model, { refreshedKeys });
    }
    decisions[model] = await tokenRouter.explainSelection(model);
  }

  if (parsed.persistSnapshots) {
    const snapshotWrites: Array<{ routeId: number; snapshot: unknown }> = [];
    for (const model of parsed.models) {
      const decision = decisions[model];
      for (const route of routes) {
        if (!isExactTokenRouteModelPattern(route.modelPattern)) continue;
        if (!matchesTokenRouteModelPattern(model, route.modelPattern)) continue;
        snapshotWrites.push({ routeId: route.id, snapshot: decision });
      }
    }
    await saveRouteDecisionSnapshots(snapshotWrites);
  }

  return { decisions };
}

export async function scopedDecisions(parsed: z.output<typeof scopedDecisionsSchema>) {
  const decisions: Record<string, Record<string, Awaited<ReturnType<typeof tokenRouter.explainSelectionForRoute>>>> = Object.create(null);
  const refreshedKeys = parsed.refreshPricingCatalog ? new Set<string>() : undefined;
  for (const item of parsed.items) {
    const routeKey = String(item.routeId);
    if (!decisions[routeKey]) decisions[routeKey] = Object.create(null);
    if (parsed.refreshPricingCatalog) {
      await tokenRouter.refreshPricingReferenceCostsForRoute(item.routeId, item.model, { refreshedKeys });
    }
    decisions[routeKey][item.model] = await tokenRouter.explainSelectionForRoute(item.routeId, item.model);
  }

  if (parsed.persistSnapshots) {
    await saveRouteDecisionSnapshots(parsed.items.map((item) => ({
      routeId: item.routeId,
      snapshot: decisions[String(item.routeId)]?.[item.model] ?? null,
    })));
  }

  return { decisions };
}

export async function routeDecisions(parsed: z.output<typeof routeDecisionsSchema>) {
  const refreshedKeys = parsed.refreshPricingCatalog ? new Set<string>() : undefined;
  if (parsed.refreshPricingCatalog) {
    for (const routeId of parsed.routeIds) {
      await tokenRouter.refreshRouteWidePricingReferenceCosts(routeId, { refreshedKeys });
    }
  }
  const decisions = await tokenRouter.explainSelectionRouteWideBatch(parsed.routeIds);

  if (parsed.persistSnapshots) {
    await saveRouteDecisionSnapshots(parsed.routeIds.map((routeId) => ({
      routeId,
      snapshot: decisions[String(routeId)] ?? null,
    })));
  }

  return { decisions };
}

export function queueRouteDecisionRefresh() {
  let taskId = '';
  const { task, reused } = startBackgroundTask(
    {
      type: ROUTE_DECISION_REFRESH_TASK_TYPE,
      title: '刷新路由选中概率',
      dedupeKey: ROUTE_DECISION_REFRESH_DEDUPE_KEY,
      successMessage: (currentTask) => {
        const result = currentTask.result as { exactModelCount?: number; wildcardRouteCount?: number } | null;
        const exactModelCount = result?.exactModelCount ?? 0;
        const wildcardRouteCount = result?.wildcardRouteCount ?? 0;
        return `路由选中概率刷新完成：精确模型 ${exactModelCount}，通配符路由 ${wildcardRouteCount}`;
      },
      failureMessage: (currentTask) => `路由选中概率刷新失败：${currentTask.error || '未知错误'}`,
    },
    async () => {
      await Promise.resolve();
      return await refreshAllRouteDecisionSnapshots({
        refreshPricingCatalog: true,
        onProgress: (message) => {
          appendBackgroundTaskLog(taskId, message);
        },
      });
    },
  );
  taskId = task.id;

  return { taskId, reused };
}
