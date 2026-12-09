import { eq } from 'drizzle-orm';
import { db, schema } from '../db/index.js';
import { requireInsertedRowId } from '../db/insertHelpers.js';
import { invalidateTokenRouterCache } from './tokenRouter.js';

export async function copyTokenRoute(routeId: number): Promise<{ id: number }> {
  const result: { id: number } = await db.transaction(async (tx) => {
    const route: typeof schema.tokenRoutes.$inferSelect | undefined = await tx
      .select()
      .from(schema.tokenRoutes)
      .where(eq(schema.tokenRoutes.id, routeId))
      .get();
    if (!route) throw new Error('路由不存在');
    const inserted = await tx
      .insert(schema.tokenRoutes)
      .values({
        modelPattern: route.modelPattern,
        displayName: `${route.displayName || route.modelPattern} 副本`,
        displayIcon: route.displayIcon,
        routeMode: route.routeMode,
        modelMapping: route.modelMapping,
        routingStrategy: route.routingStrategy,
        routingConfig: route.routingConfig,
        enabled: route.enabled,
      })
      .run();
    const id = requireInsertedRowId(inserted, '复制路由失败');
    const channels: Array<typeof schema.routeChannels.$inferSelect> = await tx
      .select()
      .from(schema.routeChannels)
      .where(eq(schema.routeChannels.routeId, routeId))
      .all();
    if (channels.length)
      await tx
        .insert(schema.routeChannels)
        .values(
          channels.map((channel) => ({
            routeId: id,
            accountId: channel.accountId,
            tokenId: channel.tokenId,
            oauthRouteUnitId: channel.oauthRouteUnitId,
            sourceModel: channel.sourceModel,
            priority: channel.priority,
            sortOrder: channel.sortOrder,
            weight: channel.weight,
            enabled: channel.enabled,
            manualOverride: channel.manualOverride,
          })),
        )
        .run();
    const sources: Array<typeof schema.routeGroupSources.$inferSelect> = await tx
      .select()
      .from(schema.routeGroupSources)
      .where(eq(schema.routeGroupSources.groupRouteId, routeId))
      .all();
    if (sources.length)
      await tx
        .insert(schema.routeGroupSources)
        .values(
          sources.map((source) => ({ groupRouteId: id, sourceRouteId: source.sourceRouteId })),
        )
        .run();
    return { id };
  });
  invalidateTokenRouterCache();
  return result;
}
