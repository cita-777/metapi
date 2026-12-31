import type { MarketplaceModel } from '../../../../api';

/** 关联由服务端给出。按模型列表顺序记录，同一模型重复列出的路由只算一次。 */
export function modelNamesByRoute(models: readonly MarketplaceModel[]) {
  const names = new Map<number, string[]>();
  for (const { name, routeIds } of models) {
    if (!routeIds?.length) continue;
    for (const id of new Set(routeIds)) {
      const matches = names.get(id);
      if (matches) matches.push(name);
      else names.set(id, [name]);
    }
  }
  return names;
}
