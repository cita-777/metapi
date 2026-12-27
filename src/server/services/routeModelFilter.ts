import { config } from '../config.js';
import { db, schema } from '../db/index.js';
import { getBlockedBrandRules, isModelBlockedByBrand } from './brandMatcher.js';

/** 重建和派发共用同一份筛选规则，手调通道即使保留也不能绕过屏蔽。 */
export async function loadRouteModelFilter() {
  const disabledBySite = new Map<number, Set<string>>();
  for (const row of await db.select().from(schema.siteDisabledModels).all()) {
    const disabled = disabledBySite.get(row.siteId) ?? new Set<string>();
    disabled.add(row.modelName.toLowerCase());
    disabledBySite.set(row.siteId, disabled);
  }
  const allowed = new Set(config.globalAllowedModels.map((name) => name.trim().toLowerCase()).filter(Boolean));
  const blockedBrands = getBlockedBrandRules(config.globalBlockedBrands);

  return (siteId: number, modelName: string) => {
    const key = modelName.trim().toLowerCase();
    return (!allowed.size || allowed.has(key))
      && !disabledBySite.get(siteId)?.has(key)
      && !isModelBlockedByBrand(modelName, blockedBrands);
  };
}
