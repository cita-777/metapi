import { and, eq, ne, sql, type SQLWrapper } from 'drizzle-orm';
import { PLATFORM_ALIASES, normalizePlatformAlias } from '../../shared/platformIdentity.js';
import { db, runtimeDbDialect, schema } from '../db/index.js';
import { parseSettingValue, upsertSetting } from '../db/upsertSetting.js';
import { LEGACY_PAYLOAD_PROTOCOL, setLegacyPayloadSites } from './payloadRules.js';

export const LEGACY_PAYLOAD_SITES_KEY = 'legacy_payload_sites';

const aliasCases = sql.join(Object.entries(PLATFORM_ALIASES)
  .filter(([alias, platform]) => alias !== platform)
  .map(([alias, platform]) => sql`when ${alias} then ${platform}`), sql` `);

/** 公告按展示平台精确匹配，全局搜索另保留原值。 */
export function platformForSearch(column: SQLWrapper) {
  const raw = sql`lower(trim(${column}))`;
  return sql<string>`case ${raw} ${aliasCases} else ${raw} end`;
}

type AliasSite = { id: number; platform: string; url: string; legacyPayloadProtocol?: string };

// 地址等价性由数据库决定，以匹配各方言唯一索引的排序规则。
export function findCanonicalSite(tx: typeof db, id: number, url: string, platform: string) {
  const { sites } = schema;
  return tx.select({ id: sites.id }).from(sites)
    .where(and(ne(sites.id, id), eq(sites.url, url), sql`lower(trim(${sites.platform})) = ${platform}`)).get();
}

/** 备份先按原标识恢复所有站点，再与启动共用同一转换。事务提交后才发布规则归属。 */
export async function convertSitePlatformAliases(tx: typeof db, imported?: AliasSite[]) {
  const { sites, settings } = schema;
  const rows: AliasSite[] = imported ?? await tx.select({ id: sites.id, platform: sites.platform, url: sites.url }).from(sites).all();
  const saved = await tx.select({ value: settings.value }).from(settings).where(eq(settings.key, LEGACY_PAYLOAD_SITES_KEY)).get();
  const previous = parseSettingValue(saved?.value ?? null);
  const known = new Set(!imported && Array.isArray(previous) ? previous : []);
  const ids: number[] = [];
  let conflict = false;
  for (const row of rows) {
    const raw = row.platform.trim().toLowerCase();
    if (raw === LEGACY_PAYLOAD_PROTOCOL || known.has(row.id) || row.legacyPayloadProtocol === LEGACY_PAYLOAD_PROTOCOL) {
      ids.push(row.id);
    }
    if (raw === 'new-api' || (imported ? normalizePlatformAlias(raw) !== 'new-api' : raw !== LEGACY_PAYLOAD_PROTOCOL)) continue;
    if (await findCanonicalSite(tx, row.id, row.url, 'new-api')) {
      conflict = true;
      continue;
    }
    await tx.update(sites).set({ platform: 'new-api' }).where(eq(sites.id, row.id)).run();
  }
  if (conflict) console.warn('[sites] 已存在同址 New API 站点，保留原平台标识并按别名读取');
  ids.sort((a, b) => a - b);
  if ((ids.length || saved) && saved?.value !== JSON.stringify(ids)) await upsertSetting(LEGACY_PAYLOAD_SITES_KEY, ids, tx);
  return ids;
}

// 与站点删除共用事务，外部数据库串行修改登记。内存中的归属在提交后再移除。
export async function removeLegacyPayloadRegistration(tx: typeof db, id: number) {
  const { settings } = schema;
  const query = tx.select({ value: settings.value }).from(settings).where(eq(settings.key, LEGACY_PAYLOAD_SITES_KEY));
  const saved = await (runtimeDbDialect === 'sqlite' ? query : query.for('update')).get();
  const ids = parseSettingValue(saved?.value ?? null);
  if (Array.isArray(ids) && ids.includes(id)) {
    await upsertSetting(LEGACY_PAYLOAD_SITES_KEY, ids.filter((siteId) => siteId !== id), tx);
  }
}

export async function migrateSitePlatformAliases() {
  setLegacyPayloadSites(await db.transaction((tx: typeof db) => convertSitePlatformAliases(tx)));
}
