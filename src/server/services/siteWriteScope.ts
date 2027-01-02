import { eq } from 'drizzle-orm';
import { db, runtimeDbDialect, schema } from '../db/index.js';
import { forUpdate } from '../db/dialectQueries.js';
import { AccountUpdateConflictError } from './accountIdentityTransaction.js';
import { hasOauthProvider } from './accountExtraConfig.js';

export const sharedOAuthSiteMessage = '站点还有订阅账号，无法从普通连接页面更改整站设置';

// SQLite 的顶层事务已串行。外部数据库先锁同一站点行，再检查或写入关联账号。
export async function lockSiteForWrite(tx: typeof db, id: number) {
  const { sites } = schema;
  const query = tx.select({
    id: sites.id, platform: sites.platform, url: sites.url, status: sites.status,
    name: sites.name, useSystemProxy: sites.useSystemProxy, preserveOriginalContent: sites.preserveOriginalContent,
  }).from(sites).where(eq(sites.id, id));
  return forUpdate(query).get();
}

export type SiteSnapshot = Pick<typeof schema.sites.$inferSelect, 'id' | 'platform' | 'url'>;

export function matchesSiteSnapshot(current: SiteSnapshot, expected: SiteSnapshot) {
  return current.id === expected.id && current.platform === expected.platform && current.url === expected.url;
}

export async function requireUnchangedSite(tx: typeof db, site: SiteSnapshot, expectedStatus?: string | null) {
  const current = await lockSiteForWrite(tx, site.id);
  if (!current || !matchesSiteSnapshot(current, site)
    || (expectedStatus !== undefined && current.status !== expectedStatus)) {
    throw new AccountUpdateConflictError('验证期间站点已变更，请重新打开表单');
  }
}

// 只包住本地写入。登录、凭据验证与模型请求都在站点锁外完成。
export function withUnchangedSite<T>(site: SiteSnapshot, write: (tx: typeof db) => Promise<T>): Promise<T> {
  return db.transaction(async (tx: typeof db) => {
    await requireUnchangedSite(tx, site);
    return write(tx);
  });
}

/** 普通页整站修改在提交时复核。外部数据库按站点、账号顺序锁定，与其他整站更新保持一致。 */
export async function siteHasOAuthAccounts(id: number, tx?: typeof db): Promise<boolean> {
  const database = tx ?? db;
  const lock = tx !== undefined && runtimeDbDialect !== 'sqlite';
  if (lock) await lockSiteForWrite(database, id);
  const query = database.select({
    oauthProvider: schema.accounts.oauthProvider, extraConfig: schema.accounts.extraConfig,
  }).from(schema.accounts).where(eq(schema.accounts.siteId, id)).orderBy(schema.accounts.id);
  const rows = await (lock ? forUpdate(query) : query).all();
  return rows.some(hasOauthProvider);
}
