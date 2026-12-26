import { eq } from 'drizzle-orm';
import { db, runtimeDbDialect, schema } from '../db/index.js';
import { hasOauthProvider } from './accountExtraConfig.js';

export const sharedOAuthSiteMessage = '站点还有订阅账号，无法从普通连接页面更改整站设置';

/** 普通页整站修改在提交时复核。外部数据库按站点、账号顺序锁定，与其他整站更新保持一致。 */
export async function siteHasOAuthAccounts(id: number, tx?: typeof db): Promise<boolean> {
  const database = tx ?? db;
  const lock = tx !== undefined && runtimeDbDialect !== 'sqlite';
  if (lock) {
    await database.select({ id: schema.sites.id }).from(schema.sites)
      .where(eq(schema.sites.id, id)).for('update').get();
  }
  const query = database.select({
    oauthProvider: schema.accounts.oauthProvider, extraConfig: schema.accounts.extraConfig,
  }).from(schema.accounts).where(eq(schema.accounts.siteId, id)).orderBy(schema.accounts.id);
  const rows = await (lock ? query.for('update') : query).all();
  return rows.some(hasOauthProvider);
}
