import { refreshOauthAccessToken, type OauthRefreshOptions } from './service.js';
import { eq } from 'drizzle-orm';
import { db, schema } from '../../db/index.js';
import { withAccountIdentityTransaction } from '../accountIdentityTransaction.js';

type RefreshResult = Awaited<ReturnType<typeof refreshOauthAccessToken>>;
const refreshInFlight = new Map<string, { promise: Promise<RefreshResult>; restoreStatus: boolean }>();

export async function refreshOauthAccessTokenSingleflight(
  accountId: number, expectedIdentityRevision?: number, options?: OauthRefreshOptions,
) {
  const account = await db.select({ identityRevision: schema.accounts.identityRevision }).from(schema.accounts).where(eq(schema.accounts.id, accountId)).get();
  if (!account) throw new Error('没有找到这个 OAuth 连接，请刷新页面');
  if (expectedIdentityRevision !== undefined && account.identityRevision !== expectedIdentityRevision) throw new Error('OAuth 连接身份已变更，取消旧请求刷新');
  const key = `${accountId}:${account.identityRevision}`;
  const existing = refreshInFlight.get(key);
  if (existing) {
    if (!options?.preserveStatus) existing.restoreStatus = true;
    return existing.promise;
  }

  const flight = { promise: refresh(), restoreStatus: false };
  refreshInFlight.set(key, flight);
  return flight.promise;

  async function refresh(): Promise<RefreshResult> {
    try {
      const result = await refreshOauthAccessToken(accountId, account.identityRevision, options);
      // 额度查询先发起换新时，后来加入的模型发现和代理请求仍需要恢复过期连接。
      if (options?.preserveStatus && flight.restoreStatus) {
        await withAccountIdentityTransaction(accountId, result.identityRevision, async (database, latest) => {
          if (latest.accessToken !== result.accessToken || latest.status === 'disabled' || latest.status === 'active') return;
          await database.update(schema.accounts).set({ status: 'active' }).where(eq(schema.accounts.id, accountId)).run();
        });
      }
      return result;
    } finally {
      refreshInFlight.delete(key);
    }
  }
}
