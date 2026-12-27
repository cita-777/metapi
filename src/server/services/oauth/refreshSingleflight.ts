import { refreshOauthAccessToken } from './service.js';
import { eq } from 'drizzle-orm';
import { db, schema } from '../../db/index.js';

const refreshInFlight = new Map<string, Promise<Awaited<ReturnType<typeof refreshOauthAccessToken>>>>();

export async function refreshOauthAccessTokenSingleflight(
  accountId: number, expectedIdentityRevision?: number, options?: { preserveStatus?: boolean },
) {
  const account = await db.select({ identityRevision: schema.accounts.identityRevision }).from(schema.accounts).where(eq(schema.accounts.id, accountId)).get();
  if (!account) throw new Error('没有找到这个 OAuth 连接，请刷新页面');
  if (expectedIdentityRevision !== undefined && account.identityRevision !== expectedIdentityRevision) throw new Error('OAuth 连接身份已变更，取消旧请求刷新');
  const key = `${accountId}:${account.identityRevision}`;
  const existing = refreshInFlight.get(key);
  if (existing) {
    return existing;
  }

  const promise = refreshOauthAccessToken(accountId, account.identityRevision, options).finally(() => {
    refreshInFlight.delete(key);
  });
  refreshInFlight.set(key, promise);
  return promise;
}
