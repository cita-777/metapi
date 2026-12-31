import { refreshOauthAccessToken, type OauthRefreshOptions } from './credentials.js';
import { eq } from 'drizzle-orm';
import { db, schema } from '../../db/index.js';
import { withAccountIdentityTransaction } from '../accountIdentityTransaction.js';
import { checkCodexAccountKey } from './oauthAccount.js';

type RefreshResult = Awaited<ReturnType<typeof refreshOauthAccessToken>>;
const refreshInFlight = new Map<string, { promise: Promise<RefreshResult>; options: OauthRefreshOptions }>();

export async function refreshOauthAccessTokenSingleflight(
  accountId: number, expectedIdentityRevision?: number, options?: OauthRefreshOptions,
) {
  const account = await db.select({ identityRevision: schema.accounts.identityRevision }).from(schema.accounts).where(eq(schema.accounts.id, accountId)).get();
  if (!account) throw new Error('没有找到这个 OAuth 连接，请刷新页面');
  if (expectedIdentityRevision !== undefined && account.identityRevision !== expectedIdentityRevision) throw new Error('OAuth 连接身份已变更，取消旧请求刷新');
  const key = `${accountId}:${account.identityRevision}`;
  let flight = refreshInFlight.get(key);
  if (!flight) {
    const sharedOptions = { ...options };
    const promise = refreshOauthAccessToken(accountId, account.identityRevision, sharedOptions)
      .finally(() => refreshInFlight.delete(key));
    flight = { promise, options: sharedOptions };
    refreshInFlight.set(key, flight);
  } else if (options?.expectedCodexAccountKey) {
    checkCodexAccountKey(flight.options.expectedCodexAccountKey, options.expectedCodexAccountKey);
    flight.options.expectedCodexAccountKey = options.expectedCodexAccountKey;
  }

  const result = await flight.promise;
  // 需要启用过期连接的调用方自行恢复状态，失败也不影响其他调用方拿到已提交的凭据。
  if (flight.options.preserveStatus && !options?.preserveStatus) {
    await withAccountIdentityTransaction(accountId, result.identityRevision, async (database, latest) => {
      if (latest.accessToken !== result.accessToken || latest.status === 'disabled' || latest.status === 'active') return;
      await database.update(schema.accounts).set({ status: 'active' }).where(eq(schema.accounts.id, accountId)).run();
    });
  }
  return result;
}
