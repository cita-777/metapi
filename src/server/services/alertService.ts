import { db, schema } from '../db/index.js';
import { and, eq } from 'drizzle-orm';
import { config } from '../config.js';
import { sendNotification } from './notifyService.js';
import { setAccountRuntimeHealth } from './accountHealthService.js';
import { appendSessionTokenRebindHint } from './alertRules.js';
import { formatUtcSqlDateTime } from './localTimeService.js';
import { getCurrentRequestLifecycle, runOutsideLogicalRequest } from '../proxy-core/logicalRequestLifecycle.js';

type TokenExpiredParams = {
  accountId: number;
  expectedIdentityRevision?: number;
  username?: string | null;
  siteName?: string | null;
  detail?: string;
};

export async function reportTokenExpired(params: TokenExpiredParams) {
  const notify = await recordTokenExpired(db, params);
  await notify?.();
}

/** 本地状态和事件可随余额写入一起提交，通知在事务结束后发送。 */
export async function recordTokenExpired(database: typeof db, params: TokenExpiredParams) {
  const account = await database.select({ identityRevision: schema.accounts.identityRevision }).from(schema.accounts).where(eq(schema.accounts.id, params.accountId)).get();
  if (!account) return;
  const revision = params.expectedIdentityRevision ?? account.identityRevision;
  if (revision !== account.identityRevision) return;
  const saved = await database.update(schema.accounts).set({ status: 'expired', updatedAt: new Date().toISOString() })
    .where(and(eq(schema.accounts.id, params.accountId), eq(schema.accounts.identityRevision, revision), eq(schema.accounts.status, 'active'))).run();
  if (saved.changes !== 1) return;
  const accountLabel = params.username || `ID:${params.accountId}`;
  const siteLabel = params.siteName || 'unknown-site';
  const detailText = params.detail ? appendSessionTokenRebindHint(params.detail) : '';
  const detail = detailText ? ` (${detailText})` : '';
  const message = `${accountLabel} @ ${siteLabel} 的 Token 无效或已过期${detail}`;
  const createdAt = formatUtcSqlDateTime(new Date());

  await database.insert(schema.events).values({
    type: 'token',
    title: 'Token 已失效',
    message,
    level: 'error',
    relatedId: params.accountId,
    relatedType: 'account',
    createdAt,
  }).run();

  await setAccountRuntimeHealth(params.accountId, {
    expectedIdentityRevision: revision,
    state: 'unhealthy',
    reason: detailText ? `访问令牌失效：${detailText}` : '访问令牌失效',
    source: 'auth',
  }, database);

  return () => sendNotification('Token 已失效', message, 'error');
}

export async function reportProxyAllFailed(params: { model: string; reason: string }) {
  const lifecycle = getCurrentRequestLifecycle();
  if (lifecycle && !lifecycle.claimFailureAlert()) return;
  const createdAt = formatUtcSqlDateTime(new Date());
  await db.insert(schema.events).values({
    type: 'proxy',
    title: '代理全部失败',
    message: `模型=${params.model}, 原因=${params.reason}`,
    level: 'error',
    relatedType: 'route',
    createdAt,
  }).run();

  if (!config.notifyErrors) return;
  await runOutsideLogicalRequest(() => sendNotification(
    '代理全部失败',
    `模型=${params.model}, 原因=${params.reason}`,
    'error',
  ));
}
