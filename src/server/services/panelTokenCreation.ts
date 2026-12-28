import { eq } from 'drizzle-orm';
import { db, schema } from '../db/index.js';
import { withTimeout } from '../shared/async.js';
import { isMaskedTokenValue } from '../shared/maskedToken.js';
import { getProxyUrlFromExtraConfig, resolvePlatformUserId } from './accountExtraConfig.js';
import { AccountUpdateConflictError } from './accountIdentityTransaction.js';
import type { ApiTokenInfo, CreateApiTokenOptions, PlatformAdapter } from './platforms/base.js';
import { withAccountProxyOverride } from './siteProxy.js';
import { matchesSiteSnapshot } from './siteWriteScope.js';

type Account = typeof schema.accounts.$inferSelect;
type Site = typeof schema.sites.$inferSelect;

// 只在持有连接同步锁的这次创建和回读中使用，不进入同步结果或事件。
export type PanelTokenEvidence =
  | { returnedKey: string; previousTokens?: ApiTokenInfo[] }
  | { previousKeys: string[] | null };

export async function createPanelToken(
  account: Account, site: Site, adapter: PlatformAdapter, options: CreateApiTokenOptions,
): Promise<PanelTokenEvidence | null> {
  const userId = resolvePlatformUserId(account.extraConfig, account.username);
  const proxy = getProxyUrlFromExtraConfig(account.extraConfig);
  const readBefore = async () => {
    let complete = false;
    const tokens = await adapter.getApiTokens(site.url, account.accessToken, userId, (_, confirmed) => { complete = confirmed; });
    return { tokens, complete: complete && tokens.every(({ key }) => key.trim() && !isMaskedTokenValue(key)) };
  };
  // 普通面板可能只回成功标记。只有创建前确认完整的上游清单才能排除尚未导入的旧 Key。
  const before = await withTimeout(
    () => withAccountProxyOverride(proxy, readBefore), 15_000, '读取令牌清单超时',
  ).catch(() => null);

  const current = await db.select().from(schema.accounts)
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id)).where(eq(schema.accounts.id, account.id)).get();
  if (!current || !matchesSiteSnapshot(current.sites, site) || current.sites.status !== site.status
    || current.accounts.identityRevision !== account.identityRevision || current.accounts.accessToken !== account.accessToken
    || current.accounts.status !== account.status || getProxyUrlFromExtraConfig(current.accounts.extraConfig) !== proxy
    || resolvePlatformUserId(current.accounts.extraConfig, current.accounts.username) !== userId) {
    throw new AccountUpdateConflictError('创建前连接或站点已变更，未提交创建请求');
  }
  const result = await withAccountProxyOverride(proxy,
    () => adapter.createApiToken(site.url, account.accessToken, userId, options));
  if (!result) return null;
  if (typeof result === 'object' && result.key?.trim() && !isMaskedTokenValue(result.key)) {
    // 不完整的清单不能证明缺失，但其中已见的同名项仍可能与回读掩码冲突。
    return { returnedKey: result.key.trim(), previousTokens: before?.tokens };
  }
  return { previousKeys: before?.complete ? before.tokens.map(({ key }) => key) : null };
}
