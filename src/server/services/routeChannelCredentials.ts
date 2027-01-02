import { inArray } from 'drizzle-orm';
import { usesManagementKey } from '../../shared/siteConnectionModes.js';
import { db, schema } from '../db/index.js';
import { isAccountTokenCurrentIdentity, isAccountTokenModelAllowed } from './accountTokenModelPolicy.js';
import { indexAccountFallbackTokens, isUsableAccountToken } from './accountTokenService.js';
import { getOauthInfoFromAccount } from './oauth/oauthAccount.js';
import { listOauthRouteUnitMembersByUnitIds, loadOauthRouteUnitSummariesByIds } from './oauth/routeUnitService.js';

type Account = typeof schema.accounts.$inferSelect;
export type RouteUnitMember = {
  member: typeof schema.oauthRouteUnitMembers.$inferSelect;
  account: Account;
  site: typeof schema.sites.$inferSelect;
  fallbackTokenId: number | null;
};

/** 选路、草稿和恢复探测共用同一批令牌，池成员可能不是外层通道的账号。 */
export async function loadRouteCredentials(unitIds: number[], accounts: Account[]) {
  const [units, rowsByUnit] = await Promise.all([
    loadOauthRouteUnitSummariesByIds(unitIds),
    listOauthRouteUnitMembersByUnitIds(unitIds),
  ]);
  const apiTokens = new Map(accounts.map(({ id, apiToken }) => [id, apiToken]));
  for (const rows of rowsByUnit.values()) {
    for (const { account } of rows) {
      if (account.apiToken) apiTokens.set(account.id, account.apiToken);
    }
  }
  const tokenRows: Array<typeof schema.accountTokens.$inferSelect> = apiTokens.size
    ? await db.select().from(schema.accountTokens).where(inArray(schema.accountTokens.accountId, [...apiTokens.keys()])).all()
    : [];
  const fallbackByAccountId = indexAccountFallbackTokens(tokenRows, (id) => apiTokens.get(id));
  const members = new Map<number, RouteUnitMember[]>();
  for (const [id, rows] of rowsByUnit) {
    members.set(id, rows.map(({ member, account, site }) => ({
      member, account, site, fallbackTokenId: fallbackByAccountId.get(account.id)?.id ?? null,
    })));
  }
  return { units, members, tokenRows, fallbackByAccountId };
}

export function resolveRouteUnitMemberTokenValue(candidate: RouteUnitMember): string | null {
  if (usesManagementKey(candidate.site.platform)) return null;
  const oauthAccessToken = candidate.account.accessToken.trim();
  if (oauthAccessToken) return oauthAccessToken;
  const apiToken = candidate.account.apiToken?.trim();
  return apiToken || null;
}

export function resolveChannelTokenValue(candidate: {
  channel: typeof schema.routeChannels.$inferSelect;
  account: Account;
  site: typeof schema.sites.$inferSelect;
  token: typeof schema.accountTokens.$inferSelect | null;
}, actualModel: string): string | null {
  if (usesManagementKey(candidate.site.platform)) {
    const selected = candidate.channel.tokenId ? candidate.token?.token : candidate.account.apiToken;
    if (!selected?.trim() || selected.trim() === candidate.account.accessToken.trim() || getOauthInfoFromAccount(candidate.account)) return null;
  }
  if (candidate.token && !isAccountTokenCurrentIdentity(candidate.token, candidate.account)) return null;
  if (candidate.token && !isUsableAccountToken(candidate.token)) return null;
  if (candidate.token && !isAccountTokenModelAllowed(candidate.token.modelAllowlist, actualModel)) return null;
  if (candidate.channel.tokenId) return candidate.token?.token.trim() || null;
  if (getOauthInfoFromAccount(candidate.account)) return candidate.account.accessToken.trim() || null;
  return candidate.account.apiToken?.trim() || null;
}
