import { isRetiredPlatform } from '../../shared/platformIdentity.js';
import { asTrimmedString, parseRecordOrEmpty } from '../shared/values.js';
import { getOauthProvider } from './accountExtraConfig.js';

export const RETIRED_UPSTREAM_CLEANUP_KEY = 'retired_upstream_cleanup_v1';

// 只在 OAuth 导入和身份字段中，历史 gemini 标识才代表 CLI 账号。
export function isRetiredOAuthProvider(value: unknown): boolean {
  return isRetiredPlatform(value) || asTrimmedString(value).toLowerCase() === 'gemini';
}

export function retiredCredential(account: { oauthProvider?: unknown; extraConfig?: string | null }): boolean {
  return isRetiredOAuthProvider(getOauthProvider(account));
}

export interface RetirementIds {
  sites: Set<number>;
  accounts: Set<number>;
  tokens: Set<number>;
  units: Set<number>;
  channels: Set<number>;
  routes: Set<number>;
  affectedRoutes: Set<number>;
  announcements: Set<number>;
}

// 同一账号可重绑到不同站点。快照明确记录了当时的平台或站点时，不能套用今天的账号关系。
export function belongsToRetiredUpstream(
  ids: RetirementIds,
  snapshot: string | null | undefined,
  accountId?: number | null,
  channelId?: number | null,
): boolean {
  const identity = parseRecordOrEmpty(snapshot);
  if (isRetiredOAuthProvider(identity.provider)) return true;
  const platform = asTrimmedString(identity.platform);
  if (platform && platform !== 'unknown') return isRetiredPlatform(platform);
  if (typeof identity.siteId === 'number' && identity.siteId > 0) return ids.sites.has(identity.siteId);
  if (typeof identity.accountId === 'number' && identity.accountId > 0) return ids.accounts.has(identity.accountId);
  return ids.accounts.has(accountId ?? 0) || ids.channels.has(channelId ?? 0);
}
