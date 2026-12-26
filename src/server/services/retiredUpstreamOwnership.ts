import { isRetiredPlatform } from '../../shared/platformIdentity.js';
import { asTrimmedString, parseRecordOrEmpty } from '../shared/values.js';
import { getOauthProvider } from './accountExtraConfig.js';
import { parseStoredUtcDateTime } from './localTimeService.js';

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
  snapshot: string | Record<string, unknown> | null | undefined,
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

type VideoIdentity = { revision: number; siteId: number; retired: boolean };
type IdentityChange = { at: number | undefined; before: VideoIdentity; after: VideoIdentity };
export type AccountChanges = Map<number, IdentityChange[]>;

export function recordAccountChange(
  changes: AccountChanges,
  ids: RetirementIds,
  op: { resourceId: number; expectedRevision: number; createdAt: string; beforeIdentity: string; afterIdentity: string },
) {
  const identity = (snapshot: string, revision: number): VideoIdentity => {
    const data = parseRecordOrEmpty(snapshot);
    return {
      revision: typeof data.identityRevision === 'number' ? data.identityRevision : revision,
      siteId: typeof data.siteId === 'number' ? data.siteId : 0,
      retired: belongsToRetiredUpstream(ids, data),
    };
  };
  const history = changes.get(op.resourceId) ?? [];
  const change = {
    at: parseStoredUtcDateTime(op.createdAt)?.getTime(),
    before: identity(op.beforeIdentity, op.expectedRevision),
    after: identity(op.afterIdentity, op.expectedRevision + 1),
  };
  history.push(change);
  changes.set(op.resourceId, history);
  return change;
}

export type VideoSource = {
  id: number;
  accountId: number | null;
  channelId: number | null;
  siteId: number | null;
  revision: number | null;
  accountCreatedAt: string | null;
  createdAt: string | null;
  siteUrl: string;
  matchesCurrent: number;
};

// 视频映射没有平台快照。时间明确时按当时的身份判断，同秒或时间缺失时只接受唯一的凭据代次。
export function videoSourceAtCreation(
  row: VideoSource, ids: RetirementIds, history: IdentityChange[], revisions: Set<number>,
): VideoIdentity | undefined {
  const created = parseStoredUtcDateTime(row.createdAt)?.getTime();
  const accountCreated = parseStoredUtcDateTime(row.accountCreatedAt)?.getTime();
  if (created !== undefined && accountCreated !== undefined && created < accountCreated) return undefined;
  const matched = revisions.size === 1 ? [...revisions][0] : undefined;
  if (!history.length) {
    if (row.revision !== 1 || matched !== row.revision || !row.siteId || !row.accountId) return undefined;
    return { revision: row.revision, siteId: row.siteId, retired: ids.accounts.has(row.accountId) };
  }
  const byCredential = () => {
    if (matched === undefined) return undefined;
    for (const change of history) {
      if (change.before.revision === matched) return change.before;
      if (change.after.revision === matched) return change.after;
    }
    return undefined;
  };
  if (created === undefined) return byCredential();
  let prior: VideoIdentity | undefined;
  let next: VideoIdentity | undefined;
  for (const change of history) {
    if (change.at === undefined || change.at === created) return byCredential();
    if (change.at > created) {
      next = change.before;
      break;
    }
    prior = change.after;
  }
  // 缺失相邻变更时无法仅由时间倒推。附带的代次若与已知时间窗口矛盾，保留任务。
  if (next && (next.revision !== (prior?.revision ?? 1) || (prior && prior.siteId !== next.siteId))) return byCredential();
  if (!next && row.revision !== null && prior?.revision !== row.revision) return byCredential();
  const source = next ?? prior;
  if (source && revisions.size && !revisions.has(source.revision)) return undefined;
  return source;
}
