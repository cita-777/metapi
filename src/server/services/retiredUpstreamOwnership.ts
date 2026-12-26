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
): boolean {
  const identity = parseRecordOrEmpty(snapshot);
  if (isRetiredOAuthProvider(identity.provider)) return true;
  const platform = asTrimmedString(identity.platform);
  if (platform && platform !== 'unknown') return isRetiredPlatform(platform);
  if (typeof identity.siteId === 'number' && identity.siteId > 0) return ids.sites.has(identity.siteId);
  return false;
}

type HistoricalIdentity = { revision: number; siteId: number; retired: boolean };
type IdentityChange = { at: number | undefined; before: HistoricalIdentity; after: HistoricalIdentity };
export type AccountChanges = Map<number, IdentityChange[]>;

export type HistoryOwners = {
  ids: RetirementIds;
  changes: AccountChanges;
  sitePlatforms: Map<number, string>;
  accounts: Map<number, { siteId: number; revision: number; createdAt: string | null }>;
  channelAccounts: Map<number, number>;
};

export function recordAccountChange(
  changes: AccountChanges,
  ids: RetirementIds,
  op: { resourceId: number; expectedRevision: number; createdAt: string; beforeIdentity: string; afterIdentity: string },
) {
  const identity = (snapshot: string, revision: number): HistoricalIdentity => {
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
): HistoricalIdentity | undefined {
  const created = parseStoredUtcDateTime(row.createdAt)?.getTime();
  const accountCreated = parseStoredUtcDateTime(row.accountCreatedAt)?.getTime();
  if (created !== undefined && accountCreated !== undefined && created < accountCreated) return undefined;
  const matched = revisions.size === 1 ? [...revisions][0] : undefined;
  if (!history.length) {
    if (row.revision !== 1 || matched !== row.revision || !row.siteId || !row.accountId) return undefined;
    return { revision: row.revision, siteId: row.siteId, retired: ids.accounts.has(row.accountId) };
  }
  return identityAtTime(history, created, row.revision, matched, revisions);
}

function identityAtTime(
  history: IdentityChange[], created: number | undefined, currentRevision: number | null,
  matched?: number, revisions?: Set<number>,
): HistoricalIdentity | undefined {
  const byRevision = () => {
    if (matched === undefined) return undefined;
    let result: HistoricalIdentity | undefined;
    for (const change of history) {
      for (const candidate of [change.before, change.after]) {
        if (candidate.revision !== matched) continue;
        if (result && (result.siteId !== candidate.siteId || result.retired !== candidate.retired)) return undefined;
        result = candidate;
      }
    }
    return result;
  };
  if (created === undefined) return byRevision();
  let prior: HistoricalIdentity | undefined;
  let next: HistoricalIdentity | undefined;
  for (const change of history) {
    if (change.at === undefined || change.at === created) return byRevision();
    if (change.at > created) {
      next = change.before;
      break;
    }
    prior = change.after;
  }
  // 缺失相邻变更时无法仅由时间倒推。附带的代次若与已知时间窗口矛盾，保留任务。
  if (next && (next.revision !== (prior?.revision ?? 1) || (prior && prior.siteId !== next.siteId))) return byRevision();
  if (!next && currentRevision !== null && prior?.revision !== currentRevision) return byRevision();
  const source = next ?? prior;
  if (source && (revisions?.size ? !revisions.has(source.revision) : matched !== undefined && matched !== source.revision)) return undefined;
  return source;
}

type HistoryRecord = {
  accountId?: number | null;
  channelId?: number | null;
  createdAt: string | null;
  snapshot?: string | Record<string, unknown> | null;
};

/** 站点快照是直接证据。缺失时，账号和通道只能用于查找历史，不能覆盖旧代次的归属。 */
export function resolveHistoryOwner(owners: HistoryOwners, row: HistoryRecord) {
  const { ids, changes, accounts, channelAccounts } = owners;
  const snapshot = parseRecordOrEmpty(row.snapshot);
  const channelAccount = channelAccounts.get(row.channelId ?? 0);
  const recorded = typeof snapshot.accountId === 'number' && snapshot.accountId > 0 ? snapshot.accountId : null;
  const accountId = recorded ?? row.accountId ?? channelAccount ?? 0;
  const account = accounts.get(accountId);
  const history = changes.get(accountId);
  const siteId = typeof snapshot.siteId === 'number' && snapshot.siteId > 0 ? snapshot.siteId : null;
  const platform = asTrimmedString(snapshot.platform);
  const detached = ids.accounts.has(row.accountId ?? 0) || ids.accounts.has(accountId) || ids.channels.has(row.channelId ?? 0);
  if (siteId || (platform && platform !== 'unknown') || isRetiredOAuthProvider(snapshot.provider)) {
    return { retired: belongsToRetiredUpstream(ids, snapshot), detach: detached, siteId };
  }
  if (!history && !detached) return { retired: false, detach: false, siteId: account?.siteId ?? null };
  const unknown = { retired: false, detach: true, siteId: null };
  if ((row.accountId && row.accountId !== accountId) || (channelAccount && channelAccount !== accountId)) return unknown;
  const created = parseStoredUtcDateTime(row.createdAt)?.getTime();
  const started = parseStoredUtcDateTime(account?.createdAt)?.getTime();
  if (created !== undefined && started !== undefined && created < started) return unknown;
  const revision = typeof snapshot.accountIdentityRevision === 'number' ? snapshot.accountIdentityRevision : undefined;
  if (!history) {
    if (account?.revision !== 1 || (revision !== undefined && revision !== 1) || created === undefined || started === undefined) return unknown;
    return { retired: ids.accounts.has(accountId), detach: detached, siteId: account.siteId };
  }
  const origin = identityAtTime(history, created, account?.revision ?? null, revision);
  if (!origin?.siteId && !origin?.retired) return unknown;
  return {
    retired: origin.retired,
    detach: detached || account?.revision !== origin.revision || account?.siteId !== origin.siteId,
    siteId: origin.siteId || null,
  };
}
