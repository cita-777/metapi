import { and, eq } from 'drizzle-orm';
import {
  config,
  normalizeTokenRouterFailureCooldownMaxSec,
  TOKEN_ROUTER_FAILURE_COOLDOWN_MAX_SEC_CEILING,
} from '../config.js';
import { forShare, forUpdate } from '../db/dialectQueries.js';
import { db, schema } from '../db/index.js';
import { getCurrentRequestLifecycle } from '../proxy-core/logicalRequestLifecycle.js';
import { getOauthInfoFromAccount } from './oauth/oauthAccount.js';
import { parseCodexQuotaResetHint } from './oauth/quota.js';
import type { ProxySourceSnapshot } from './proxySourceSnapshot.js';
import { normalizeRouteRoutingStrategy } from './routeRoutingStrategy.js';
import {
  ensureSiteRuntimeHealthStateLoaded, isUsageLimitRateLimitFailure, recordSiteRuntimeFailure,
  recordSiteRuntimeSuccess, type SiteRuntimeFailureContext,
} from './siteRuntimeHealth.js';

type ChannelRow = typeof schema.routeChannels.$inferSelect;
type MemberRow = typeof schema.oauthRouteUnitMembers.$inferSelect;
export type ProbeSnapshot = {
  source: ProxySourceSnapshot;
  channel: ChannelRow;
  member?: MemberRow;
};

type FailureState = Pick<ChannelRow, 'lastFailAt' | 'cooldownUntil' | 'failCount' | 'consecutiveFailCount' | 'cooldownLevel'>;

function sameFailure(left: FailureState, right: FailureState) {
  return left.cooldownUntil === right.cooldownUntil && left.lastFailAt === right.lastFailAt
    && left.failCount === right.failCount && left.consecutiveFailCount === right.consecutiveFailCount
    && left.cooldownLevel === right.cooldownLevel;
}

const clearCooldown = { cooldownUntil: null, lastFailAt: null, consecutiveFailCount: 0, cooldownLevel: 0 };

export type RouteOutcome = { channelId: number; actualAccountId?: number } & (
  | { kind: 'success'; sourceSnapshot?: ProxySourceSnapshot; latencyMs: number; cost: number; modelName?: string | null }
  | { kind: 'probe'; expected?: ProbeSnapshot; latencyMs: number; modelName?: string | null }
  | { kind: 'failure'; sourceSnapshot?: ProxySourceSnapshot; context: SiteRuntimeFailureContext }
);

const FAILURE_BACKOFF_BASE_SEC = 15;
const SHORT_WINDOW_LIMIT_COOLDOWN_MS = 5 * 60 * 1000;
// 历史失败次数很大时，退避时间也必须在 Date 的有效范围内。
const MAX_FAILURE_BACKOFF_SEC = 30 * 24 * 60 * 60;
const ROUND_ROBIN_FAILURE_THRESHOLD = 3;
const ROUND_ROBIN_COOLDOWN_LEVELS_SEC = [0, 10 * 60, 60 * 60, 24 * 60 * 60] as const;

export function resolveFailureBackoffSec(failCount?: number | null): number {
  const failures = Math.max(1, Math.trunc(failCount ?? 0));
  // 批量解释选路时会为每个通道计算退避。达到原有上限后，历史失败次数再大也不改变结果。
  let previous = FAILURE_BACKOFF_BASE_SEC;
  let current = FAILURE_BACKOFF_BASE_SEC;
  for (let i = 3; i <= failures && current < MAX_FAILURE_BACKOFF_SEC; i += 1) {
    const next = previous + current;
    previous = current;
    current = next;
  }
  return Math.min(current, MAX_FAILURE_BACKOFF_SEC);
}

function resolveConfiguredFailureCooldownMaxMs(): number {
  const normalized = normalizeTokenRouterFailureCooldownMaxSec(config.tokenRouterFailureCooldownMaxSec)
    ?? TOKEN_ROUTER_FAILURE_COOLDOWN_MAX_SEC_CEILING;
  return Math.max(1_000, normalized * 1000);
}

export function clampFailureCooldownMs(cooldownMs: number): number {
  const normalized = Math.max(0, Math.trunc(cooldownMs));
  return Math.min(normalized, resolveConfiguredFailureCooldownMaxMs());
}

function resolveShortWindowLimitCooldown(
  account: Partial<Pick<typeof schema.accounts.$inferSelect, 'extraConfig' | 'oauthProvider'>>,
  context: SiteRuntimeFailureContext,
  nowMs: number,
): string | null {
  const status = typeof context.status === 'number' ? context.status : 0;
  const errorText = (context.errorText || '').trim();
  if (!isUsageLimitRateLimitFailure({ status, errorText })) return null;

  const resetHint = parseCodexQuotaResetHint(status, errorText, nowMs);
  if (resetHint) {
    const hintMs = Date.parse(resetHint.resetAt);
    if (Number.isFinite(hintMs) && hintMs > nowMs) {
      return new Date(hintMs).toISOString();
    }
  }

  const oauth = getOauthInfoFromAccount(account);
  const storedResetAt = oauth?.quota?.lastLimitResetAt;
  if (oauth?.provider === 'codex' && storedResetAt) {
    const storedMs = Date.parse(storedResetAt);
    if (Number.isFinite(storedMs) && storedMs > nowMs) {
      return new Date(storedMs).toISOString();
    }
  }

  return new Date(nowMs + SHORT_WINDOW_LIMIT_COOLDOWN_MS).toISOString();
}

function nextFailure(row: FailureState, roundRobin: boolean, limitUntil: string | null, nowMs: number): FailureState {
  const lastFailAt = new Date(nowMs).toISOString();
  if (limitUntil) return { ...clearCooldown, failCount: 0, lastFailAt, cooldownUntil: limitUntil };

  const failCount = (row.failCount ?? 0) + 1;
  if (!roundRobin) {
    const backoff = clampFailureCooldownMs(resolveFailureBackoffSec(failCount) * 1000);
    return { ...clearCooldown, failCount, lastFailAt, cooldownUntil: new Date(nowMs + backoff).toISOString() };
  }
  const consecutiveFailCount = Math.max(0, row.consecutiveFailCount) + 1;
  const level = Math.max(0, row.cooldownLevel);
  if (consecutiveFailCount < ROUND_ROBIN_FAILURE_THRESHOLD) {
    return { failCount, lastFailAt, consecutiveFailCount, cooldownLevel: level, cooldownUntil: null };
  }
  const cooldownLevel = Math.min(level + 1, ROUND_ROBIN_COOLDOWN_LEVELS_SEC.length - 1);
  const backoff = clampFailureCooldownMs(ROUND_ROBIN_COOLDOWN_LEVELS_SEC[cooldownLevel] * 1000);
  return { failCount, lastFailAt, consecutiveFailCount: 0, cooldownLevel, cooldownUntil: new Date(nowMs + backoff).toISOString() };
}

function nextSuccess(
  row: ChannelRow | MemberRow, outcome: Extract<RouteOutcome, { kind: 'success' }>, lastUsedAt: string,
) {
  return {
    ...clearCooldown, lastUsedAt,
    successCount: (row.successCount ?? 0) + 1,
    totalLatencyMs: (row.totalLatencyMs ?? 0) + outcome.latencyMs,
    totalCost: (row.totalCost ?? 0) + outcome.cost,
  };
}

async function lockTarget(tx: typeof db, input: RouteOutcome) {
  const { routeChannels, accounts, oauthRouteUnitMembers, accountTokens } = schema;
  const source = input.kind === 'probe' ? input.expected?.source : input.sourceSnapshot;
  const channel = await forUpdate(tx.select().from(routeChannels).where(eq(routeChannels.id, input.channelId))).get();
  if (!channel || (source && channel.tokenId !== null && channel.tokenId !== source.tokenId)) return;
  const accountId = input.actualAccountId ?? source?.accountId ?? channel.accountId;
  if (source?.accountId !== undefined && source.accountId !== accountId) return;
  if (!channel.oauthRouteUnitId && channel.accountId !== accountId) return;

  // 只修改通道和池成员。共享锁阻止身份变更，同时允许路由重建在插入通道时检查账号和令牌外键。
  const account = await forShare(tx.select({
    siteId: accounts.siteId,
    ...(input.kind === 'failure' ? { extraConfig: accounts.extraConfig, oauthProvider: accounts.oauthProvider } : {}),
  }).from(accounts).where(and(eq(accounts.id, accountId),
    source && eq(accounts.siteId, source.siteId),
    source && eq(accounts.identityRevision, source.accountIdentityRevision),
  ))).get();
  if (!account) return;
  const member = channel.oauthRouteUnitId
    ? await forUpdate(tx.select().from(oauthRouteUnitMembers).where(and(
      eq(oauthRouteUnitMembers.unitId, channel.oauthRouteUnitId), eq(oauthRouteUnitMembers.accountId, accountId),
    ))).get()
    : undefined;
  if (channel.oauthRouteUnitId && !member) return;
  if (source && source.tokenId !== null) {
    const token = await forShare(tx.select({ id: accountTokens.id }).from(accountTokens).where(and(
      eq(accountTokens.id, source.tokenId), eq(accountTokens.revision, source.tokenRevision ?? 1),
      eq(accountTokens.accountId, accountId), eq(accountTokens.accountIdentityRevision, source.accountIdentityRevision),
      eq(accountTokens.identityStatus, 'active'),
    ))).get();
    if (!token) return;
  }
  return { channel, account, member };
}

function matchesProbe(channel: ChannelRow, member: MemberRow | undefined, expected: ProbeSnapshot) {
  // 探测可能比下一次失败更晚返回，只解除派发时观察到的那次冷却。
  const previous = expected.channel;
  return channel.oauthRouteUnitId === previous.oauthRouteUnitId && channel.tokenId === previous.tokenId
    && channel.sourceModel === previous.sourceModel && channel.routeId === previous.routeId
    && sameFailure(channel, previous)
    && (!member || (expected.member && member.id === expected.member.id && sameFailure(member, expected.member)));
}

async function usesRoundRobin(tx: typeof db, channel: ChannelRow, member?: MemberRow) {
  const { oauthRouteUnits, tokenRoutes } = schema;
  if (member) {
    const unit = await tx.select({ strategy: oauthRouteUnits.strategy }).from(oauthRouteUnits)
      .where(eq(oauthRouteUnits.id, member.unitId)).get();
    return unit?.strategy !== 'stick_until_unavailable';
  }
  const route = await tx.select({ strategy: tokenRoutes.routingStrategy }).from(tokenRoutes)
    .where(eq(tokenRoutes.id, channel.routeId)).get();
  return normalizeRouteRoutingStrategy(route?.strategy) === 'round_robin';
}

async function applyOutcome(tx: typeof db, input: RouteOutcome) {
  const target = await lockTarget(tx, input);
  if (!target) return;
  const { channel, member, account } = target;
  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  let channelChanges: Partial<ChannelRow> | undefined;
  let memberChanges: Partial<MemberRow> | undefined;
  let limitUntil: string | null = null;
  switch (input.kind) {
    case 'success':
      channelChanges = nextSuccess(channel, input, nowIso);
      if (member) memberChanges = nextSuccess(member, input, nowIso);
      break;
    case 'probe':
      if (input.expected && !matchesProbe(channel, member, input.expected)) return;
      if (channel.cooldownUntil || channel.lastFailAt || channel.consecutiveFailCount || channel.cooldownLevel) {
        channelChanges = clearCooldown;
      }
      if (member) memberChanges = clearCooldown;
      break;
    case 'failure': {
      limitUntil = resolveShortWindowLimitCooldown(account, input.context, nowMs);
      const roundRobin = !limitUntil && await usesRoundRobin(tx, channel, member);
      const changes = nextFailure(member ?? channel, roundRobin, limitUntil, nowMs);
      if (member) memberChanges = changes;
      else channelChanges = changes;
      break;
    }
  }

  if (getCurrentRequestLifecycle()?.signal.aborted) return;
  const { oauthRouteUnitMembers, routeChannels } = schema;
  const pool = member && memberChanges && {
    unitId: member.unitId, accountId: member.accountId, changes: { ...memberChanges, updatedAt: nowIso },
  };
  if (member && pool) {
    await tx.update(oauthRouteUnitMembers).set(pool.changes).where(eq(oauthRouteUnitMembers.id, member.id)).run();
  }
  if (channelChanges) {
    await tx.update(routeChannels).set(channelChanges).where(eq(routeChannels.id, channel.id)).run();
  }
  return { siteId: account.siteId, nowMs, limitUntil, channel: channelChanges, member: pool };
}

export async function writeRouteOutcome(input: RouteOutcome) {
  if (getCurrentRequestLifecycle()?.signal.aborted) return;
  await ensureSiteRuntimeHealthStateLoaded();
  const saved = await db.transaction(tx => applyOutcome(tx, input));
  if (!saved) return;
  // 提交成功后才更新健康状态和选路缓存。用量限流只影响本次请求使用的凭据。
  if (input.kind !== 'failure') {
    recordSiteRuntimeSuccess(saved.siteId, input.latencyMs, input.modelName);
  } else if (!saved.limitUntil) {
    recordSiteRuntimeFailure(saved.siteId, input.context, saved.nowMs);
  }
  return saved;
}
