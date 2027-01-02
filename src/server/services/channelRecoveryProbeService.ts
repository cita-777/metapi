import { and, eq, gt, inArray, or } from 'drizzle-orm';
import { db, schema } from '../db/index.js';
import { getAccountFallbackToken } from './accountTokenService.js';
import { loadRouteCredentials, resolveChannelTokenValue, resolveRouteUnitMemberTokenValue } from './routeChannelCredentials.js';
import { resolveMappedModel } from './routeModelMatching.js';
import { proxyChannelCoordinator } from './proxyChannelCoordinator.js';
import { probeRuntimeModel } from './runtimeModelProbe.js';
import { captureProxySourceSnapshot, type ProxySourceSnapshot } from './proxySourceSnapshot.js';
import type { ProbeSnapshot } from './routeOutcome.js';
import { tokenRouter } from './tokenRouter.js';
import { isExactTokenRouteModelPattern } from '../../shared/tokenRoutePatterns.js';

type ProbeTrigger = 'cooldown' | 'active';

type RecoveryProbeCandidate = {
  trigger: ProbeTrigger;
  snapshot: ProbeSnapshot;
  channelId: number;
  modelName: string;
  tokenValue: string;
  account: typeof schema.accounts.$inferSelect;
  site: typeof schema.sites.$inferSelect;
};

const CHANNEL_RECOVERY_SWEEP_INTERVAL_MS = 30_000;
const CHANNEL_RECOVERY_PROBE_TIMEOUT_MS = 12_000;
const CHANNEL_RECOVERY_MAX_BATCH = 4;
const CHANNEL_RECOVERY_COOLDOWN_RECHECK_MS = 30_000;
const CHANNEL_RECOVERY_ACTIVE_RECHECK_MS = 5 * 60_000;

let recoveryProbeSchedulerTimer: ReturnType<typeof setInterval> | null = null;
let recoveryProbeSweepInFlight: Promise<void> | null = null;
const recoveryProbeLastStartedAtByKey = new Map<string, number>();

function buildRecoveryProbeKey(channelId: number, modelName: string): string {
  return `${channelId}:${modelName.trim().toLowerCase()}`;
}

function resolveRecoveryProbeWindowMs(trigger: ProbeTrigger): number {
  return trigger === 'cooldown'
    ? CHANNEL_RECOVERY_COOLDOWN_RECHECK_MS
    : CHANNEL_RECOVERY_ACTIVE_RECHECK_MS;
}

function isProviderDirectedCooldown(
  state: Pick<typeof schema.routeChannels.$inferSelect, 'cooldownUntil' | 'failCount' | 'consecutiveFailCount' | 'cooldownLevel'>,
  nowIso: string,
): boolean {
  return !!state.cooldownUntil && state.cooldownUntil > nowIso
    && (state.failCount ?? 0) <= 0 && state.consecutiveFailCount <= 0 && state.cooldownLevel <= 0;
}

function sameSource(left: ProxySourceSnapshot, right: ProxySourceSnapshot): boolean {
  return left.accountId === right.accountId && left.accountIdentityRevision === right.accountIdentityRevision
    && left.siteId === right.siteId && left.platform === right.platform && left.provider === right.provider
    && left.tokenId === right.tokenId && left.tokenRevision === right.tokenRevision;
}

async function loadProbeCandidates(nowIso: string, channelId?: number): Promise<RecoveryProbeCandidate[]> {
  const active = proxyChannelCoordinator.getActiveChannelSources();
  const { routeChannels, tokenRoutes, accounts, sites, accountTokens } = schema;
  const rows = await db.select({
    channel: routeChannels, account: accounts, site: sites, token: accountTokens,
    modelPattern: tokenRoutes.modelPattern, modelMapping: tokenRoutes.modelMapping,
  }).from(routeChannels)
    .innerJoin(accounts, eq(routeChannels.accountId, accounts.id))
    .innerJoin(sites, eq(accounts.siteId, sites.id))
    .innerJoin(tokenRoutes, eq(routeChannels.routeId, tokenRoutes.id))
    .leftJoin(accountTokens, eq(routeChannels.tokenId, accountTokens.id))
    .where(and(
      channelId === undefined ? undefined : eq(routeChannels.id, channelId),
      eq(tokenRoutes.enabled, true), eq(routeChannels.enabled, true),
      or(gt(routeChannels.cooldownUntil, nowIso), inArray(routeChannels.id, [...active.keys()])),
    )).all();
  const { units, members, fallbackByAccountId } = await loadRouteCredentials(
    rows.flatMap(({ channel }) => channel.oauthRouteUnitId ? [channel.oauthRouteUnitId] : []),
    rows.flatMap(({ channel, account }) => !channel.tokenId && account.apiToken ? [account] : []),
  );
  const candidates: RecoveryProbeCandidate[] = [];
  for (const row of rows) {
    const { channel, modelPattern, modelMapping } = row;
    const modelName = channel.sourceModel?.trim()
      || (isExactTokenRouteModelPattern(modelPattern) ? resolveMappedModel(modelPattern.trim(), modelMapping) : '');
    if (!modelName || isProviderDirectedCooldown(channel, nowIso)) continue;

    const source = active.get(channel.id);
    const unitId = channel.oauthRouteUnitId;
    // 池通道上的账号只用于展示。只有当前租约能说明正在用哪个成员。
    const member = unitId ? members.get(unitId)?.find(item => item.account.id === source?.accountId) : undefined;
    if (unitId && (!units.get(unitId)?.enabled || !member || isProviderDirectedCooldown(member.member, nowIso))) continue;
    const { account, site } = member ?? row;
    if (site.status !== 'active' || account.status !== 'active') continue;
    const token = member ? null : channel.tokenId ? row.token : getAccountFallbackToken(account, fallbackByAccountId);
    const snapshot = captureProxySourceSnapshot({ account, site, token });
    if (source && !sameSource(source, snapshot)) continue;
    const tokenValue = member
      ? resolveRouteUnitMemberTokenValue(member)
      : resolveChannelTokenValue({ channel, account, site, token }, modelName);
    if (!tokenValue) continue;
    candidates.push({
      trigger: channel.cooldownUntil && channel.cooldownUntil > nowIso ? 'cooldown' : 'active',
      channelId: channel.id, modelName, tokenValue, account, site,
      snapshot: { channel, member: member?.member, source: snapshot },
    });
  }
  return candidates;
}

// 等候目录或前一条探测时，路由、租约和实际请求凭据都可能已变。
async function isCurrentProbeTarget(target: RecoveryProbeCandidate): Promise<boolean> {
  const [current] = await loadProbeCandidates(new Date().toISOString(), target.channelId);
  return !!current && sameSource(current.snapshot.source, target.snapshot.source)
    && current.snapshot.channel.oauthRouteUnitId === target.snapshot.channel.oauthRouteUnitId
    && current.snapshot.member?.id === target.snapshot.member?.id
    && current.modelName === target.modelName && current.tokenValue === target.tokenValue
    && current.account.extraConfig === target.account.extraConfig
    && current.account.oauthProjectId === target.account.oauthProjectId
    && current.account.oauthAccountKey === target.account.oauthAccountKey
    && current.site.url === target.site.url && current.site.apiKey === target.site.apiKey
    && current.site.proxyUrl === target.site.proxyUrl && current.site.useSystemProxy === target.site.useSystemProxy
    && current.site.customHeaders === target.site.customHeaders
    && current.site.customHeadersOverrideRequestHeaders === target.site.customHeadersOverrideRequestHeaders;
}

async function runRecoveryProbeCandidate(candidate: RecoveryProbeCandidate): Promise<void> {
  try {
    const result = await probeRuntimeModel({
      site: candidate.site,
      account: candidate.account,
      modelName: candidate.modelName,
      tokenValue: candidate.tokenValue,
      timeoutMs: CHANNEL_RECOVERY_PROBE_TIMEOUT_MS,
      singleAttempt: true,
      strictBodyCompletion: true,
      beforeRequest: () => isCurrentProbeTarget(candidate),
    });
    if (result.status === 'supported') {
      await tokenRouter.recordProbeSuccess(
        candidate.channelId,
        result.latencyMs ?? 0,
        candidate.modelName,
        candidate.account.id,
        candidate.snapshot,
      );
    }
  } catch {
    console.warn(`[channel-recovery-probe] channel ${candidate.channelId} probe failed`);
  }
}

export async function runChannelRecoveryProbeSweep(nowMs = Date.now()): Promise<void> {
  if (recoveryProbeSweepInFlight) {
    await recoveryProbeSweepInFlight;
    return;
  }

  recoveryProbeSweepInFlight = (async () => {
    const nowIso = new Date(nowMs).toISOString();
    const candidates = await loadProbeCandidates(nowIso);
    const keyed = candidates.map(candidate => {
      const key = buildRecoveryProbeKey(candidate.channelId, candidate.modelName);
      return { key, candidate, last: recoveryProbeLastStartedAtByKey.get(key) };
    });

    // 保留仍在排队的通道顺序，已消失的通道只需记到最长重试间隔。
    const present = new Set(keyed.map(({ key }) => key));
    for (const [key, last] of recoveryProbeLastStartedAtByKey) {
      if (!present.has(key) && nowMs - last >= CHANNEL_RECOVERY_ACTIVE_RECHECK_MS) {
        recoveryProbeLastStartedAtByKey.delete(key);
      }
    }
    const due = keyed
      .filter(({ last, candidate }) => last === undefined || nowMs - last >= resolveRecoveryProbeWindowMs(candidate.trigger))
      .sort((a, b) => (a.last ?? -1) - (b.last ?? -1) || a.candidate.channelId - b.candidate.channelId)
      .slice(0, CHANNEL_RECOVERY_MAX_BATCH);
    for (const { key, candidate } of due) {
      recoveryProbeLastStartedAtByKey.set(key, nowMs);
      await runRecoveryProbeCandidate(candidate);
    }
  })().finally(() => {
    recoveryProbeSweepInFlight = null;
  });

  await recoveryProbeSweepInFlight;
}

export function startChannelRecoveryProbeScheduler(intervalMs = CHANNEL_RECOVERY_SWEEP_INTERVAL_MS) {
  stopChannelRecoveryProbeScheduler();
  const safeIntervalMs = Math.max(10_000, Math.trunc(intervalMs));
  recoveryProbeSchedulerTimer = setInterval(() => {
    void runChannelRecoveryProbeSweep().catch(() => {
      console.warn('[channel-recovery-probe] background sweep failed');
    });
  }, safeIntervalMs);
  recoveryProbeSchedulerTimer.unref();
  void runChannelRecoveryProbeSweep().catch(() => {
    console.warn('[channel-recovery-probe] initial sweep failed');
  });
  return {
    enabled: true,
    intervalMs: safeIntervalMs,
  };
}

export function stopChannelRecoveryProbeScheduler() {
  if (recoveryProbeSchedulerTimer) {
    clearInterval(recoveryProbeSchedulerTimer);
    recoveryProbeSchedulerTimer = null;
  }
}

export function resetChannelRecoveryProbeState() {
  stopChannelRecoveryProbeScheduler();
  recoveryProbeSweepInFlight = null;
  recoveryProbeLastStartedAtByKey.clear();
}
