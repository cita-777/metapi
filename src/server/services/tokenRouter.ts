import { usesManagementKey } from '../../shared/siteConnectionModes.js';
import assert from 'node:assert/strict';
import { normalizePlatformAlias } from '../../shared/platformIdentity.js';
import { asFiniteNumber } from '../shared/numbers.js';
import { isRecord } from '../shared/values.js';
import { isExplicitGroupRoute } from './routeGroupSources.js';
import { isSiteDisabled } from '../shared/siteStatus.js';
import { and, eq, exists, inArray } from 'drizzle-orm';
import { captureProxySourceSnapshot, type ProxySourceSnapshot } from './proxySourceSnapshot.js';
import { getCurrentRequestLifecycle, getRequestTerminationCause } from '../proxy-core/logicalRequestLifecycle.js';
import type { RoutePreviewPayload } from '../contracts/routePreviewPayload.js';
import { parseRouteRoutingConfig, resolveEffectiveRoutingWeights, resolveNewRouteRouting, resolveUpdatedRouteRouting } from './routeRoutingPreset.js';
import type { RoutingPreset, RoutingWeights } from '../shared/routingManagement.js';
import { isAccountTokenCurrentIdentity, isAccountTokenModelAllowed } from './accountTokenModelPolicy.js';
import { db, runtimeDbDialect, schema } from '../db/index.js';
import { upsertSetting } from '../db/upsertSetting.js';
import {
  config,
  normalizeTokenRouterFailureCooldownMaxSec,
  TOKEN_ROUTER_FAILURE_COOLDOWN_MAX_SEC_CEILING,
} from '../config.js';
import { getAdapter } from './platforms/index.js';
import type { ModelProtocolCounts } from '../shared/modelsMarketplace.js';
import { channelProtocolSupport, conversationProtocols, readChannelProtocolEvidence, type ProtocolSupport } from './channelProtocolSupport.js';
import { getCachedModelEndpointTypes, getCachedModelRoutingReferenceCost, getModelPricingCacheKey, refreshModelPricingCatalog } from './modelPricingService.js';
import { proxyChannelCoordinator, type ProxyChannelLoadSnapshot } from './proxyChannelCoordinator.js';
import {
  MODEL_UNSUPPORTED_PATTERNS,
  NON_RETRYABLE_REQUEST_PATTERNS,
  PROTOCOL_ENDPOINT_FAILURE_PATTERNS,
  RETRYABLE_TIMEOUT_PATTERNS,
} from '../proxy-core/orchestration/failureVocabulary.js';
import {
  normalizeRouteRoutingStrategy,
  type RouteRoutingStrategy,
} from './routeRoutingStrategy.js';
import { type DownstreamRoutingPolicy, EMPTY_DOWNSTREAM_ROUTING_POLICY } from './downstreamPolicyTypes.js';
import { isUsableAccountToken } from './accountTokenService.js';
import { getOauthInfoFromAccount } from './oauth/oauthAccount.js';
import { parseCodexQuotaResetHint } from './oauth/quota.js';
import {
  getOauthRouteUnitStrategyLabel,
  listOauthRouteUnitMembersByUnitIds,
  loadOauthRouteUnitSummariesByIds,
  type OAuthRouteUnitSummary,
} from './oauth/routeUnitService.js';
import {
  isExactTokenRouteModelPattern,
  matchesTokenRouteModelPattern,
  isTokenRouteRegexPattern,
  parseTokenRouteRegexPattern,
} from '../../shared/tokenRoutePatterns.js';
import {
  normalizeTokenRouteMode,
  type RouteDecision,
  type RouteDecisionCandidate,
  type RouteMode,
} from '../../shared/tokenRouteContract.js';

interface RouteMatch {
  route: RouteRow;
  configuredSourceModels?: string[];
  channels: Array<{
    channel: typeof schema.routeChannels.$inferSelect;
    account: typeof schema.accounts.$inferSelect;
    site: typeof schema.sites.$inferSelect;
    token: typeof schema.accountTokens.$inferSelect | null;
    routeUnit: OAuthRouteUnitSummary | null;
    routeUnitMembers: Array<{
      member: typeof schema.oauthRouteUnitMembers.$inferSelect;
      account: typeof schema.accounts.$inferSelect;
      site: typeof schema.sites.$inferSelect;
      token: null;
    }>;
  }>;
}

type RouteChannelCandidate = RouteMatch['channels'][number] & { protocolSupport?: ProtocolSupport };

type PreferredChannelOptions = {
  forced?: boolean;
  preview?: boolean;
  pinnedAccountId?: number;
};

function protocolEvidence({ site, account }: Pick<RouteChannelCandidate, 'site' | 'account'>, modelName: string) {
  return {
    siteId: site.id, accountId: account.id, identityRevision: account.identityRevision,
    modelName, platform: site.platform,
    supportedEndpointTypes: getCachedModelEndpointTypes({ site, account, modelName }),
  };
}

function evaluateProtocolSupport(
  evidence: ReturnType<typeof protocolEvidence>[],
  protocol: typeof conversationProtocols[number],
  routing?: DownstreamRoutingPolicy['protocolRouting'],
) {
  const states = evidence.map((member) => channelProtocolSupport({
    ...member, runtime: readChannelProtocolEvidence(member, protocol),
  }, protocol, routing?.protocol === protocol ? routing : undefined));
  const support: ProtocolSupport = states.includes('supported') ? 'supported'
    : states.includes('unknown') ? 'unknown' : 'unsupported';
  return { support, states };
}

interface SelectedChannel {
  protocolSupport?: ProtocolSupport;
  sourceSnapshot: ProxySourceSnapshot;
  channel: typeof schema.routeChannels.$inferSelect;
  account: typeof schema.accounts.$inferSelect;
  site: typeof schema.sites.$inferSelect;
  token: typeof schema.accountTokens.$inferSelect | null;
  tokenValue: string;
  tokenName: string;
  actualModel: string;
}

type FailureAwareChannel = {
  failCount?: number | null;
  lastFailAt?: string | null;
};

type SiteRuntimeFailureContext = {
  status?: number | null;
  errorText?: string | null;
  modelName?: string | null;
};

type SiteRuntimeHealthState = {
  penaltyScore: number;
  latencyEmaMs: number | null;
  transientFailureStreak: number;
  lastTransientFailureAtMs: number | null;
  recentSuccessCount: number;
  recentFailureCount: number;
  recentWindowUpdatedAtMs: number;
  breakerLevel: number;
  breakerUntilMs: number | null;
  lastUpdatedAtMs: number;
  lastFailureAtMs: number | null;
  lastSuccessAtMs: number | null;
};

const FAILURE_BACKOFF_BASE_SEC = 15;
const SHORT_WINDOW_LIMIT_COOLDOWN_MS = 5 * 60 * 1000;
// Keep weighted-route backoff within the JavaScript Date range when fail counts grow large.
const MAX_FAILURE_BACKOFF_SEC = 30 * 24 * 60 * 60;
const MIN_EFFECTIVE_UNIT_COST = 1e-6;
const ROUND_ROBIN_FAILURE_THRESHOLD = 3;
const ROUND_ROBIN_COOLDOWN_LEVELS_SEC = [0, 10 * 60, 60 * 60, 24 * 60 * 60] as const;
const STABLE_FIRST_SITE_SCORE_RATIO = 0.92;
const SITE_RUNTIME_HEALTH_DECAY_HALF_LIFE_MS = 10 * 60 * 1000;
const SITE_RUNTIME_MIN_MULTIPLIER = 0.08;
const SITE_RUNTIME_LATENCY_BASELINE_MS = 2_500;
const SITE_RUNTIME_LATENCY_WINDOW_MS = 30_000;
const SITE_RUNTIME_MAX_LATENCY_PENALTY = 0.35;
const SITE_RUNTIME_LATENCY_EMA_ALPHA = 0.3;
const SITE_RUNTIME_BREAKER_STREAK_THRESHOLD = 3;
const SITE_RUNTIME_BREAKER_LEVELS_MS = [0, 60_000, 5 * 60_000, 30 * 60 * 1000] as const;
const SITE_TRANSIENT_STREAK_WINDOW_MS = 5 * 60 * 1000;
const SITE_RECENT_OUTCOME_HALF_LIFE_MS = 30 * 60 * 1000;
const SITE_RECENT_SUCCESS_CONFIDENCE_SAMPLES = 12;
const SITE_RECENT_SUCCESS_PRIOR_SUCCESSES = 1;
const SITE_RECENT_SUCCESS_PRIOR_FAILURES = 1;
const SITE_RECENT_SUCCESS_FALLBACK_RATE = 0.5;
const SITE_RECENT_MODEL_WEIGHT = 0.65;
const SITE_HISTORICAL_HEALTH_MIN_MULTIPLIER = 0.45;
const SITE_HISTORICAL_HEALTH_MAX_SAMPLE = 24;
const SITE_HISTORICAL_LATENCY_BASELINE_MS = 2_000;
const SITE_HISTORICAL_LATENCY_WINDOW_MS = 20_000;
const SITE_HISTORICAL_MAX_LATENCY_PENALTY = 0.18;
const SITE_RUNTIME_HEALTH_SETTING_KEY = 'token_router_site_runtime_health_v1';
const SITE_RUNTIME_HEALTH_PERSIST_DEBOUNCE_MS = 500;
const SITE_RUNTIME_HEALTH_PERSIST_STALE_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const SITE_RUNTIME_HEALTH_PERSIST_IDLE_TTL_MS = 12 * 60 * 60 * 1000;
const SITE_RUNTIME_HEALTH_PERSIST_MIN_PENALTY = 0.02;

const SITE_TRANSIENT_FAILURE_PATTERNS: RegExp[] = [
  /bad\s+gateway/i,
  /gateway\s+time-?out/i,
  ...RETRYABLE_TIMEOUT_PATTERNS,
  /service\s+unavailable/i,
  /temporar(?:y|ily)\s+unavailable/i,
  /cpu\s+overloaded/i,
  /overloaded/i,
  /connection\s+reset/i,
  /connection\s+refused/i,
  /econnreset/i,
  /econnrefused/i,
];

const USAGE_LIMIT_RATE_LIMIT_PATTERNS: RegExp[] = [
  /usage_limit_reached/i,
  /usage\s+limit\s+has\s+been\s+reached/i,
  /quota\s+exceeded/i,
  /rate\s+limit/i,
  /\blimit\b/i,
];

type SiteRuntimeHealthPersistencePayload = {
  version: 1;
  savedAtMs: number;
  globalBySiteId: Record<string, SiteRuntimeHealthState>;
  modelBySiteId: Record<string, Record<string, SiteRuntimeHealthState>>;
};

type SiteRuntimeHealthDetails = {
  globalMultiplier: number;
  modelMultiplier: number;
  combinedMultiplier: number;
  globalBreakerOpen: boolean;
  modelBreakerOpen: boolean;
  modelKey: string;
  recentSuccessRate: number;
  recentSampleCount: number;
  recentConfidence: number;
};

type WeightedSelectionMode = 'weighted' | 'stable_first';
type WeightedSelectionResult = {
  selected: RouteChannelCandidate | null;
  details: Array<{ candidate: RouteChannelCandidate; probability: number; reason: string }>;
  stableSiteCount: number;
};

type RecentOutcomeSnapshot = {
  successCount: number;
  failureCount: number;
  sampleCount: number;
  successRate: number;
  confidence: number;
};

type StableFirstSitePoolState = {
  siteId: number;
  leader: RouteChannelCandidate;
  effectiveSuccessRate: number;
  trusted: boolean;
  observationReason: string | null;
};

type StableFirstPoolPlan = {
  primaryCandidates: RouteChannelCandidate[];
  observationCandidates: RouteChannelCandidate[];
  primarySiteIds: Set<number>;
  observationSiteIds: Set<number>;
  siteStateById: Map<number, StableFirstSitePoolState>;
};

type StableFirstObservationProgressState = {
  requestCount: number;
  lastObservationAtMs: number | null;
};

const siteRuntimeHealthStates = new Map<number, SiteRuntimeHealthState>();
const siteModelRuntimeHealthStates = new Map<number, Map<string, SiteRuntimeHealthState>>();
const stableFirstLastSelectedSiteByKey = new Map<string, number>();
const MAX_STABLE_FIRST_ROTATION_KEYS = 1024;
const stableFirstObservationProgressByKey = new Map<string, StableFirstObservationProgressState>();
const stableFirstObservationSiteCooldownByKey = new Map<string, number>();
const MAX_STABLE_FIRST_OBSERVATION_PROGRESS_KEYS = 1024;
const MAX_STABLE_FIRST_OBSERVATION_SITE_COOLDOWN_KEYS = 4096;
type StableFirstSelectionState = {
  selectedSites: Map<string, number>;
  progress: Map<string, StableFirstObservationProgressState>;
  cooldowns: Map<string, number>;
};
const liveStableFirstSelectionState: StableFirstSelectionState = { selectedSites: stableFirstLastSelectedSiteByKey, progress: stableFirstObservationProgressByKey, cooldowns: stableFirstObservationSiteCooldownByKey };
const requestIdentityRevisions = new WeakMap<object, { accounts: Map<number, number>; tokens: Map<number, number> }>();

let siteRuntimeHealthLoaded = false;
let siteRuntimeHealthLoadPromise: Promise<void> | null = null;
let siteRuntimeHealthSaveTimer: ReturnType<typeof setTimeout> | null = null;
let siteRuntimeHealthPersistInFlight: Promise<void> | null = null;
let siteRuntimeHealthPersistPending = false;

const STABLE_FIRST_PRIMARY_SUCCESS_RATE_RATIO = 0.92;
const STABLE_FIRST_TRUSTED_RECENT_CONFIDENCE = 0.5;
const STABLE_FIRST_TRUSTED_HISTORICAL_CALLS = 8;
const STABLE_FIRST_OBSERVATION_REQUEST_INTERVAL = 24;
const STABLE_FIRST_OBSERVATION_SITE_COOLDOWN_MS = 30 * 60 * 1000;

function rememberStableFirstSiteSelectionForKey(rotationKey: string, siteId: number, selectionState = liveStableFirstSelectionState): void {
  if (!rotationKey || !Number.isFinite(siteId) || siteId <= 0) return;
  if (selectionState.selectedSites.has(rotationKey)) {
    selectionState.selectedSites.delete(rotationKey);
  }
  selectionState.selectedSites.set(rotationKey, siteId);
  while (selectionState.selectedSites.size > MAX_STABLE_FIRST_ROTATION_KEYS) {
    const oldestKey = selectionState.selectedSites.keys().next().value;
    if (!oldestKey) break;
    selectionState.selectedSites.delete(oldestKey);
  }
}

function rememberStableFirstObservationProgressForKey(
  rotationKey: string,
  state: StableFirstObservationProgressState,
  selectionState = liveStableFirstSelectionState,
): void {
  if (!rotationKey) return;
  if (selectionState.progress.has(rotationKey)) {
    selectionState.progress.delete(rotationKey);
  }
  selectionState.progress.set(rotationKey, state);
  while (selectionState.progress.size > MAX_STABLE_FIRST_OBSERVATION_PROGRESS_KEYS) {
    const oldestKey = selectionState.progress.keys().next().value;
    if (!oldestKey) break;
    selectionState.progress.delete(oldestKey);
  }
}

function rememberStableFirstObservationSiteCooldown(
  rotationKey: string,
  siteId: number,
  observedAtMs: number,
  selectionState = liveStableFirstSelectionState,
): void {
  if (!rotationKey || !Number.isFinite(siteId) || siteId <= 0) return;
  const scopedKey = `${rotationKey}:${siteId}`;
  if (selectionState.cooldowns.has(scopedKey)) {
    selectionState.cooldowns.delete(scopedKey);
  }
  selectionState.cooldowns.set(scopedKey, observedAtMs);
  while (selectionState.cooldowns.size > MAX_STABLE_FIRST_OBSERVATION_SITE_COOLDOWN_KEYS) {
    const oldestKey = selectionState.cooldowns.keys().next().value;
    if (!oldestKey) break;
    selectionState.cooldowns.delete(oldestKey);
  }
}

function fibonacciNumber(index: number): number {
  if (index <= 2) return 1;
  let prev = 1;
  let current = 1;
  for (let i = 3; i <= index; i += 1) {
    const next = prev + current;
    prev = current;
    current = next;
  }
  return current;
}

/**
 * Weighted-route failures use a Fibonacci backoff, but the resulting cooldown must stay
 * representable as a JavaScript Date for downstream `toISOString()` calls.
 */
function resolveFailureBackoffSec(failCount?: number | null): number {
  const normalizedFailCount = Math.max(1, Math.trunc(failCount ?? 0));
  return Math.min(FAILURE_BACKOFF_BASE_SEC * fibonacciNumber(normalizedFailCount), MAX_FAILURE_BACKOFF_SEC);
}

function resolveConfiguredFailureCooldownMaxMs(): number {
  const normalized = normalizeTokenRouterFailureCooldownMaxSec(config.tokenRouterFailureCooldownMaxSec)
    ?? TOKEN_ROUTER_FAILURE_COOLDOWN_MAX_SEC_CEILING;
  return Math.max(1_000, normalized * 1000);
}

function clampFailureCooldownMs(cooldownMs: number): number {
  const normalized = Math.max(0, Math.trunc(cooldownMs));
  return Math.min(normalized, resolveConfiguredFailureCooldownMaxMs());
}

function resolveEffectiveFailureCooldownMs(failCount?: number | null): number {
  return clampFailureCooldownMs(resolveFailureBackoffSec(failCount) * 1000);
}

function resolveRoundRobinCooldownSec(level: number): number {
  const normalizedLevel = Math.max(0, Math.min(ROUND_ROBIN_COOLDOWN_LEVELS_SEC.length - 1, Math.trunc(level)));
  return ROUND_ROBIN_COOLDOWN_LEVELS_SEC[normalizedLevel] ?? 0;
}

function resolveSiteRuntimeBreakerMs(level: number): number {
  const normalizedLevel = Math.max(0, Math.min(SITE_RUNTIME_BREAKER_LEVELS_MS.length - 1, Math.trunc(level)));
  return SITE_RUNTIME_BREAKER_LEVELS_MS[normalizedLevel] ?? 0;
}

function matchesAnyPattern(patterns: RegExp[], input?: string | null): boolean {
  const text = (input || '').trim();
  if (!text) return false;
  return patterns.some((pattern) => pattern.test(text));
}

function isUsageLimitRateLimitFailure(context: SiteRuntimeFailureContext = {}): boolean {
  const status = typeof context.status === 'number' ? context.status : 0;
  if (status !== 429) return false;
  return matchesAnyPattern(USAGE_LIMIT_RATE_LIMIT_PATTERNS, context.errorText);
}

function isModelScopedRuntimeFailure(context: SiteRuntimeFailureContext = {}): boolean {
  return matchesAnyPattern(MODEL_UNSUPPORTED_PATTERNS, context.errorText);
}

function isProtocolRuntimeFailure(context: SiteRuntimeFailureContext = {}): boolean {
  return matchesAnyPattern(PROTOCOL_ENDPOINT_FAILURE_PATTERNS, context.errorText);
}

function isValidationRuntimeFailure(context: SiteRuntimeFailureContext = {}): boolean {
  return matchesAnyPattern(NON_RETRYABLE_REQUEST_PATTERNS, context.errorText);
}

function clampNumber(value: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, value));
}

function isContributionCloseToBest(value: number, bestValue: number, ratio = STABLE_FIRST_SITE_SCORE_RATIO): boolean {
  if (bestValue <= 0) return true;
  return value >= (bestValue * ratio);
}

function readFiniteInteger(value: unknown): number | null {
  const normalized = asFiniteNumber(value, null);
  return normalized == null ? null : Math.trunc(normalized);
}

function readNullableTimestamp(value: unknown): number | null {
  const normalized = readFiniteInteger(value);
  if (normalized == null || normalized <= 0) return null;
  return normalized;
}

function decayRecentOutcomeCount(value: number, elapsedMs: number): number {
  if (!Number.isFinite(value) || value <= 0) return 0;
  if (elapsedMs <= 0) return value;
  const decayFactor = Math.pow(0.5, elapsedMs / SITE_RECENT_OUTCOME_HALF_LIFE_MS);
  return value * decayFactor;
}

function buildRecentOutcomeSnapshot(
  successCount: number,
  failureCount: number,
): RecentOutcomeSnapshot {
  const normalizedSuccessCount = Math.max(0, successCount);
  const normalizedFailureCount = Math.max(0, failureCount);
  const sampleCount = normalizedSuccessCount + normalizedFailureCount;
  const successRate = (
    normalizedSuccessCount + SITE_RECENT_SUCCESS_PRIOR_SUCCESSES
  ) / (
    sampleCount + SITE_RECENT_SUCCESS_PRIOR_SUCCESSES + SITE_RECENT_SUCCESS_PRIOR_FAILURES
  );
  return {
    successCount: normalizedSuccessCount,
    failureCount: normalizedFailureCount,
    sampleCount,
    successRate,
    confidence: clampNumber(sampleCount / SITE_RECENT_SUCCESS_CONFIDENCE_SAMPLES, 0, 1),
  };
}

function getRecentOutcomeSnapshot(state: SiteRuntimeHealthState | null | undefined, nowMs = Date.now()): RecentOutcomeSnapshot {
  if (!state) {
    return buildRecentOutcomeSnapshot(0, 0);
  }
  const updatedAtMs = state.recentWindowUpdatedAtMs;
  const elapsedMs = Math.max(0, nowMs - updatedAtMs);
  return buildRecentOutcomeSnapshot(
    decayRecentOutcomeCount(state.recentSuccessCount, elapsedMs),
    decayRecentOutcomeCount(state.recentFailureCount, elapsedMs),
  );
}

function refreshRecentOutcomeWindow(state: SiteRuntimeHealthState, nowMs = Date.now()): void {
  const snapshot = getRecentOutcomeSnapshot(state, nowMs);
  state.recentSuccessCount = snapshot.successCount;
  state.recentFailureCount = snapshot.failureCount;
  state.recentWindowUpdatedAtMs = nowMs;
}

function blendRecentOutcomeSnapshots(
  globalSnapshot: RecentOutcomeSnapshot,
  modelSnapshot: RecentOutcomeSnapshot | null,
): RecentOutcomeSnapshot {
  if (!modelSnapshot || modelSnapshot.sampleCount <= 0) {
    return globalSnapshot;
  }
  const modelWeight = SITE_RECENT_MODEL_WEIGHT;
  const globalWeight = 1 - modelWeight;
  return buildRecentOutcomeSnapshot(
    (globalSnapshot.successCount * globalWeight) + (modelSnapshot.successCount * modelWeight),
    (globalSnapshot.failureCount * globalWeight) + (modelSnapshot.failureCount * modelWeight),
  );
}

function resolveStableFirstSuccessRate(
  details: SiteRuntimeHealthDetails,
  historicalSuccessRate: number | null | undefined,
): number {
  const fallbackRate = historicalSuccessRate ?? SITE_RECENT_SUCCESS_FALLBACK_RATE;
  return (
    (details.recentSuccessRate * details.recentConfidence)
    + (fallbackRate * (1 - details.recentConfidence))
  );
}

function resolveSiteRuntimeFailurePenalty(context: SiteRuntimeFailureContext = {}): number {
  const status = typeof context.status === 'number' ? context.status : 0;
  const errorText = (context.errorText || '').trim();

  if (isUsageLimitRateLimitFailure({ status, errorText })) {
    return 0.4;
  }

  if (isModelScopedRuntimeFailure({ status, errorText })) {
    return 0.9;
  }

  if (isProtocolRuntimeFailure({ status, errorText })) {
    return 0.6;
  }

  if (isValidationRuntimeFailure({ status, errorText })) {
    return 0.25;
  }

  if (status >= 500 || matchesAnyPattern(SITE_TRANSIENT_FAILURE_PATTERNS, errorText)) {
    return 2.5;
  }

  if (status === 429) {
    return 2.2;
  }

  if (status === 401 || status === 403) {
    return 1.8;
  }

  if (status >= 400 && status < 500) {
    return 0.9;
  }

  return 1.2;
}

function isTransientSiteRuntimeFailure(context: SiteRuntimeFailureContext = {}): boolean {
  const status = typeof context.status === 'number' ? context.status : 0;
  const errorText = (context.errorText || '').trim();
  if (isUsageLimitRateLimitFailure({ status, errorText })) {
    return false;
  }
  if (isModelScopedRuntimeFailure({ status, errorText })) {
    return false;
  }
  if (isProtocolRuntimeFailure({ status, errorText })) {
    return false;
  }
  if (isValidationRuntimeFailure({ status, errorText })) {
    return false;
  }
  return status >= 500 || status === 429 || matchesAnyPattern(SITE_TRANSIENT_FAILURE_PATTERNS, errorText);
}

function resolveShortWindowLimitCooldown(
  account: typeof schema.accounts.$inferSelect,
  context: SiteRuntimeFailureContext = {},
  nowMs = Date.now(),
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

function getDecayedSiteRuntimePenalty(state: SiteRuntimeHealthState, nowMs: number): number {
  if (!Number.isFinite(state.penaltyScore) || state.penaltyScore <= 0) return 0;
  const elapsedMs = Math.max(0, nowMs - state.lastUpdatedAtMs);
  if (elapsedMs <= 0) return state.penaltyScore;
  const decayFactor = Math.pow(0.5, elapsedMs / SITE_RUNTIME_HEALTH_DECAY_HALF_LIFE_MS);
  return state.penaltyScore * decayFactor;
}

function hydrateSiteRuntimeHealthState(raw: unknown): SiteRuntimeHealthState | null {
  if (!isRecord(raw)) return null;

  const lastUpdatedAtMs = readFiniteInteger(raw.lastUpdatedAtMs) ?? Date.now();
  const recentWindowUpdatedAtMs = readFiniteInteger(raw.recentWindowUpdatedAtMs) ?? lastUpdatedAtMs;
  return {
    penaltyScore: Math.max(0, asFiniteNumber(raw.penaltyScore, null) ?? 0),
    latencyEmaMs: asFiniteNumber(raw.latencyEmaMs, null),
    transientFailureStreak: Math.max(0, readFiniteInteger(raw.transientFailureStreak) ?? 0),
    lastTransientFailureAtMs: readNullableTimestamp(raw.lastTransientFailureAtMs),
    recentSuccessCount: Math.max(0, asFiniteNumber(raw.recentSuccessCount, null) ?? 0),
    recentFailureCount: Math.max(0, asFiniteNumber(raw.recentFailureCount, null) ?? 0),
    recentWindowUpdatedAtMs: Math.max(0, recentWindowUpdatedAtMs),
    breakerLevel: Math.max(0, readFiniteInteger(raw.breakerLevel) ?? 0),
    breakerUntilMs: readNullableTimestamp(raw.breakerUntilMs),
    lastUpdatedAtMs: Math.max(0, lastUpdatedAtMs),
    lastFailureAtMs: readNullableTimestamp(raw.lastFailureAtMs),
    lastSuccessAtMs: readNullableTimestamp(raw.lastSuccessAtMs),
  };
}

function cloneSiteRuntimeHealthState(state: SiteRuntimeHealthState): SiteRuntimeHealthState {
  return {
    penaltyScore: state.penaltyScore,
    latencyEmaMs: state.latencyEmaMs,
    transientFailureStreak: state.transientFailureStreak,
    lastTransientFailureAtMs: state.lastTransientFailureAtMs,
    recentSuccessCount: state.recentSuccessCount,
    recentFailureCount: state.recentFailureCount,
    recentWindowUpdatedAtMs: state.recentWindowUpdatedAtMs,
    breakerLevel: state.breakerLevel,
    breakerUntilMs: state.breakerUntilMs,
    lastUpdatedAtMs: state.lastUpdatedAtMs,
    lastFailureAtMs: state.lastFailureAtMs,
    lastSuccessAtMs: state.lastSuccessAtMs,
  };
}

function getOrCreateRuntimeHealthState<K>(states: Map<K, SiteRuntimeHealthState>, key: K, nowMs = Date.now()): SiteRuntimeHealthState {
  const existing = states.get(key);
  if (!existing) {
    const initial: SiteRuntimeHealthState = {
      penaltyScore: 0,
      latencyEmaMs: null,
      transientFailureStreak: 0,
      lastTransientFailureAtMs: null,
      recentSuccessCount: 0,
      recentFailureCount: 0,
      recentWindowUpdatedAtMs: nowMs,
      breakerLevel: 0,
      breakerUntilMs: null,
      lastUpdatedAtMs: nowMs,
      lastFailureAtMs: null,
      lastSuccessAtMs: null,
    };
    states.set(key, initial);
    return initial;
  }

  const nextPenalty = getDecayedSiteRuntimePenalty(existing, nowMs);
  if (nextPenalty !== existing.penaltyScore || existing.lastUpdatedAtMs !== nowMs) {
    existing.penaltyScore = nextPenalty;
    existing.lastUpdatedAtMs = nowMs;
  }
  return existing;
}

function getOrCreateSiteRuntimeHealthState(siteId: number, nowMs = Date.now()): SiteRuntimeHealthState {
  return getOrCreateRuntimeHealthState(siteRuntimeHealthStates, siteId, nowMs);
}

function getSiteModelRuntimeHealthState(siteId: number, modelName?: string | null): SiteRuntimeHealthState | null {
  const modelKey = normalizeModelAlias(modelName || '');
  if (!modelKey) return null;
  return siteModelRuntimeHealthStates.get(siteId)?.get(modelKey) ?? null;
}

function getOrCreateSiteModelRuntimeHealthState(
  siteId: number,
  modelName?: string | null,
  nowMs = Date.now(),
): SiteRuntimeHealthState | null {
  const modelKey = normalizeModelAlias(modelName || '');
  if (!modelKey) return null;
  let modelStates = siteModelRuntimeHealthStates.get(siteId);
  if (!modelStates) {
    modelStates = new Map<string, SiteRuntimeHealthState>();
    siteModelRuntimeHealthStates.set(siteId, modelStates);
  }
  return getOrCreateRuntimeHealthState(modelStates, modelKey, nowMs);
}

function isRuntimeHealthBreakerOpen(state: SiteRuntimeHealthState | null | undefined, nowMs = Date.now()): boolean {
  if (!state) return false;
  return typeof state.breakerUntilMs === 'number' && state.breakerUntilMs > nowMs;
}

function getRuntimeHealthMultiplier(state: SiteRuntimeHealthState | null | undefined, nowMs = Date.now()): number {
  if (!state) return 1;
  if (isRuntimeHealthBreakerOpen(state, nowMs)) {
    return SITE_RUNTIME_MIN_MULTIPLIER;
  }
  const penaltyScore = getDecayedSiteRuntimePenalty(state, nowMs);
  const failurePenaltyFactor = 1 / (1 + penaltyScore);
  const latencyPenaltyRatio = state.latencyEmaMs == null
    ? 0
    : clampNumber(
      (state.latencyEmaMs - SITE_RUNTIME_LATENCY_BASELINE_MS) / SITE_RUNTIME_LATENCY_WINDOW_MS,
      0,
      1,
    );
  const latencyFactor = 1 - (latencyPenaltyRatio * SITE_RUNTIME_MAX_LATENCY_PENALTY);
  return clampNumber(failurePenaltyFactor * latencyFactor, SITE_RUNTIME_MIN_MULTIPLIER, 1);
}

function getSiteRuntimeHealthDetails(siteId: number, modelName?: string | null, nowMs = Date.now()): SiteRuntimeHealthDetails {
  const modelKey = normalizeModelAlias(modelName || '');
  const globalState = siteRuntimeHealthStates.get(siteId);
  const modelState = modelKey ? getSiteModelRuntimeHealthState(siteId, modelKey) : null;
  const globalMultiplier = getRuntimeHealthMultiplier(globalState, nowMs);
  const modelMultiplier = modelState ? getRuntimeHealthMultiplier(modelState, nowMs) : 1;
  const globalRecentSnapshot = getRecentOutcomeSnapshot(globalState, nowMs);
  const modelRecentSnapshot = modelState ? getRecentOutcomeSnapshot(modelState, nowMs) : null;
  const recentSnapshot = blendRecentOutcomeSnapshots(globalRecentSnapshot, modelRecentSnapshot);
  return {
    globalMultiplier,
    modelMultiplier,
    combinedMultiplier: clampNumber(
      globalMultiplier * modelMultiplier,
      SITE_RUNTIME_MIN_MULTIPLIER * SITE_RUNTIME_MIN_MULTIPLIER,
      1,
    ),
    globalBreakerOpen: isRuntimeHealthBreakerOpen(globalState, nowMs),
    modelBreakerOpen: isRuntimeHealthBreakerOpen(modelState, nowMs),
    modelKey,
    recentSuccessRate: recentSnapshot.successRate,
    recentSampleCount: recentSnapshot.sampleCount,
    recentConfidence: recentSnapshot.confidence,
  };
}

function applyRuntimeHealthFailure(state: SiteRuntimeHealthState, context: SiteRuntimeFailureContext = {}, nowMs = Date.now()): void {
  refreshRecentOutcomeWindow(state, nowMs);
  state.recentFailureCount += 1;
  state.penaltyScore += resolveSiteRuntimeFailurePenalty(context);
  if (isTransientSiteRuntimeFailure(context)) {
    const lastTransientFailureAtMs = state.lastTransientFailureAtMs;
    const shouldContinueStreak = (
      typeof lastTransientFailureAtMs === 'number'
      && (nowMs - lastTransientFailureAtMs) <= SITE_TRANSIENT_STREAK_WINDOW_MS
    );
    state.transientFailureStreak = shouldContinueStreak
      ? state.transientFailureStreak + 1
      : 1;
    state.lastTransientFailureAtMs = nowMs;
    if (state.transientFailureStreak >= SITE_RUNTIME_BREAKER_STREAK_THRESHOLD) {
      state.breakerLevel = Math.min(state.breakerLevel + 1, SITE_RUNTIME_BREAKER_LEVELS_MS.length - 1);
      const breakerMs = resolveSiteRuntimeBreakerMs(state.breakerLevel);
      state.breakerUntilMs = breakerMs > 0 ? nowMs + breakerMs : null;
      state.transientFailureStreak = 0;
    }
  } else {
    state.transientFailureStreak = 0;
    state.lastTransientFailureAtMs = null;
  }
  state.lastFailureAtMs = nowMs;
}

function applyRuntimeHealthSuccess(state: SiteRuntimeHealthState, latencyMs: number, nowMs = Date.now()): void {
  refreshRecentOutcomeWindow(state, nowMs);
  state.recentSuccessCount += 1;
  state.penaltyScore = Math.max(0, state.penaltyScore * 0.2 - 0.3);
  state.transientFailureStreak = 0;
  state.lastTransientFailureAtMs = null;
  state.breakerLevel = 0;
  state.breakerUntilMs = null;
  state.lastSuccessAtMs = nowMs;
  const normalizedLatencyMs = Math.max(0, Math.trunc(latencyMs));
  state.latencyEmaMs = state.latencyEmaMs == null
    ? normalizedLatencyMs
    : (state.latencyEmaMs * (1 - SITE_RUNTIME_LATENCY_EMA_ALPHA))
      + (normalizedLatencyMs * SITE_RUNTIME_LATENCY_EMA_ALPHA);
}

function shouldPersistSiteRuntimeHealthState(state: SiteRuntimeHealthState, nowMs = Date.now()): boolean {
  const lastTouchedAtMs = Math.max(
    state.lastUpdatedAtMs,
    state.lastFailureAtMs ?? 0,
    state.lastSuccessAtMs ?? 0,
    state.lastTransientFailureAtMs ?? 0,
  );
  if ((nowMs - lastTouchedAtMs) > SITE_RUNTIME_HEALTH_PERSIST_STALE_TTL_MS) {
    return false;
  }

  if (isRuntimeHealthBreakerOpen(state, nowMs)) return true;
  if (getDecayedSiteRuntimePenalty(state, nowMs) >= SITE_RUNTIME_HEALTH_PERSIST_MIN_PENALTY) return true;
  if (getRecentOutcomeSnapshot(state, nowMs).sampleCount > 0.01) return true;
  if ((state.latencyEmaMs ?? 0) > 0) return true;
  return (nowMs - lastTouchedAtMs) <= SITE_RUNTIME_HEALTH_PERSIST_IDLE_TTL_MS;
}

function buildSiteRuntimeHealthPersistencePayload(nowMs = Date.now()): SiteRuntimeHealthPersistencePayload {
  const globalBySiteId: Record<string, SiteRuntimeHealthState> = {};
  const modelBySiteId: Record<string, Record<string, SiteRuntimeHealthState>> = {};

  for (const [siteId, state] of siteRuntimeHealthStates.entries()) {
    if (!shouldPersistSiteRuntimeHealthState(state, nowMs)) continue;
    globalBySiteId[String(siteId)] = cloneSiteRuntimeHealthState(state);
  }

  for (const [siteId, modelStates] of siteModelRuntimeHealthStates.entries()) {
    const persistedModels: Record<string, SiteRuntimeHealthState> = {};
    for (const [modelKey, state] of modelStates.entries()) {
      if (!shouldPersistSiteRuntimeHealthState(state, nowMs)) continue;
      persistedModels[modelKey] = cloneSiteRuntimeHealthState(state);
    }
    if (Object.keys(persistedModels).length > 0) {
      modelBySiteId[String(siteId)] = persistedModels;
    }
  }

  return {
    version: 1,
    savedAtMs: nowMs,
    globalBySiteId,
    modelBySiteId,
  };
}

async function persistSiteRuntimeHealthState(): Promise<void> {
  const inFlight = siteRuntimeHealthPersistInFlight;
  if (inFlight) {
    if (!siteRuntimeHealthPersistPending) return inFlight;
    // 前一次写入的错误由它的调用方接收，排队的变更仍需落库。
    return inFlight.then(persistSiteRuntimeHealthState, persistSiteRuntimeHealthState);
  }
  if (!siteRuntimeHealthPersistPending) return;

  const payload = buildSiteRuntimeHealthPersistencePayload();
  const persistTask = upsertSetting(SITE_RUNTIME_HEALTH_SETTING_KEY, payload);
  siteRuntimeHealthPersistPending = false;
  siteRuntimeHealthPersistInFlight = persistTask;
  try {
    await persistTask;
  } catch (error) {
    if (siteRuntimeHealthPersistInFlight === persistTask) {
      siteRuntimeHealthPersistPending = true;
    }
    throw error;
  } finally {
    if (siteRuntimeHealthPersistInFlight === persistTask) {
      siteRuntimeHealthPersistInFlight = null;
    }
  }
}

function scheduleSiteRuntimeHealthPersistence(): void {
  siteRuntimeHealthPersistPending = true;
  if (siteRuntimeHealthSaveTimer) return;
  siteRuntimeHealthSaveTimer = setTimeout(() => {
    siteRuntimeHealthSaveTimer = null;
    void persistSiteRuntimeHealthState().catch((error) => {
      console.error('Failed to persist site runtime health state', error);
    });
  }, SITE_RUNTIME_HEALTH_PERSIST_DEBOUNCE_MS);
}

async function loadSiteRuntimeHealthStateFromSettings(): Promise<void> {
  siteRuntimeHealthStates.clear();
  siteModelRuntimeHealthStates.clear();

  const row = await db.select({ value: schema.settings.value })
    .from(schema.settings)
    .where(eq(schema.settings.key, SITE_RUNTIME_HEALTH_SETTING_KEY))
    .get();
  if (!row?.value) return;

  let parsed: unknown;
  try {
    parsed = JSON.parse(row.value);
  } catch {
    return;
  }
  if (!isRecord(parsed)) return;

  const globalBySiteId = isRecord(parsed.globalBySiteId) ? parsed.globalBySiteId : {};
  for (const [siteIdKey, stateRaw] of Object.entries(globalBySiteId)) {
    const siteId = Number(siteIdKey);
    if (!Number.isFinite(siteId) || siteId <= 0) continue;
    const state = hydrateSiteRuntimeHealthState(stateRaw);
    if (!state) continue;
    siteRuntimeHealthStates.set(siteId, state);
  }

  const modelBySiteId = isRecord(parsed.modelBySiteId) ? parsed.modelBySiteId : {};
  for (const [siteIdKey, modelStatesRaw] of Object.entries(modelBySiteId)) {
    const siteId = Number(siteIdKey);
    if (!Number.isFinite(siteId) || siteId <= 0 || !isRecord(modelStatesRaw)) continue;
    const hydratedModelStates = new Map<string, SiteRuntimeHealthState>();
    for (const [rawModelKey, stateRaw] of Object.entries(modelStatesRaw)) {
      const modelKey = normalizeModelAlias(rawModelKey);
      if (!modelKey) continue;
      const state = hydrateSiteRuntimeHealthState(stateRaw);
      if (!state) continue;
      hydratedModelStates.set(modelKey, state);
    }
    if (hydratedModelStates.size > 0) {
      siteModelRuntimeHealthStates.set(siteId, hydratedModelStates);
    }
  }
}

async function ensureSiteRuntimeHealthStateLoaded(): Promise<void> {
  if (siteRuntimeHealthLoaded) return;
  if (!siteRuntimeHealthLoadPromise) {
    siteRuntimeHealthLoadPromise = (async () => {
      try {
        await loadSiteRuntimeHealthStateFromSettings();
        siteRuntimeHealthLoaded = true;
      } catch (error) {
        console.warn('Failed to restore site runtime health state from settings', error);
        siteRuntimeHealthLoadPromise = null;
        siteRuntimeHealthLoaded = false;
      }
    })();
  }
  await siteRuntimeHealthLoadPromise;
}

function recordSiteRuntimeFailure(siteId: number, context: SiteRuntimeFailureContext = {}, nowMs = Date.now()): void {
  applyRuntimeHealthFailure(getOrCreateSiteRuntimeHealthState(siteId, nowMs), context, nowMs);
  const modelState = getOrCreateSiteModelRuntimeHealthState(siteId, context.modelName, nowMs);
  if (modelState) {
    applyRuntimeHealthFailure(modelState, context, nowMs);
  }
  scheduleSiteRuntimeHealthPersistence();
}

function recordSiteRuntimeSuccess(siteId: number, latencyMs: number, modelName?: string | null, nowMs = Date.now()): void {
  applyRuntimeHealthSuccess(getOrCreateSiteRuntimeHealthState(siteId, nowMs), latencyMs, nowMs);
  const modelState = getOrCreateSiteModelRuntimeHealthState(siteId, modelName, nowMs);
  if (modelState) {
    applyRuntimeHealthSuccess(modelState, latencyMs, nowMs);
  }
  scheduleSiteRuntimeHealthPersistence();
}

export function resetSiteRuntimeHealthState(): void {
  siteRuntimeHealthStates.clear();
  siteModelRuntimeHealthStates.clear();
  stableFirstObservationProgressByKey.clear();
  stableFirstObservationSiteCooldownByKey.clear();
  siteRuntimeHealthLoaded = false;
  siteRuntimeHealthLoadPromise = null;
  if (siteRuntimeHealthSaveTimer) {
    clearTimeout(siteRuntimeHealthSaveTimer);
    siteRuntimeHealthSaveTimer = null;
  }
  siteRuntimeHealthPersistInFlight = null;
  siteRuntimeHealthPersistPending = false;
}

export function flushSiteRuntimeHealthPersistence(): Promise<void> {
  if (siteRuntimeHealthSaveTimer) {
    clearTimeout(siteRuntimeHealthSaveTimer);
    siteRuntimeHealthSaveTimer = null;
  }
  return persistSiteRuntimeHealthState();
}

function clearRuntimeHealthStatesForChannels(rows: Array<{
  siteId: number;
  sourceModel: string | null;
  routeModelPattern: string;
}>): boolean {
  let changed = false;
  const modelKeysBySiteId = new Map<number, Set<string>>();

  for (const row of rows) {
    if (siteRuntimeHealthStates.delete(row.siteId)) {
      changed = true;
    }

    const resolvedModelName = normalizeChannelSourceModel(row.sourceModel)
      || (isExactTokenRouteModelPattern(row.routeModelPattern) ? row.routeModelPattern.trim() : '');
    const modelKey = normalizeModelAlias(resolvedModelName);
    if (!modelKey) continue;
    const keys = modelKeysBySiteId.get(row.siteId);
    if (keys) keys.add(modelKey);
    else modelKeysBySiteId.set(row.siteId, new Set([modelKey]));
  }

  for (const [siteId, modelKeys] of modelKeysBySiteId.entries()) {
    const modelStates = siteModelRuntimeHealthStates.get(siteId);
    if (!modelStates) continue;
    for (const modelKey of modelKeys) {
      if (modelStates.delete(modelKey)) {
        changed = true;
      }
    }
    if (modelStates.size === 0) {
      siteModelRuntimeHealthStates.delete(siteId);
    }
  }

  return changed;
}

function buildRuntimeBreakerReason(details: SiteRuntimeHealthDetails): string {
  if (details.globalBreakerOpen && details.modelBreakerOpen) {
    return '站点熔断中，模型熔断中，优先避让';
  }
  if (details.globalBreakerOpen) {
    return '站点熔断中，优先避让';
  }
  if (details.modelBreakerOpen) {
    return '模型熔断中，优先避让';
  }
  return '运行时熔断中，优先避让';
}

function runtimeBreakerSummary(avoided: Array<{ reason: string }>): string {
  const label = avoided.some(({ reason }) => reason.includes('模型熔断')) ? '运行时熔断避让' : '站点熔断避让';
  return `${label} ${avoided.length}`;
}

type RuntimeModelResolver = string | ((candidate: RouteChannelCandidate) => string);

function filterSiteRuntimeBrokenCandidatesByModel(
  candidates: RouteChannelCandidate[],
  modelName: RuntimeModelResolver,
  nowMs = Date.now(),
): {
  candidates: RouteChannelCandidate[];
  avoided: Array<{ candidate: RouteChannelCandidate; reason: string }>;
} {
  if (candidates.length <= 1) {
    return {
      candidates,
      avoided: [],
    };
  }

  const resolveModelName = typeof modelName === 'function'
    ? modelName
    : (() => modelName);
  const avoided: Array<{ candidate: RouteChannelCandidate; reason: string }> = [];
  const healthy = candidates.filter((candidate) => {
    const details = getSiteRuntimeHealthDetails(candidate.site.id, resolveModelName(candidate), nowMs);
    const blocked = details.globalBreakerOpen || details.modelBreakerOpen;
    if (blocked) {
      avoided.push({
        candidate,
        reason: buildRuntimeBreakerReason(details),
      });
    }
    return !blocked;
  });

  return healthy.length > 0
    ? {
      candidates: healthy,
      avoided,
    }
    : {
      candidates,
      avoided: [],
    };
}

type RouteRow = typeof schema.tokenRoutes.$inferSelect & {
  routeMode: RouteMode;
  sourceRouteIds: number[];
};
type EnabledRoute = RouteRow & { emptyExact: boolean };
type ChannelRow = typeof schema.routeChannels.$inferSelect;

type RouteCacheSnapshot = {
  loadedAt: number;
  routes: EnabledRoute[];
};

type RouteMatchCacheSnapshot = {
  loadedAt: number;
  match: RouteMatch;
};

// 缓存失效时，先前已读到旧行的请求可能仍在等待其他查询完成。
let routeCacheGeneration = 0;
let routeCacheSnapshot: RouteCacheSnapshot = {
  loadedAt: 0,
  routes: [],
};

const routeMatchCache = new Map<number, RouteMatchCacheSnapshot>();

function resolveTokenRouterCacheTtlMs(): number {
  const raw = Math.trunc(config.tokenRouterCacheTtlMs);
  return Math.max(100, raw);
}

function isCacheFresh(loadedAt: number, nowMs: number): boolean {
  return nowMs - loadedAt < resolveTokenRouterCacheTtlMs();
}

async function loadEnabledRoutes(nowMs = Date.now()): Promise<EnabledRoute[]> {
  if (isCacheFresh(routeCacheSnapshot.loadedAt, nowMs)) {
    return routeCacheSnapshot.routes;
  }

  const generation = routeCacheGeneration;
  // 随路由缓存通道是否存在。停用、冷却等只影响通道资格，不能改变路由优先级。
  const rawRoutes: Array<{ route: typeof schema.tokenRoutes.$inferSelect; hasChannels: boolean }> = await db.select({
    route: schema.tokenRoutes,
    hasChannels: exists(db.select({ id: schema.routeChannels.id }).from(schema.routeChannels)
      .where(eq(schema.routeChannels.routeId, schema.tokenRoutes.id))).mapWith(Boolean),
  }).from(schema.tokenRoutes).where(eq(schema.tokenRoutes.enabled, true)).all();
  const explicitGroupRouteIds = rawRoutes
    .filter(({ route }) => isExplicitGroupRoute(route))
    .map(({ route }) => route.id);
  const sourceRows = explicitGroupRouteIds.length > 0
    ? await db.select().from(schema.routeGroupSources)
      .where(inArray(schema.routeGroupSources.groupRouteId, explicitGroupRouteIds))
      .all()
    : [];
  const sourceIdsByRouteId = new Map<number, number[]>();
  for (const row of sourceRows) {
    const sourceIds = sourceIdsByRouteId.get(row.groupRouteId);
    if (sourceIds) sourceIds.push(row.sourceRouteId);
    else sourceIdsByRouteId.set(row.groupRouteId, [row.sourceRouteId]);
  }
  const routes = rawRoutes.map(({ route, hasChannels }) => ({
    ...route,
    emptyExact: !hasChannels && !isExplicitGroupRoute(route) && isExactTokenRouteModelPattern(route.modelPattern),
    routeMode: normalizeTokenRouteMode(route.routeMode),
    sourceRouteIds: Array.from(new Set(sourceIdsByRouteId.get(route.id) ?? [])),
  }));
  if (generation === routeCacheGeneration) routeCacheSnapshot = { loadedAt: nowMs, routes };
  return routes;
}

/** 一次读取整个批次的通道、令牌与 OAuth 成员，避免每条路由往返数据库。 */
async function loadRouteMatches(
  routes: RouteRow[], enabledRoutes: RouteRow[], reloadChannels = false,
): Promise<Map<number, RouteMatch>> {
  const nowMs = Date.now();
  const generation = routeCacheGeneration;
  const matches = new Map<number, RouteMatch>();
  const pending = routes.filter((route) => {
    const cached = routeMatchCache.get(route.id);
    if (!reloadChannels && cached && isCacheFresh(cached.loadedAt, nowMs)) {
      matches.set(route.id, cached.match);
      return false;
    }
    return true;
  });
  if (!pending.length) return matches;
  const enabledById = new Map(enabledRoutes.map((source) => [source.id, source]));
  const sourcesByRoute = new Map<number, RouteRow[]>();
  const sourceRoutes = new Map<number, RouteRow>();
  for (const route of pending) {
    let sources: RouteRow[];
    if (isExplicitGroupRoute(route)) {
      const ids = new Set(route.sourceRouteIds);
      sources = enabledRoutes.filter((source) => ids.has(source.id)
        && !isExplicitGroupRoute(source) && isExactTokenRouteModelPattern(source.modelPattern));
    } else {
      const source = enabledById.get(route.id);
      sources = source ? [source] : [];
    }
    sourcesByRoute.set(route.id, sources);
    for (const source of sources) sourceRoutes.set(source.id, source);
  }

  const fallbackSourceModelByRouteId = new Map<number, string>();
  for (const source of sourceRoutes.values()) {
    if (isExactTokenRouteModelPattern(source.modelPattern)) {
      fallbackSourceModelByRouteId.set(source.id, resolveMappedModel(source.modelPattern.trim(), source.modelMapping));
    }
  }
  const sourceIds = [...sourceRoutes.keys()];
  const channels: Array<{
    route_channels: typeof schema.routeChannels.$inferSelect;
    accounts: typeof schema.accounts.$inferSelect;
    sites: typeof schema.sites.$inferSelect;
    account_tokens: typeof schema.accountTokens.$inferSelect | null;
  }> = sourceIds.length ? await db.select().from(schema.routeChannels)
    .innerJoin(schema.accounts, eq(schema.routeChannels.accountId, schema.accounts.id))
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .leftJoin(schema.accountTokens, eq(schema.routeChannels.tokenId, schema.accountTokens.id))
    .where(inArray(schema.routeChannels.routeId, sourceIds)).all() : [];
  const unitIds = [...new Set(channels.flatMap((row) => row.route_channels.oauthRouteUnitId ? [row.route_channels.oauthRouteUnitId] : []))];
  const fallbackValues = new Map<number, string>();
  for (const row of channels) {
    if (row.route_channels.tokenId === null && row.accounts.apiToken) {
      fallbackValues.set(row.accounts.id, row.accounts.apiToken);
    }
  }
  const [routeUnitSummaries, routeUnitMembersByUnitId, fallbackTokens] = await Promise.all([
    loadOauthRouteUnitSummariesByIds(unitIds),
    listOauthRouteUnitMembersByUnitIds(unitIds),
    fallbackValues.size
      ? db.select().from(schema.accountTokens).where(inArray(schema.accountTokens.accountId, [...fallbackValues.keys()])).all()
      : [],
  ]);
  const fallbackByAccountId = new Map<number, typeof schema.accountTokens.$inferSelect>();
  for (const token of fallbackTokens) {
    if (!fallbackByAccountId.has(token.accountId) && token.token === fallbackValues.get(token.accountId)) {
      fallbackByAccountId.set(token.accountId, token);
    }
  }
  const channelsByRoute = new Map<number, typeof channels>();
  for (const row of channels) {
    const list = channelsByRoute.get(row.route_channels.routeId) ?? [];
    list.push(row);
    channelsByRoute.set(row.route_channels.routeId, list);
  }
  for (const route of pending) {
    const channelRows = (sourcesByRoute.get(route.id) ?? []).flatMap((source) => channelsByRoute.get(source.id) ?? []);
    const mapped = channelRows.map((row) => ({
      channel: {
        ...row.route_channels,
        sourceModel: normalizeChannelSourceModel(row.route_channels.sourceModel)
          || fallbackSourceModelByRouteId.get(row.route_channels.routeId)
          || null,
      },
      account: row.accounts,
      site: { ...row.sites, platform: normalizePlatformAlias(row.sites.platform) },
      token: row.route_channels.tokenId === null ? (fallbackByAccountId.get(row.accounts.id) ?? null) : row.account_tokens,
      routeUnit: row.route_channels.oauthRouteUnitId
        ? (routeUnitSummaries.get(row.route_channels.oauthRouteUnitId) || null)
        : null,
      routeUnitMembers: row.route_channels.oauthRouteUnitId
        ? (routeUnitMembersByUnitId.get(row.route_channels.oauthRouteUnitId) || []).map((member) => ({
          member: member.member,
          account: member.account,
          site: member.site,
          token: null,
        }))
        : [],
    }));

    // 保留显式配置，避免把精确路由给派发回填的模型名额外公开给列表。
    const configuredSourceModels = channelRows.flatMap(({ route_channels: channel }) =>
      channel.enabled && channel.sourceModel ? [normalizeChannelSourceModel(channel.sourceModel)] : []);
    const match = { route, channels: mapped, configuredSourceModels };
    // 旧的来源列表也可能在失效后才进入本次查询，尤其是引用精确路由的群组。
    if (generation === routeCacheGeneration && enabledRoutes === routeCacheSnapshot.routes) {
      routeMatchCache.set(route.id, { loadedAt: nowMs, match });
    }
    matches.set(route.id, match);
  }
  return matches;
}

type OutcomeLookup<T> = {
  get(): Promise<T | undefined>;
  for(mode: 'update'): { get(): Promise<T | undefined> };
};

function readOutcomeBinding<T>(query: OutcomeLookup<T>): Promise<T | undefined> {
  return runtimeDbDialect === 'sqlite' ? query.get() : query.for('update').get();
}

function patchCachedChannel(channelId: number, apply: (channel: ChannelRow) => void): void {
  for (const entry of routeMatchCache.values()) {
    const target = entry.match.channels.find((item) => item.channel.id === channelId);
    if (!target) continue;
    apply(target.channel);
  }
}

function clearStableFirstCachesForRoute(routeId: number): void {
  const routePrefix = `${routeId}:`;
  for (const key of stableFirstLastSelectedSiteByKey.keys()) {
    if (key.startsWith(routePrefix)) {
      stableFirstLastSelectedSiteByKey.delete(key);
    }
  }
  for (const key of stableFirstObservationProgressByKey.keys()) {
    if (key.startsWith(routePrefix)) {
      stableFirstObservationProgressByKey.delete(key);
    }
  }
  for (const key of stableFirstObservationSiteCooldownByKey.keys()) {
    if (key.startsWith(routePrefix)) {
      stableFirstObservationSiteCooldownByKey.delete(key);
    }
  }
}

function invalidateRouteScopedCache(routeId: number): void {
  if (!Number.isFinite(routeId) || routeId <= 0) return;
  routeCacheGeneration++;
  routeMatchCache.delete(routeId);
  clearStableFirstCachesForRoute(routeId);
}

export function invalidateTokenRouterCache(): void {
  routeCacheGeneration++;
  routeCacheSnapshot = {
    loadedAt: 0,
    routes: [],
  };
  routeMatchCache.clear();
  stableFirstLastSelectedSiteByKey.clear();
  stableFirstObservationProgressByKey.clear();
  stableFirstObservationSiteCooldownByKey.clear();
}


export function isChannelRecentlyFailed(
  channel: FailureAwareChannel,
  nowMs = Date.now(),
  avoidSec = resolveFailureBackoffSec(channel.failCount),
): boolean {
  const avoidMs = clampFailureCooldownMs(avoidSec * 1000);
  if (avoidMs <= 0) return false;
  if ((channel.failCount ?? 0) <= 0) return false;
  if (!channel.lastFailAt) return false;

  const failTs = Date.parse(channel.lastFailAt);
  if (Number.isNaN(failTs)) return false;

  return nowMs - failTs < avoidMs;
}

export function filterRecentlyFailedCandidates<T extends { channel: FailureAwareChannel }>(
  candidates: T[],
  nowMs = Date.now(),
  avoidSec?: number,
): T[] {
  if (candidates.length <= 1) return candidates;
  if (avoidSec != null && avoidSec <= 0) return candidates;

  const healthy = candidates.filter((candidate) => !isChannelRecentlyFailed(candidate.channel, nowMs, avoidSec));
  // If all channels failed recently, keep them all and let weight/random decide.
  return healthy.length > 0 ? healthy : candidates;
}

export type RouteDecisionExplanation = RouteDecision & {
  routeId?: number;
  modelPattern?: string;
  selectedAccountId?: number;
  preset?: RoutingPreset;
  effectiveWeights?: RoutingWeights;
};

const DEFAULT_DOWNSTREAM_POLICY: DownstreamRoutingPolicy = EMPTY_DOWNSTREAM_ROUTING_POLICY;

type ExplainSelectionOptions = {
  excludeChannelIds?: number[];
  bypassSourceModelCheck?: boolean;
  useChannelSourceModelForCost?: boolean;
  downstreamPolicy?: DownstreamRoutingPolicy;
};

type PricingReferenceRefreshOptions = {
  useChannelSourceModelForCost?: boolean;
  downstreamPolicy?: DownstreamRoutingPolicy;
  refreshedKeys?: Set<string>;
};

type CandidateSelectionOptions = CandidateEligibilityOptions & {
  runtimeHealth?: { model: RuntimeModelResolver; nowMs: number };
};

type CandidateEligibilityOptions = {
  requestedModel: string;
  actualModel?: string;
  bypassSourceModelCheck?: boolean;
  excludeChannelIds?: number[];
  nowIso?: string;
  downstreamPolicy?: DownstreamRoutingPolicy;
};

type CostSignal = {
  unitCost: number;
  source: 'observed' | 'configured' | 'catalog' | 'fallback';
};

export function matchesModelPattern(model: string, pattern: string): boolean {
  return matchesTokenRouteModelPattern(model, pattern);
}

function normalizeRouteDisplayName(displayName: string | null | undefined): string {
  return (displayName || '').trim();
}

function isRouteDisplayNameMatch(model: string, displayName: string | null | undefined): boolean {
  const alias = normalizeRouteDisplayName(displayName);
  return !!alias && alias === model;
}

function getExposedModelNameForRoute(route: RouteRow, policy?: DownstreamRoutingPolicy): string {
  const name = normalizeRouteDisplayName(route.displayName) || route.modelPattern.trim();
  // 密钥可能只允许真实模型名，别名不匹配时让列表入口按实际路由继续验权。
  return policy && !isModelAllowedByDownstreamPolicy(name, policy) ? route.modelPattern.trim() : name;
}

function hasCustomDisplayName(route: Pick<RouteRow, 'modelPattern' | 'displayName'>): boolean {
  const displayName = normalizeRouteDisplayName(route.displayName);
  const modelPattern = route.modelPattern.trim();
  return !!displayName && displayName !== modelPattern;
}

function buildVisibleEnabledRoutes(enabled: EnabledRoute[], requested?: ReadonlySet<string>): RouteRow[] {
  const routes = enabled.filter((route) => !route.emptyExact);
  const candidates = requested ? routes.filter((route) => requested.has(route.modelPattern.trim())
    || requested.has(normalizeRouteDisplayName(route.displayName))) : routes;
  if (!candidates.length) return [];
  const exactModelNames = new Set(
    routes
      .filter((route) => (
        !isExplicitGroupRoute(route)
        && isExactTokenRouteModelPattern(route.modelPattern)
        && !!normalizeRouteDisplayName(route.displayName)
      ))
      .map((route) => route.modelPattern.trim().toLowerCase())
      .filter(Boolean),
  );
  const coveringGroups = routes.filter((route) => (
    route.enabled
    && (
      (isExplicitGroupRoute(route) && normalizeRouteDisplayName(route.displayName).length > 0 && route.sourceRouteIds.length > 0)
      || (!isExplicitGroupRoute(route) && !isExactTokenRouteModelPattern(route.modelPattern) && hasCustomDisplayName(route))
    )
  ));

  if (coveringGroups.length === 0) return candidates;

  return candidates.filter((route) => {
    if (isExplicitGroupRoute(route)) {
      return normalizeRouteDisplayName(route.displayName).length > 0;
    }
    if (!isExactTokenRouteModelPattern(route.modelPattern)) return true;
    if (hasCustomDisplayName(route)) return true;

    const exactModel = route.modelPattern.trim();
    if (!exactModel) return true;

    return !coveringGroups.some((groupRoute) => {
      if (groupRoute.id === route.id) return false;
      const groupDisplayName = normalizeRouteDisplayName(groupRoute.displayName);
      if (
        !groupDisplayName
        || exactModelNames.has(groupDisplayName.toLowerCase())
        // A pattern alias that is identical to an unnamed exact route cannot
        // replace that route in dispatch: findRoute() gives exact matches
        // precedence. Keep the exact route visible so the UI reflects this.
        || (
          !isExplicitGroupRoute(groupRoute)
          && groupDisplayName.toLowerCase() === exactModel.toLowerCase()
        )
      ) return false;
      if (isExplicitGroupRoute(groupRoute)) {
        return groupRoute.sourceRouteIds.includes(route.id);
      }
      return matchesModelPattern(exactModel, groupRoute.modelPattern);
    });
  });
}

export function normalizeModelAlias(modelName: string): string {
  const normalized = modelName.trim().toLowerCase();
  if (!normalized) return '';
  const slashIndex = normalized.lastIndexOf('/');
  if (slashIndex >= 0 && slashIndex < normalized.length - 1) {
    return normalized.slice(slashIndex + 1);
  }
  return normalized;
}

function isModelAliasEquivalent(left: string, right: string): boolean {
  const a = normalizeModelAlias(left);
  const b = normalizeModelAlias(right);
  return !!a && !!b && a === b;
}

function channelSupportsRequestedModel(channelSourceModel: string | null | undefined, requestedModel: string): boolean {
  const source = (channelSourceModel || '').trim();
  if (!source) return true;
  if (source === requestedModel) return true;
  if (isModelAliasEquivalent(source, requestedModel)) return true;
  if (matchesModelPattern(requestedModel, source)) return true;
  return false;
}

function matchEnabledRoute(routes: EnabledRoute[], model: string, downstreamPolicy: DownstreamRoutingPolicy) {
  if (!isModelAllowedByDownstreamPolicy(model, downstreamPolicy)) return undefined;
  if (downstreamPolicy.allowedRouteIds.length > 0
    && !downstreamPolicy.supportedModels.some((pattern) => matchesModelPattern(model, pattern))) {
    const allowSet = new Set(downstreamPolicy.allowedRouteIds);
    routes = routes.filter((route) => allowSet.has(route.id));
  }

  const first = matchRouteByPriority(routes, model);
  if (!first?.emptyExact) return first;
  // 仅在已授权的路由中继续匹配。没有其他匹配时保留原路由的无通道说明。
  return matchRouteByPriority(routes.filter((route) => !route.emptyExact), model) ?? first;
}

function matchRouteByPriority(routes: EnabledRoute[], model: string) {
  return routes.find((route) => isExplicitGroupRoute(route) && isRouteDisplayNameMatch(model, route.displayName))
    || routes.find((route) => (
      !isExplicitGroupRoute(route)
      && isExactTokenRouteModelPattern(route.modelPattern)
      && route.modelPattern.trim() === model
    ))
    || routes.find((route) => !isExplicitGroupRoute(route) && isRouteDisplayNameMatch(model, route.displayName))
    || routes.find((route) => !isExplicitGroupRoute(route) && matchesModelPattern(model, route.modelPattern));
}

function isModelAllowedByDownstreamPolicy(requestedModel: string, policy: DownstreamRoutingPolicy): boolean {
  const supportedPatterns = policy.supportedModels;
  const hasSupportedPatterns = supportedPatterns.length > 0;
  const hasAllowedRoutes = policy.allowedRouteIds.length > 0;
  if (!hasSupportedPatterns && !hasAllowedRoutes) return policy.denyAllWhenEmpty === true ? false : true;
  const matchedSupportedPattern = supportedPatterns.some((pattern) => matchesModelPattern(requestedModel, pattern));
  if (matchedSupportedPattern) return true;
  if (hasAllowedRoutes) return true;
  return false;
}

function parseModelMappingRecord(modelMapping?: string | Record<string, unknown> | null): Record<string, unknown> | null {
  if (!modelMapping) return null;
  if (typeof modelMapping === 'object' && !Array.isArray(modelMapping)) {
    return modelMapping as Record<string, unknown>;
  }
  if (typeof modelMapping !== 'string') return null;
  try {
    const parsed = JSON.parse(modelMapping);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
    return parsed as Record<string, unknown>;
  } catch {
    return null;
  }
}

export function resolveMappedModel(requestedModel: string, modelMapping?: string | Record<string, unknown> | null): string {
  const parsed = parseModelMappingRecord(modelMapping);
  if (!parsed) return requestedModel;

  const entries = Object.entries(parsed)
    .filter(([, value]) => typeof value === 'string' && value.trim().length > 0) as Array<[string, string]>;

  const exact = entries.find(([pattern]) => pattern === requestedModel);
  if (exact) return exact[1].trim();

  for (const [pattern, target] of entries) {
    if (matchesModelPattern(requestedModel, pattern)) {
      return target.trim();
    }
  }

  return requestedModel;
}

function normalizeChannelSourceModel(channelSourceModel: string | null | undefined): string {
  return (channelSourceModel || '').trim();
}

function resolveActualModelForSelectedChannel(
  requestedModel: string,
  route: RouteRow,
  mappedModel: string,
  channelSourceModel: string | null | undefined,
): string {
  const sourceModel = normalizeChannelSourceModel(channelSourceModel);
  if (isRouteDisplayNameMatch(requestedModel, route.displayName) && sourceModel) {
    return sourceModel;
  }
  return mappedModel;
}

function resolveRouteStrategy(route: RouteRow): RouteRoutingStrategy {
  return normalizeRouteRoutingStrategy(route.routingStrategy);
}

function parseIsoTimeMs(value?: string | null): number | null {
  if (!value) return null;
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? null : parsed;
}

function compareNullableTimeAsc(left?: string | null, right?: string | null): number {
  const leftMs = parseIsoTimeMs(left);
  const rightMs = parseIsoTimeMs(right);
  if (leftMs == null && rightMs == null) return 0;
  if (leftMs == null) return -1;
  if (rightMs == null) return 1;
  return leftMs - rightMs;
}

function compareNullableTimeDesc(left?: string | null, right?: string | null): number {
  return compareNullableTimeAsc(right, left);
}

function isOauthRouteUnitCandidate(candidate: RouteChannelCandidate): boolean {
  return !!candidate.routeUnit || !!candidate.channel.oauthRouteUnitId;
}

function isOauthRouteUnitMemberCoolingDown(
  member: typeof schema.oauthRouteUnitMembers.$inferSelect,
  nowIso: string,
): boolean {
  return !!member.cooldownUntil && member.cooldownUntil > nowIso;
}

function compareStableFirstCandidateOrder(left: RouteChannelCandidate, right: RouteChannelCandidate): number {
  const selectionOrder = compareNullableTimeAsc(
    left.channel.lastSelectedAt || left.channel.lastUsedAt,
    right.channel.lastSelectedAt || right.channel.lastUsedAt,
  );
  if (selectionOrder !== 0) return selectionOrder;

  const usedOrder = compareNullableTimeAsc(left.channel.lastUsedAt, right.channel.lastUsedAt);
  if (usedOrder !== 0) return usedOrder;

  return left.channel.id - right.channel.id;
}

function resolveChannelRuntimeLoadMultiplier(snapshot: ProxyChannelLoadSnapshot): number {
  if (!snapshot.sessionScoped || snapshot.concurrencyLimit <= 0) return 1;

  const activeRatio = clampNumber(snapshot.activeLeaseCount / Math.max(1, snapshot.concurrencyLimit), 0, 1.5);
  const waitingRatio = clampNumber(snapshot.waitingCount / Math.max(1, snapshot.concurrencyLimit), 0, 3);
  const activePenalty = activeRatio * 0.28;
  const waitingPenalty = waitingRatio * 0.32;
  const saturationPenalty = snapshot.saturated ? 0.12 : 0;
  return clampNumber(1 - activePenalty - waitingPenalty - saturationPenalty, 0.18, 1);
}

function formatChannelRuntimeLoad(snapshot: ProxyChannelLoadSnapshot): string {
  if (!snapshot.sessionScoped || snapshot.concurrencyLimit <= 0) {
    return '未限流';
  }
  const multiplier = resolveChannelRuntimeLoadMultiplier(snapshot);
  return `${multiplier.toFixed(2)}（活跃=${snapshot.activeLeaseCount}/${snapshot.concurrencyLimit}，等待=${snapshot.waitingCount}）`;
}

function resolveEffectiveUnitCost(candidate: RouteChannelCandidate, modelName: string): CostSignal {
  const successCount = Math.max(0, candidate.channel.successCount ?? 0);
  const totalCost = Math.max(0, candidate.channel.totalCost ?? 0);
  const configured = candidate.account.unitCost ?? null;

  if (successCount > 0 && totalCost > 0) {
    return {
      unitCost: Math.max(totalCost / successCount, MIN_EFFECTIVE_UNIT_COST),
      source: 'observed',
    };
  }

  if (typeof configured === 'number' && Number.isFinite(configured) && configured > 0) {
    return {
      unitCost: Math.max(configured, MIN_EFFECTIVE_UNIT_COST),
      source: 'configured',
    };
  }

  const catalogCost = getCachedModelRoutingReferenceCost({
    site: candidate.site,
    account: candidate.account,
    modelName,
  });
  if (catalogCost != null) {
    return {
      unitCost: Math.max(catalogCost, MIN_EFFECTIVE_UNIT_COST),
      source: 'catalog',
    };
  }

  return {
    unitCost: Math.max(config.routingFallbackUnitCost || 1, MIN_EFFECTIVE_UNIT_COST),
    source: 'fallback',
  };
}

type SiteHistoricalHealthMetrics = {
  multiplier: number;
  totalCalls: number;
  successRate: number | null;
  avgLatencyMs: number | null;
};

function buildSiteHistoricalHealthMetrics(candidates: RouteChannelCandidate[]): Map<number, SiteHistoricalHealthMetrics> {
  const totals = new Map<number, {
    totalCalls: number;
    successCount: number;
    failCount: number;
    totalLatencyMs: number;
    latencySamples: number;
  }>();

  for (const candidate of candidates) {
    const siteId = candidate.site.id;
    let target = totals.get(siteId);
    if (!target) {
      target = {
        totalCalls: 0,
        successCount: 0,
        failCount: 0,
        totalLatencyMs: 0,
        latencySamples: 0,
      };
      totals.set(siteId, target);
    }
    const successCount = Math.max(0, candidate.channel.successCount ?? 0);
    const failCount = Math.max(0, candidate.channel.failCount ?? 0);
    target.successCount += successCount;
    target.failCount += failCount;
    target.totalCalls += successCount + failCount;
    if (successCount > 0) {
      target.totalLatencyMs += Math.max(0, candidate.channel.totalLatencyMs ?? 0);
      target.latencySamples += successCount;
    }
  }

  const metrics = new Map<number, SiteHistoricalHealthMetrics>();
  for (const [siteId, total] of totals.entries()) {
    if (total.totalCalls <= 0) {
      metrics.set(siteId, {
        multiplier: 1,
        totalCalls: 0,
        successRate: null,
        avgLatencyMs: null,
      });
      continue;
    }

    const sampleFactor = clampNumber(total.totalCalls / SITE_HISTORICAL_HEALTH_MAX_SAMPLE, 0, 1);
    const successRate = total.successCount / total.totalCalls;
    const successPenaltyFactor = 1 - ((1 - successRate) * 0.55 * sampleFactor);
    const avgLatencyMs = total.latencySamples > 0
      ? Math.round(total.totalLatencyMs / total.latencySamples)
      : null;
    const latencyPenaltyRatio = avgLatencyMs == null
      ? 0
      : clampNumber(
        (avgLatencyMs - SITE_HISTORICAL_LATENCY_BASELINE_MS) / SITE_HISTORICAL_LATENCY_WINDOW_MS,
        0,
        1,
      ) * sampleFactor;
    const latencyFactor = 1 - (latencyPenaltyRatio * SITE_HISTORICAL_MAX_LATENCY_PENALTY);
    metrics.set(siteId, {
      multiplier: clampNumber(
        successPenaltyFactor * latencyFactor,
        SITE_HISTORICAL_HEALTH_MIN_MULTIPLIER,
        1,
      ),
      totalCalls: total.totalCalls,
      successRate,
      avgLatencyMs,
    });
  }

  return metrics;
}

function buildStableFirstPoolPlan(
  candidates: RouteChannelCandidate[],
  modelName: string | ((candidate: RouteChannelCandidate) => string),
  nowMs = Date.now(),
): StableFirstPoolPlan {
  if (candidates.length <= 0) {
    return {
      primaryCandidates: [],
      observationCandidates: [],
      primarySiteIds: new Set<number>(),
      observationSiteIds: new Set<number>(),
      siteStateById: new Map<number, StableFirstSitePoolState>(),
    };
  }

  const resolveModelName = typeof modelName === 'function'
    ? modelName
    : (() => modelName);
  const historicalBySiteId = buildSiteHistoricalHealthMetrics(candidates);
  const leaderBySiteId = new Map<number, RouteChannelCandidate>();
  const siteStateById = new Map<number, StableFirstSitePoolState>();

  for (const candidate of candidates) {
    const siteId = candidate.site.id;
    const currentLeader = leaderBySiteId.get(siteId);
    if (!currentLeader || compareStableFirstCandidateOrder(candidate, currentLeader) < 0) {
      leaderBySiteId.set(siteId, candidate);
    }
  }

  for (const [siteId, leader] of leaderBySiteId.entries()) {
    const healthDetails = getSiteRuntimeHealthDetails(siteId, resolveModelName(leader), nowMs);
    const historical = historicalBySiteId.get(siteId);
    assert(historical);
    const effectiveSuccessRate = resolveStableFirstSuccessRate(healthDetails, historical.successRate);
    const trusted = (
      healthDetails.recentConfidence >= STABLE_FIRST_TRUSTED_RECENT_CONFIDENCE
      || historical.totalCalls >= STABLE_FIRST_TRUSTED_HISTORICAL_CALLS
    );
    siteStateById.set(siteId, {
      siteId,
      leader,
      effectiveSuccessRate,
      trusted,
      observationReason: null,
    });
  }

  const allSiteStates = Array.from(siteStateById.values()).sort((left, right) => {
    const rateDiff = right.effectiveSuccessRate - left.effectiveSuccessRate;
    if (Math.abs(rateDiff) > 1e-9) return rateDiff > 0 ? 1 : -1;
    return compareStableFirstCandidateOrder(left.leader, right.leader);
  });
  const trustedSiteStates = allSiteStates.filter((state) => state.trusted);
  const leaderPool = trustedSiteStates.length > 0 ? trustedSiteStates : allSiteStates;

  const primarySiteIds = new Set<number>();
  const observationSiteIds = new Set<number>();
  const bestRate = leaderPool[0].effectiveSuccessRate;
  const thresholdRate = bestRate > 0
    ? (bestRate * STABLE_FIRST_PRIMARY_SUCCESS_RATE_RATIO)
    : 0;

  for (const state of allSiteStates) {
    const inPrimary = leaderPool.some((leaderState) => leaderState.siteId === state.siteId)
      && state.effectiveSuccessRate >= thresholdRate;
    if (inPrimary) {
      primarySiteIds.add(state.siteId);
      continue;
    }
    observationSiteIds.add(state.siteId);
    state.observationReason = state.trusted
      ? '观察池：近期成功率暂时落后，仅灰度真实流量会命中'
      : '观察池：近期样本不足，仅灰度真实流量会命中';
  }

  if (primarySiteIds.size <= 0) {
    primarySiteIds.add(allSiteStates[0].siteId);
    observationSiteIds.delete(allSiteStates[0].siteId);
  }

  return {
    primaryCandidates: candidates.filter((candidate) => primarySiteIds.has(candidate.site.id)),
    observationCandidates: candidates.filter((candidate) => observationSiteIds.has(candidate.site.id)),
    primarySiteIds,
    observationSiteIds,
    siteStateById,
  };
}

function shouldUseStableFirstObservationCandidate(
  rotationKey: string,
  observationCandidates: RouteChannelCandidate[],
  nowMs = Date.now(),
  selectionState = liveStableFirstSelectionState,
): boolean {
  if (!rotationKey || observationCandidates.length <= 0) return false;
  const state = selectionState.progress.get(rotationKey) ?? {
    requestCount: 0,
    lastObservationAtMs: null,
  };
  if ((state.requestCount + 1) < STABLE_FIRST_OBSERVATION_REQUEST_INTERVAL) {
    return false;
  }
  return observationCandidates.some((candidate) => {
    const observedAtMs = selectionState.cooldowns.get(`${rotationKey}:${candidate.site.id}`) ?? null;
    return observedAtMs == null || (nowMs - observedAtMs) >= STABLE_FIRST_OBSERVATION_SITE_COOLDOWN_MS;
  });
}

function updateStableFirstObservationProgress(
  rotationKey: string,
  input: {
    usedObservation: boolean;
    selectedSiteId?: number | null;
    nowMs?: number;
  },
  selectionState = liveStableFirstSelectionState,
): void {
  if (!rotationKey) return;
  const nowMs = input.nowMs ?? Date.now();
  const previous = selectionState.progress.get(rotationKey) ?? {
    requestCount: 0,
    lastObservationAtMs: null,
  };
  if (input.usedObservation) {
    rememberStableFirstObservationProgressForKey(rotationKey, {
      requestCount: 0,
      lastObservationAtMs: nowMs,
    }, selectionState);
    if (typeof input.selectedSiteId === 'number' && input.selectedSiteId > 0) {
      rememberStableFirstObservationSiteCooldown(rotationKey, input.selectedSiteId, nowMs, selectionState);
    }
    return;
  }
  rememberStableFirstObservationProgressForKey(rotationKey, {
    requestCount: Math.max(0, previous.requestCount) + 1,
    lastObservationAtMs: previous.lastObservationAtMs,
  }, selectionState);
}

function isExplicitTokenChannel(candidate: RouteChannelCandidate): boolean {
  return typeof candidate.channel.tokenId === 'number' && candidate.channel.tokenId > 0;
}

export class TokenRouter {
  constructor(private readonly stableState = liveStableFirstSelectionState) {}

  async previewRouteDraft(input: Omit<RoutePreviewPayload, 'protocol'>, downstreamPolicy = DEFAULT_DOWNSTREAM_POLICY) {
    await ensureSiteRuntimeHealthStateLoaded();
    const stored: typeof schema.tokenRoutes.$inferSelect | undefined = input.route.id
      ? await db.select().from(schema.tokenRoutes).where(eq(schema.tokenRoutes.id, input.route.id)).get()
      : undefined;
    if (input.route.id && !stored) throw new Error('路由不存在');
    const routing = stored
      ? resolveUpdatedRouteRouting(input.route, stored)
      : await resolveNewRouteRouting(input.route);
    const route: RouteRow = {
      id: stored?.id ?? 0, modelPattern: input.route.modelPattern, displayName: input.route.displayName ?? null,
      displayIcon: stored?.displayIcon ?? null, modelMapping: input.route.modelMapping ?? null,
      routeMode: input.route.routeMode, sourceRouteIds: input.route.sourceRouteIds,
      ...routing, enabled: input.route.enabled, decisionSnapshot: null, decisionRefreshedAt: null, createdAt: null, updatedAt: null,
    };
    if (isTokenRouteRegexPattern(route.modelPattern) && !parseTokenRouteRegexPattern(route.modelPattern).regex) throw new Error('无效或不支持的正则表达式');
    if (!input.route.enabled) return { snapshotAt: new Date().toISOString(), iterations: input.iterations, counts: {}, decision: this.explainSelectionFromMatch(null, input.model), channelIds: {} };
    const sourceRoutes: Array<typeof schema.tokenRoutes.$inferSelect> = input.route.sourceRouteIds.length
      ? await db.select().from(schema.tokenRoutes).where(inArray(schema.tokenRoutes.id, input.route.sourceRouteIds)).all() : [];
    if (route.routeMode === 'explicit_group' && (sourceRoutes.length !== input.route.sourceRouteIds.length || sourceRoutes.some((source) => isExplicitGroupRoute(source) || !isExactTokenRouteModelPattern(source.modelPattern)))) throw new Error('显式群组来源必须是存在的精确路由');
    const sourceIds = route.routeMode === 'explicit_group' ? sourceRoutes.filter((source) => source.enabled).map((source) => source.id) : stored ? [stored.id] : [];
    const storedChannels: ChannelRow[] = sourceIds.length ? await db.select().from(schema.routeChannels).where(inArray(schema.routeChannels.routeId, sourceIds)).all() : [];
    const channelIds: Record<number, number | string> = {};
    const channels: ChannelRow[] = route.routeMode === 'explicit_group' ? storedChannels : input.route.channels.map((draft, index) => {
      const existing = typeof draft.id === 'number' ? storedChannels.find((channel) => channel.id === draft.id) : undefined;
      if (typeof draft.id === 'number' && !existing) throw new Error(`通道 ${draft.id} 不属于当前路由`);
      if (existing && (existing.accountId !== draft.accountId || (existing.oauthRouteUnitId ?? null) !== (draft.oauthRouteUnitId ?? null))) throw new Error('通道身份与已保存配置不一致');
      if (!existing && draft.oauthRouteUnitId) throw new Error('OAuth 路由池由资源工作流创建');
      const id = existing?.id ?? -(index + 1);
      channelIds[id] = draft.id;
      return { id, routeId: stored?.id ?? 0, accountId: draft.accountId, tokenId: draft.tokenId, oauthRouteUnitId: draft.oauthRouteUnitId ?? null,
        sourceModel: draft.sourceModel, priority: draft.priority, sortOrder: draft.sortOrder ?? index, weight: draft.weight, enabled: draft.enabled,
        manualOverride: true, successCount: existing?.successCount ?? 0, failCount: existing?.failCount ?? 0,
        totalLatencyMs: existing?.totalLatencyMs ?? 0, totalCost: existing?.totalCost ?? 0, lastUsedAt: existing?.lastUsedAt ?? null,
        lastSelectedAt: existing?.lastSelectedAt ?? null, lastFailAt: existing?.lastFailAt ?? null,
        consecutiveFailCount: existing?.consecutiveFailCount ?? 0, cooldownLevel: existing?.cooldownLevel ?? 0, cooldownUntil: existing?.cooldownUntil ?? null };
    });
    const accountRows: Array<{ accounts: typeof schema.accounts.$inferSelect; sites: typeof schema.sites.$inferSelect }> = channels.length
      ? await db.select().from(schema.accounts).innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id)).where(inArray(schema.accounts.id, channels.map((channel) => channel.accountId))).all() : [];
    const tokenRows: Array<typeof schema.accountTokens.$inferSelect> = channels.length ? await db.select().from(schema.accountTokens).where(inArray(schema.accountTokens.accountId, channels.map((channel) => channel.accountId))).all() : [];
    const unitIds = channels.flatMap((channel) => channel.oauthRouteUnitId ? [channel.oauthRouteUnitId] : []);
    const [units, members] = await Promise.all([loadOauthRouteUnitSummariesByIds(unitIds), listOauthRouteUnitMembersByUnitIds(unitIds)]);
    const match: RouteMatch = { route, channels: channels.map((channel) => {
      const owner = accountRows.find((row) => row.accounts.id === channel.accountId);
      if (!owner) throw new Error(`账号 ${channel.accountId} 不存在`);
      const token = channel.tokenId ? tokenRows.find((row) => row.id === channel.tokenId && row.accountId === channel.accountId) : tokenRows.find((row) => row.accountId === channel.accountId && row.token === owner.accounts.apiToken);
      if (channel.tokenId && !token) throw new Error('令牌不存在或不属于当前账号');
      const unitId = channel.oauthRouteUnitId ?? 0;
      return { channel: { ...channel }, account: owner.accounts, site: owner.sites, token: token ?? null,
        routeUnit: units.get(unitId) ?? null, routeUnitMembers: (members.get(unitId) ?? []).map((member) => ({ member: member.member, account: member.account, site: member.site, token: null })) };
    }) };
    // This copy owns round-robin timestamps. No dispatch, cache write, quota, health or ledger mutation.
    const simulator = new TokenRouter({ selectedSites: new Map(this.stableState.selectedSites), progress: new Map([...this.stableState.progress].map(([key, value]) => [key, { ...value }])), cooldowns: new Map(this.stableState.cooldowns) });
    const decision = simulator.explainSelectionFromMatch(match, input.model, { downstreamPolicy });
    const counts: Record<string, number> = {};
    const randomState = { value: (input.seed ?? 1) >>> 0 };
    const random = () => { randomState.value = (1664525 * randomState.value + 1013904223) >>> 0; return randomState.value / 4294967296; };
    for (let iteration = 0; iteration < input.iterations; iteration += 1) {
      const current = route.routingStrategy === 'weighted' ? decision : simulator.explainSelectionFromMatch(match, input.model, { downstreamPolicy });
      const pool = current.candidates.filter((candidate) => candidate.probability > 0);
      if (!pool.length) break;
      const total = pool.reduce((sum, candidate) => sum + candidate.probability, 0);
      const threshold = random() * total;
      const cursor = { value: 0 };
      const chosen = route.routingStrategy === 'stable_first' ? pool.find((candidate) => candidate.channelId === current.selectedChannelId) : pool.find((candidate) => { cursor.value += candidate.probability; return cursor.value >= threshold; }) ?? pool[pool.length - 1];
      if (!chosen) break;
      const key = String(channelIds[chosen.channelId] ?? chosen.channelId);
      counts[key] = (counts[key] ?? 0) + 1;
      if (route.routingStrategy === 'stable_first') {
        const nowMs = Date.now(); const rotationKey = simulator.buildStableFirstRotationKey(route.id, input.model);
        const mappedModel = resolveMappedModel(input.model, route.modelMapping);
        const eligible = match.channels.filter((candidate) => current.candidates.some((row) =>
          row.channelId === candidate.channel.id && row.eligible && !row.avoidedByRecentFailure && !row.protocolDisposition,
        ));
        const plan = buildStableFirstPoolPlan(eligible, mappedModel, nowMs);
        const selected = match.channels.find((candidate) => candidate.channel.id === chosen.channelId);
        if (selected) {
          const usedObservation = plan.observationSiteIds.has(selected.site.id);
          rememberStableFirstSiteSelectionForKey(usedObservation ? `${rotationKey}:observe` : rotationKey, selected.site.id, simulator.stableState);
          updateStableFirstObservationProgress(rotationKey, { usedObservation, selectedSiteId: selected.site.id, nowMs }, simulator.stableState);
        }
      }
      if (route.routingStrategy === 'round_robin') {
        const channel = match.channels.find((candidate) => candidate.channel.id === chosen.channelId)?.channel;
        if (channel) channel.lastSelectedAt = new Date(Date.now() + iteration + 1).toISOString();
      }
    }
    return { snapshotAt: new Date().toISOString(), iterations: input.iterations, counts, decision, channelIds };
  }

  /**
   * Find matching route and select a channel for the given model.
   * Returns null if no route/channel available.
   */
  async selectChannel(requestedModel: string, downstreamPolicy: DownstreamRoutingPolicy = DEFAULT_DOWNSTREAM_POLICY): Promise<SelectedChannel | null> {
    if (!isModelAllowedByDownstreamPolicy(requestedModel, downstreamPolicy)) return null;
    await ensureSiteRuntimeHealthStateLoaded();

    const match = await this.findRoute(requestedModel, downstreamPolicy);
    if (!match) return null;
    return await this.selectFromMatch(match, requestedModel, downstreamPolicy);
  }

  async previewSelectedChannel(
    requestedModel: string,
    downstreamPolicy: DownstreamRoutingPolicy = DEFAULT_DOWNSTREAM_POLICY,
  ): Promise<SelectedChannel | null> {
    if (!isModelAllowedByDownstreamPolicy(requestedModel, downstreamPolicy)) return null;
    await ensureSiteRuntimeHealthStateLoaded();

    const match = await this.findRoute(requestedModel, downstreamPolicy);
    if (!match) return null;
    return await this.selectFromMatch(match, requestedModel, downstreamPolicy, [], false);
  }

  /**
   * Select next channel for failover (exclude already-tried channels).
   */
  async selectNextChannel(
    requestedModel: string,
    excludeChannelIds: number[],
    downstreamPolicy: DownstreamRoutingPolicy = DEFAULT_DOWNSTREAM_POLICY,
  ): Promise<SelectedChannel | null> {
    if (!isModelAllowedByDownstreamPolicy(requestedModel, downstreamPolicy)) return null;
    await ensureSiteRuntimeHealthStateLoaded();

    const match = await this.findRoute(requestedModel, downstreamPolicy);
    if (!match) return null;
    return await this.selectFromMatch(match, requestedModel, downstreamPolicy, excludeChannelIds);
  }

  /** 复用已选账号时重新核对成员与凭据，不推进通道或路由单元的选择状态。 */
  async selectPreferredChannel(
    requestedModel: string,
    preferredChannelId: number,
    downstreamPolicy: DownstreamRoutingPolicy = DEFAULT_DOWNSTREAM_POLICY,
    excludeChannelIds: number[] = [],
    options: PreferredChannelOptions = {},
  ): Promise<SelectedChannel | null> {
    if (!isModelAllowedByDownstreamPolicy(requestedModel, downstreamPolicy)) return null;
    const normalizedPreferredChannelId = Math.trunc(preferredChannelId);
    if (normalizedPreferredChannelId <= 0) return null;
    await ensureSiteRuntimeHealthStateLoaded();

    const match = await this.findRoute(requestedModel, downstreamPolicy, options.pinnedAccountId !== undefined);
    if (!match) return null;
    return await this.selectPreferredFromMatch(
      match,
      requestedModel,
      normalizedPreferredChannelId,
      downstreamPolicy,
      excludeChannelIds,
      options,
    );
  }

  private async loadModelMatches(models: string[], downstreamPolicy: DownstreamRoutingPolicy) {
    const enabled = await loadEnabledRoutes();
    const routes = new Map<number, RouteRow>();
    const matched = new Map<string, RouteRow | undefined>();
    for (const model of new Set(models)) {
      const route = matchEnabledRoute(enabled, model, downstreamPolicy);
      if (route) routes.set(route.id, route);
      matched.set(model, route);
    }
    const matches = await loadRouteMatches([...routes.values()], enabled);
    return Array.from(matched, ([model, route]) => ({ model, match: route && matches.get(route.id) }));
  }

  /** 先按平台分组，再在组内走原选路逻辑，查找列表来源时不提前推进其他通道的轮询或权重。 */
  async selectModelListSource(
    models: string[],
    downstreamPolicy: DownstreamRoutingPolicy,
    excludeChannelIds: number[],
    preferPlatform: (platform: string) => boolean,
  ): Promise<{ model: string; selected: SelectedChannel } | null> {
    await ensureSiteRuntimeHealthStateLoaded();
    const matches = await this.loadModelMatches(models, downstreamPolicy);
    for (const preferred of [true, false]) {
      for (const { model, match } of matches) {
        if (!match) continue;
        const channels = match.channels.filter(({ site }) => preferPlatform(site.platform) === preferred);
        if (!channels.length) continue;
        const selected = await this.selectFromMatch({ ...match, channels }, model, downstreamPolicy, excludeChannelIds);
        if (selected) return { model, selected };
      }
    }
    return null;
  }

  /** 仅为管理端批量读取快照，不探测上游、不触发选路或写入健康状态。 */
  async countModelProtocolChannels(
    models: string[],
    downstreamPolicy: DownstreamRoutingPolicy = DEFAULT_DOWNSTREAM_POLICY,
  ): Promise<Record<string, ModelProtocolCounts>> {
    const matches = await this.loadModelMatches(models, downstreamPolicy);
    const nowIso = new Date().toISOString();
    return Object.fromEntries(matches.map(({ model, match }) => [
      model, this.countProtocolChannelsForMatch(match, model, downstreamPolicy, nowIso),
    ]));
  }

  private countProtocolChannelsForMatch(
    match: RouteMatch | undefined,
    requestedModel: string,
    downstreamPolicy: DownstreamRoutingPolicy,
    nowIso: string,
  ): ModelProtocolCounts {
    const counts = Object.fromEntries(conversationProtocols.map((protocol) =>
      [protocol, { supported: 0, unknown: 0, unsupported: 0 }])) as ModelProtocolCounts;
    if (!match) return counts;
    const mapped = resolveMappedModel(requestedModel, match.route.modelMapping);
    const bypassSourceModelCheck = isRouteDisplayNameMatch(requestedModel, match.route.displayName);
    const seen = new Set<number>();
    for (const candidate of match.channels) {
      if (seen.has(candidate.channel.id)) continue;
      const actualModel = resolveActualModelForSelectedChannel(requestedModel, match.route, mapped, candidate.channel.sourceModel);
      const options = { requestedModel, actualModel, bypassSourceModelCheck, downstreamPolicy, nowIso };
      if (this.getCandidateEligibilityReasons(candidate, options).length) continue;
      seen.add(candidate.channel.id);
      const members = isOauthRouteUnitCandidate(candidate) ? this.getEligibleRouteUnitMembers(candidate, options) : [candidate];
      const evidence = members.map((member) => protocolEvidence(member, actualModel));
      for (const protocol of conversationProtocols) {
        // OAuth 池始终按一个外层通道计数。
        const { support } = evaluateProtocolSupport(evidence, protocol, downstreamPolicy.protocolRouting);
        counts[protocol][support] += 1;
      }
    }
    return counts;
  }

  async explainSelection(
    requestedModel: string,
    excludeChannelIds: number[] = [],
    downstreamPolicy: DownstreamRoutingPolicy = DEFAULT_DOWNSTREAM_POLICY,
  ): Promise<RouteDecisionExplanation> {
    await ensureSiteRuntimeHealthStateLoaded();
    const match = await this.findRoute(requestedModel, downstreamPolicy);
    return this.explainSelectionFromMatch(match, requestedModel, { excludeChannelIds, downstreamPolicy });
  }

  async explainSelectionForRoute(
    routeId: number,
    requestedModel: string,
    excludeChannelIds: number[] = [],
    downstreamPolicy: DownstreamRoutingPolicy = DEFAULT_DOWNSTREAM_POLICY,
  ): Promise<RouteDecisionExplanation> {
    await ensureSiteRuntimeHealthStateLoaded();
    const match = await this.findRouteById(routeId, downstreamPolicy);
    return this.explainSelectionFromMatch(match, requestedModel, { excludeChannelIds, downstreamPolicy });
  }

  async explainSelectionRouteWide(routeId: number, downstreamPolicy: DownstreamRoutingPolicy = DEFAULT_DOWNSTREAM_POLICY): Promise<RouteDecisionExplanation> {
    await ensureSiteRuntimeHealthStateLoaded();
    const match = await this.findRouteById(routeId, downstreamPolicy);
    const fallbackRequestedModel = match?.route.modelPattern || `route:${routeId}`;
    return this.explainSelectionFromMatch(match, fallbackRequestedModel, {
      bypassSourceModelCheck: true,
      useChannelSourceModelForCost: true,
      downstreamPolicy,
    });
  }

  async explainSelectionRouteWideBatch(routeIds: number[], downstreamPolicy: DownstreamRoutingPolicy = DEFAULT_DOWNSTREAM_POLICY): Promise<Record<string, RouteDecisionExplanation>> {
    await ensureSiteRuntimeHealthStateLoaded();
    const enabledRoutes = await loadEnabledRoutes();
    const ids = new Set(routeIds);
    const routes = enabledRoutes.filter((route) => ids.has(route.id) && (!downstreamPolicy.allowedRouteIds.length || downstreamPolicy.allowedRouteIds.includes(route.id)));
    const matches = await loadRouteMatches(routes, enabledRoutes);
    return Object.fromEntries(routeIds.map((routeId) => {
      const match = matches.get(routeId) ?? null;
      return [String(routeId), this.explainSelectionFromMatch(match, match?.route.modelPattern || `route:${routeId}`, {
        bypassSourceModelCheck: true, useChannelSourceModelForCost: true, downstreamPolicy,
      })];
    }));
  }

  async refreshPricingReferenceCosts(
    requestedModel: string,
    options: PricingReferenceRefreshOptions = {},
  ): Promise<void> {
    const downstreamPolicy = options.downstreamPolicy ?? DEFAULT_DOWNSTREAM_POLICY;
    const match = await this.findRoute(requestedModel, downstreamPolicy);
    await this.refreshPricingReferenceCostsForMatch(match, requestedModel, options);
  }

  async refreshPricingReferenceCostsForRoute(
    routeId: number,
    requestedModel: string,
    options: PricingReferenceRefreshOptions = {},
  ): Promise<void> {
    const downstreamPolicy = options.downstreamPolicy ?? DEFAULT_DOWNSTREAM_POLICY;
    const match = await this.findRouteById(routeId, downstreamPolicy);
    await this.refreshPricingReferenceCostsForMatch(match, requestedModel, options);
  }

  async refreshRouteWidePricingReferenceCosts(
    routeId: number,
    options: Omit<PricingReferenceRefreshOptions, 'useChannelSourceModelForCost'> = {},
  ): Promise<void> {
    const downstreamPolicy = options.downstreamPolicy ?? DEFAULT_DOWNSTREAM_POLICY;
    const match = await this.findRouteById(routeId, downstreamPolicy);
    const requestedModel = match?.route.modelPattern || `route:${routeId}`;
    await this.refreshPricingReferenceCostsForMatch(match, requestedModel, {
      ...options,
      useChannelSourceModelForCost: true,
    });
  }

  private explainSelectionFromMatch(match: RouteMatch | null, requestedModel: string, options: ExplainSelectionOptions = {}): RouteDecisionExplanation {
    const decision = this.explainSelectionDetails(match, requestedModel, options);
    if (!match) return decision;
    return { ...decision, preset: parseRouteRoutingConfig(match.route.routingConfig)?.preset ?? (match.route.routingStrategy === 'stable_first' ? 'stable' : 'balanced'), effectiveWeights: resolveEffectiveRoutingWeights(match.route.routingConfig) };
  }

  private explainSelectionDetails(
    match: RouteMatch | null,
    requestedModel: string,
    options: ExplainSelectionOptions = {},
  ): RouteDecisionExplanation {
    const excludeChannelIds = options.excludeChannelIds ?? [];
    const downstreamPolicy = options.downstreamPolicy ?? DEFAULT_DOWNSTREAM_POLICY;

    if (!isModelAllowedByDownstreamPolicy(requestedModel, downstreamPolicy)) {
      return {
        requestedModel, actualModel: requestedModel, matched: false,
        summary: ['下游密钥不允许此模型'], candidates: [],
      };
    }

    if (!match) {
      return {
        requestedModel,
        actualModel: requestedModel,
        matched: false,
        summary: ['未匹配到启用的路由'],
        candidates: [],
      };
    }

    const requestedByDisplayName = isRouteDisplayNameMatch(requestedModel, match.route.displayName);
    const bypassSourceModelCheck = (options.bypassSourceModelCheck ?? false) || requestedByDisplayName;
    const useChannelSourceModelForCost = (options.useChannelSourceModelForCost ?? false) || requestedByDisplayName;
    const mappedModel = resolveMappedModel(requestedModel, match.route.modelMapping);
    const routeStrategy = resolveRouteStrategy(match.route);
    const runtimeModelResolver = requestedByDisplayName
      ? ((candidate: RouteChannelCandidate) => normalizeChannelSourceModel(candidate.channel.sourceModel) || mappedModel)
      : mappedModel;

    const nowIso = new Date().toISOString();
    const nowMs = Date.now();
    const summary: string[] = [
      `命中路由：${match.route.modelPattern}`,
      routeStrategy === 'round_robin'
        ? '路由策略：轮询'
        : (routeStrategy === 'stable_first' ? '路由策略：稳定优先' : '路由策略：按权重随机'),
    ];
    if (requestedByDisplayName) {
      summary.push(`按显示名命中：${normalizeRouteDisplayName(match.route.displayName)}`);
      summary.push('显示名仅用于聚合展示，实际转发模型按选中通道来源模型决定');
    }
    const eligibleRows: RouteChannelCandidate[] = [];
    const candidates: RouteDecisionCandidate[] = [];
    const candidateMap = new Map<number, RouteDecisionCandidate>();
    function getDecisionCandidate(channelId: number) {
      const candidate = candidateMap.get(channelId);
      assert(candidate);
      return candidate;
    }
    const getSelectedDecision = (selected: RouteChannelCandidate) => {
      const decision = getDecisionCandidate(selected.channel.id);
      if (selected.protocolSupport && isOauthRouteUnitCandidate(selected)) {
        const member = this.selectRouteUnitMember(selected, requestedModel, downstreamPolicy, nowIso, nowMs, excludeChannelIds);
        if (member) {
          decision.accountId = member.account.id;
          decision.username = member.account.username || `account-${member.account.id}`;
          decision.siteName = member.site.name || 'unknown';
        }
      }
      return decision;
    };

    for (const row of match.channels) {
      const reasonParts = this.getCandidateEligibilityReasons(row, {
        requestedModel,
        actualModel: resolveActualModelForSelectedChannel(requestedModel, match.route, mappedModel, row.channel.sourceModel),
        bypassSourceModelCheck,
        excludeChannelIds,
        nowIso,
        downstreamPolicy,
      });

      const recentlyFailed = routeStrategy !== 'round_robin'
        ? isChannelRecentlyFailed(row.channel, nowMs)
        : false;
      const eligible = reasonParts.length === 0;
      const candidate: RouteDecisionCandidate = {
        channelId: row.channel.id,
        accountId: row.account.id,
        username: row.account.username || `account-${row.account.id}`,
        siteName: row.site.name || 'unknown',
        tokenName: row.token?.name || 'default',
        sourceModel: resolveActualModelForSelectedChannel(
          requestedModel,
          match.route,
          mappedModel,
          row.channel.sourceModel,
        ),
        priority: row.channel.priority ?? 0,
        weight: row.channel.weight ?? 10,
        eligible,
        recentlyFailed,
        avoidedByRecentFailure: false,
        probability: 0,
        reason: eligible ? '可用' : reasonParts.join('、'),
      };
      candidates.push(candidate);
      candidateMap.set(candidate.channelId, candidate);

      if (eligible) {
        eligibleRows.push(row);
      }
    }

    const available = this.selectProtocolTier(eligibleRows, match, mappedModel, {
      requestedModel, bypassSourceModelCheck, excludeChannelIds, nowIso, downstreamPolicy,
      runtimeHealth: { model: runtimeModelResolver, nowMs },
    }, { candidateMap, summary });
    if (available.length === 0) {
      summary.push(downstreamPolicy.protocolRouting?.mode === 'strict'
        ? `没有已确认支持 ${downstreamPolicy.protocolRouting.protocol} 协议的可用通道`
        : '没有可用通道（全部被禁用、站点不可用、冷却或令牌不可用）');
      return {
        requestedModel,
        actualModel: mappedModel,
        matched: true,
        routeId: match.route.id,
        modelPattern: match.route.modelPattern,
        summary,
        candidates,
      };
    }

    if (routeStrategy === 'round_robin') {
      const rawOrdered = this.getRoundRobinCandidates(available);
      const breakerFiltered = filterSiteRuntimeBrokenCandidatesByModel(rawOrdered, runtimeModelResolver, nowMs);
      if (breakerFiltered.avoided.length > 0) {
        for (const item of breakerFiltered.avoided) {
          const target = getDecisionCandidate(item.candidate.channel.id);
          target.reason = item.reason;
        }
        summary.push(runtimeBreakerSummary(breakerFiltered.avoided));
      }
      const ordered = breakerFiltered.candidates;
      let selected: RouteChannelCandidate | null = null;

      for (let index = 0; index < ordered.length; index += 1) {
        const target = getDecisionCandidate(ordered[index].channel.id);
        target.probability = index === 0 ? 100 : 0;
        target.reason = index === 0
          ? `轮询命中（全局第 1 / ${ordered.length} 位，忽略优先级）`
          : `轮询排队中（全局第 ${index + 1} / ${ordered.length} 位，忽略优先级）`;
        if (index === 0) {
          selected = ordered[index];
        }
      }

      if (!selected) {
        summary.push('本次未选出通道');
        return {
          requestedModel,
          actualModel: mappedModel,
          matched: true,
          routeId: match.route.id,
          modelPattern: match.route.modelPattern,
          summary,
          candidates,
        };
      }

      const selectedChannel = getSelectedDecision(selected);
      const selectedLabel = `${selectedChannel.username} @ ${selectedChannel.siteName} / ${selectedChannel.tokenName}`;
      const actualModel = resolveActualModelForSelectedChannel(
        requestedModel,
        match.route,
        mappedModel,
        selected.channel.sourceModel,
      );
      summary.push(`全局轮询：可用 ${ordered.length}，忽略优先级`);
      summary.push(`最终选择：${selectedLabel}`);
      if (actualModel !== mappedModel) {
        summary.push(`实际转发模型：${actualModel}`);
      }

      return {
        requestedModel,
        actualModel,
        matched: true,
        routeId: match.route.id,
        modelPattern: match.route.modelPattern,
        selectedChannelId: selected.channel.id,
        selectedAccountId: selectedChannel.accountId,
        selectedLabel,
        summary,
        candidates,
      };
    }

    if (routeStrategy === 'stable_first') {
      const breakerFiltered = filterSiteRuntimeBrokenCandidatesByModel(available, runtimeModelResolver, nowMs);
      if (breakerFiltered.avoided.length > 0) {
        for (const item of breakerFiltered.avoided) {
          const target = getDecisionCandidate(item.candidate.channel.id);
          target.reason = item.reason;
        }
      }

      const filteredCandidates = filterRecentlyFailedCandidates(breakerFiltered.candidates, nowMs);
      const avoided = breakerFiltered.candidates.filter((row) => !filteredCandidates.some((item) => item.channel.id === row.channel.id));
      if (avoided.length > 0) {
        for (const row of avoided) {
          const target = getDecisionCandidate(row.channel.id);
          target.avoidedByRecentFailure = true;
          target.reason = `最近失败，优先避让（${resolveFailureBackoffSec(row.channel.failCount)} 秒窗口）`;
        }
      }

      const rotationKey = this.buildStableFirstRotationKey(match.route.id, requestedModel);
      const poolPlan = buildStableFirstPoolPlan(
        filteredCandidates,
        useChannelSourceModelForCost ? runtimeModelResolver : mappedModel,
        nowMs,
      );
      const observationDueNow = poolPlan.observationCandidates.length > 0
        && shouldUseStableFirstObservationCandidate(rotationKey, poolPlan.observationCandidates, nowMs, this.stableState);
      const useObservationNow = poolPlan.observationCandidates.length > 0
        && (poolPlan.primaryCandidates.length <= 0 || observationDueNow);
      const observationProgressState = this.stableState.progress.get(rotationKey) ?? {
        requestCount: 0,
        lastObservationAtMs: null,
      };
      const remainingPrimaryRequestsBeforeObservation = poolPlan.primaryCandidates.length > 0
        ? Math.max(0, STABLE_FIRST_OBSERVATION_REQUEST_INTERVAL - (observationProgressState.requestCount + 1))
        : 0;
      const observationBlockedByCooldown = poolPlan.primaryCandidates.length > 0
        && poolPlan.observationCandidates.length > 0
        && remainingPrimaryRequestsBeforeObservation === 0
        && !observationDueNow;
      const primaryWeighted = this.calculateWeightedSelection(
        poolPlan.primaryCandidates,
        useChannelSourceModelForCost ? runtimeModelResolver : mappedModel,
        downstreamPolicy,
        nowMs,
        'stable_first',
        rotationKey,
      );
      const observationWeighted = poolPlan.observationCandidates.length > 0
        ? this.calculateWeightedSelection(
          poolPlan.observationCandidates,
          useChannelSourceModelForCost ? runtimeModelResolver : mappedModel,
          downstreamPolicy,
          nowMs,
          'stable_first',
          `${rotationKey}:observe`,
        )
        : {
          selected: null,
          details: [],
          stableSiteCount: 0,
        };

      for (const detail of primaryWeighted.details) {
        const target = getDecisionCandidate(detail.candidate.channel.id);
        target.probability = Number((detail.probability * (useObservationNow ? 0 : 100)).toFixed(2));
        if (target.eligible && !target.avoidedByRecentFailure) {
          target.reason = useObservationNow
            ? `主池：本次让位给观察池灰度请求；${detail.reason}`
            : `主池：${detail.reason}`;
        }
      }
      for (const detail of observationWeighted.details) {
        const target = getDecisionCandidate(detail.candidate.channel.id);
        target.probability = Number((detail.probability * (useObservationNow ? 100 : 0)).toFixed(2));
        if (target.eligible && !target.avoidedByRecentFailure) {
          const siteState = poolPlan.siteStateById.get(detail.candidate.site.id);
          assert(siteState);
          const observationWindowPrefix = useObservationNow
            ? (poolPlan.primaryCandidates.length > 0
              ? '本次命中灰度真实请求'
              : '当前主池为空，改由观察池承接')
            : (observationBlockedByCooldown
              ? '当前已到灰度窗口，但观察站点仍在冷却'
              : `当前还需 ${remainingPrimaryRequestsBeforeObservation} 次主池请求`);
          target.reason = poolPlan.observationSiteIds.has(detail.candidate.site.id)
            ? `${siteState.observationReason || '观察池'}；${observationWindowPrefix}；${detail.reason}`
            : `观察池：${observationWindowPrefix}；${detail.reason}`;
        }
      }

      const weighted = useObservationNow
        ? observationWeighted
        : (primaryWeighted.selected ? primaryWeighted : observationWeighted);
      if (!weighted.selected) {
        summary.push('本次未选出通道');
        return {
          requestedModel,
          actualModel: mappedModel,
          matched: true,
          routeId: match.route.id,
          modelPattern: match.route.modelPattern,
          summary,
          candidates,
        };
      }

      const summaryParts = [`稳定优先：可用 ${available.length}`];
      if (poolPlan.primarySiteIds.size > 0) {
        summaryParts.push(`主池站点 ${poolPlan.primarySiteIds.size}`);
      }
      if (poolPlan.observationSiteIds.size > 0) {
        summaryParts.push(`观察池站点 ${poolPlan.observationSiteIds.size}`);
      }
      summaryParts.push('按近期成功率分层后按配置顺序轮询站点');
      if (poolPlan.observationSiteIds.size > 0) {
        if (useObservationNow) {
          summaryParts.push('本次命中观察池灰度流量');
        } else if (observationBlockedByCooldown) {
          summaryParts.push('观察池已到灰度窗口，但候选站点仍在观察冷却');
        } else if (poolPlan.primaryCandidates.length <= 0) {
          summaryParts.push('当前主池为空，由观察池承接流量');
        } else {
          summaryParts.push(`观察池仅消耗少量真实请求灰度流量（当前还需 ${remainingPrimaryRequestsBeforeObservation} 次主池请求）`);
        }
      }
      if (breakerFiltered.avoided.length > 0) {
        summaryParts.push(runtimeBreakerSummary(breakerFiltered.avoided));
      }
      if (avoided.length > 0) {
        summaryParts.push(`最近失败避让 ${avoided.length}`);
      }
      summary.push(summaryParts.join('，'));

      const selectedChannel = getSelectedDecision(weighted.selected);
      const selectedLabel = `${selectedChannel.username} @ ${selectedChannel.siteName} / ${selectedChannel.tokenName}`;
      const actualModel = resolveActualModelForSelectedChannel(
        requestedModel,
        match.route,
        mappedModel,
        weighted.selected.channel.sourceModel,
      );
      summary.push(`最终选择：${selectedLabel}（P${weighted.selected.channel.priority ?? 0}）`);
      if (actualModel !== mappedModel) {
        summary.push(`实际转发模型：${actualModel}`);
      }

      return {
        requestedModel,
        actualModel,
        matched: true,
        routeId: match.route.id,
        modelPattern: match.route.modelPattern,
        selectedChannelId: weighted.selected.channel.id,
        selectedAccountId: selectedChannel.accountId,
        selectedLabel,
        summary,
        candidates,
      };
    }

    const availableByPriority = new Map<number, RouteChannelCandidate[]>();
    for (const row of available) {
      const priority = row.channel.priority ?? 0;
      const layer = availableByPriority.get(priority);
      if (layer) layer.push(row);
      else availableByPriority.set(priority, [row]);
    }

    const sortedLayers = [...availableByPriority].sort(([a], [b]) => a - b);
    let selected: RouteChannelCandidate | null = null;
    let selectedPriority = 0;

    for (const [priority, rawLayer] of sortedLayers) {

      const breakerFiltered = filterSiteRuntimeBrokenCandidatesByModel(rawLayer, runtimeModelResolver, nowMs);
      if (breakerFiltered.avoided.length > 0) {
        for (const item of breakerFiltered.avoided) {
          const target = getDecisionCandidate(item.candidate.channel.id);
          target.reason = item.reason;
        }
      }

      const filteredLayer = filterRecentlyFailedCandidates(breakerFiltered.candidates, nowMs);
      const avoided = breakerFiltered.candidates.filter((row) => !filteredLayer.some((item) => item.channel.id === row.channel.id));
      if (avoided.length > 0) {
        for (const row of avoided) {
          const target = getDecisionCandidate(row.channel.id);
          target.avoidedByRecentFailure = true;
          target.reason = `最近失败，优先避让（${resolveFailureBackoffSec(row.channel.failCount)} 秒窗口）`;
        }
      }

      const weighted = this.calculateWeightedSelection(
        filteredLayer,
        useChannelSourceModelForCost ? runtimeModelResolver : mappedModel,
        downstreamPolicy,
        nowMs,
        'weighted',
        undefined,
        match.route.routingConfig,
      );
      for (const detail of weighted.details) {
        const target = getDecisionCandidate(detail.candidate.channel.id);
        target.probability = Number((detail.probability * 100).toFixed(2));
        if (target.eligible && !target.avoidedByRecentFailure) {
          target.reason = detail.reason;
        }
      }

      if (!weighted.selected) continue;
      selected = weighted.selected;
      selectedPriority = priority;
      const layerSummaryParts = [`优先级 P${priority}：可用 ${rawLayer.length}`];
      if (breakerFiltered.avoided.length > 0) {
        layerSummaryParts.push(runtimeBreakerSummary(breakerFiltered.avoided));
      }
      if (avoided.length > 0) {
        layerSummaryParts.push(`最近失败避让 ${avoided.length}`);
      }
      summary.push(layerSummaryParts.join('，'));
      break;
    }

    if (!selected) {
      summary.push('本次未选出通道');
      return {
        requestedModel,
        actualModel: mappedModel,
        matched: true,
        routeId: match.route.id,
        modelPattern: match.route.modelPattern,
        summary,
        candidates,
      };
    }

    const selectedChannel = getSelectedDecision(selected);
    const selectedLabel = `${selectedChannel.username} @ ${selectedChannel.siteName} / ${selectedChannel.tokenName}`;
    const actualModel = resolveActualModelForSelectedChannel(
      requestedModel,
      match.route,
      mappedModel,
      selected.channel.sourceModel,
    );
    summary.push(`最终选择：${selectedLabel}（P${selectedPriority}）`);
    if (actualModel !== mappedModel) {
      summary.push(`实际转发模型：${actualModel}`);
    }

    return {
      requestedModel,
      actualModel,
      matched: true,
      routeId: match.route.id,
      modelPattern: match.route.modelPattern,
      selectedChannelId: selected.channel.id,
      selectedAccountId: selectedChannel.accountId,
      selectedLabel,
      summary,
      candidates,
    };
  }

  private async refreshPricingReferenceCostsForMatch(
    match: RouteMatch | null,
    requestedModel: string,
    options: PricingReferenceRefreshOptions = {},
  ): Promise<void> {
    if (!match) return;

    const requestedByDisplayName = isRouteDisplayNameMatch(requestedModel, match.route.displayName);
    const useChannelSourceModelForCost = (options.useChannelSourceModelForCost ?? false) || requestedByDisplayName;
    const mappedModel = resolveMappedModel(requestedModel, match.route.modelMapping);
    const refreshedKeys = options.refreshedKeys ?? new Set<string>();

    await Promise.allSettled(match.channels.map(async (candidate) => {
      const modelName = useChannelSourceModelForCost
        ? (normalizeChannelSourceModel(candidate.channel.sourceModel) || mappedModel)
        : mappedModel;
      if (!modelName) return;

      let { site, account } = candidate;
      let tokenValue: string | undefined;
      if (getAdapter(site.platform)?.getModelPricing) {
        if (isOauthRouteUnitCandidate(candidate)) {
          const now = Date.now();
          const member = this.selectRouteUnitMember(candidate, requestedModel,
            options.downstreamPolicy ?? DEFAULT_DOWNSTREAM_POLICY, new Date(now).toISOString(), now);
          if (!member) return;
          ({ site, account } = member);
          tokenValue = this.resolveRouteUnitMemberTokenValue(member) ?? undefined;
        } else {
          tokenValue = this.resolveChannelTokenValue(candidate, modelName) ?? undefined;
        }
        if (!tokenValue) return;
      }

      const input = { site, account, tokenValue, modelName };
      const refreshKey = getModelPricingCacheKey(input);
      if (refreshedKeys.has(refreshKey)) return;
      // 通用目录每批按连接身份只查一次。按 Key 取价失败时，允许其他通道补查。
      if (!tokenValue) refreshedKeys.add(refreshKey);
      const catalog = await refreshModelPricingCatalog(input);
      if (catalog) refreshedKeys.add(refreshKey);
    }));
  }

  /**
   * Record success for a channel.
   */
  async recordSuccess(
    channelId: number,
    latencyMs: number,
    cost: number,
    modelName?: string | null,
    actualAccountId?: number,
    sourceSnapshot?: ProxySourceSnapshot,
  ) {
    if (getCurrentRequestLifecycle()?.signal.aborted) return;
    await this.withOutcomeIdentity(channelId, actualAccountId, sourceSnapshot, (database, accountId) =>
      this.recordSuccessInDatabase(database, channelId, latencyMs, cost, modelName, accountId));
  }

  private async withOutcomeIdentity(
    channelId: number,
    actualAccountId: number | undefined,
    source: ProxySourceSnapshot | undefined,
    operation: (database: typeof db, accountId?: number) => Promise<(() => void) | undefined>,
  ) {
    await ensureSiteRuntimeHealthStateLoaded();
    if (!source) {
      const afterWrite = await operation(db, actualAccountId);
      afterWrite?.();
      return;
    }
    const afterCommit = await db.transaction(async (database: typeof db) => {
      const channel = await readOutcomeBinding<ChannelRow>(database.select().from(schema.routeChannels)
        .where(eq(schema.routeChannels.id, channelId)));
      if (!channel || (channel.tokenId !== null && channel.tokenId !== source.tokenId)) return;
      const accountId = actualAccountId ?? source.accountId ?? channel.accountId;
      if (source.accountId !== undefined && source.accountId !== accountId) return;
      if (!channel.oauthRouteUnitId && channel.accountId !== accountId) return;

      // 只锁定派发时的身份，不因一条代理请求改写管理面的 updatedAt / CAS 基线。
      const account = await readOutcomeBinding(database.select({ id: schema.accounts.id }).from(schema.accounts)
        .where(and(eq(schema.accounts.id, accountId), eq(schema.accounts.siteId, source.siteId),
          eq(schema.accounts.identityRevision, source.accountIdentityRevision))));
      if (!account) return;
      if (channel.oauthRouteUnitId) {
        const member = await readOutcomeBinding(database.select({ id: schema.oauthRouteUnitMembers.id })
          .from(schema.oauthRouteUnitMembers).where(and(eq(schema.oauthRouteUnitMembers.unitId, channel.oauthRouteUnitId),
            eq(schema.oauthRouteUnitMembers.accountId, accountId))));
        if (!member) return;
      }
      if (source.tokenId !== null) {
        const token = await readOutcomeBinding(database.select({ id: schema.accountTokens.id }).from(schema.accountTokens)
          .where(and(eq(schema.accountTokens.id, source.tokenId), eq(schema.accountTokens.revision, source.tokenRevision ?? 1),
            eq(schema.accountTokens.accountId, accountId), eq(schema.accountTokens.accountIdentityRevision, source.accountIdentityRevision),
            eq(schema.accountTokens.identityStatus, 'active'))));
        if (!token) return;
      }
      if (getCurrentRequestLifecycle()?.signal.aborted) return;
      return operation(database, accountId);
    });
    afterCommit?.();
  }

  private async recordSuccessInDatabase(database: typeof db, channelId: number, latencyMs: number, cost: number, modelName?: string | null, actualAccountId?: number) {
    const row = await database.select()
      .from(schema.routeChannels)
      .innerJoin(schema.accounts, eq(schema.routeChannels.accountId, schema.accounts.id))
      .where(eq(schema.routeChannels.id, channelId))
      .get();
    if (!row) return;
    const ch = row.route_channels;
    const account = row.accounts;
    const nowIso = new Date().toISOString();
    const nextSuccessCount = (ch.successCount ?? 0) + 1;
    const nextTotalLatencyMs = (ch.totalLatencyMs ?? 0) + latencyMs;
    const nextTotalCost = (ch.totalCost ?? 0) + cost;
    let healthSiteId = account.siteId;
    if (typeof ch.oauthRouteUnitId === 'number' && ch.oauthRouteUnitId > 0) {
      const targetAccountId = Number.isFinite(actualAccountId) && (actualAccountId ?? 0) > 0
        ? Math.trunc(actualAccountId!)
        : account.id;
      const memberRow = await database.select({
        member: schema.oauthRouteUnitMembers,
        account: schema.accounts,
      }).from(schema.oauthRouteUnitMembers)
        .innerJoin(schema.accounts, eq(schema.oauthRouteUnitMembers.accountId, schema.accounts.id))
        .where(and(
          eq(schema.oauthRouteUnitMembers.unitId, ch.oauthRouteUnitId),
          eq(schema.oauthRouteUnitMembers.accountId, targetAccountId),
        ))
        .get();

      if (memberRow) {
        const memberSuccessCount = (memberRow.member.successCount ?? 0) + 1;
        const memberTotalLatencyMs = (memberRow.member.totalLatencyMs ?? 0) + latencyMs;
        const memberTotalCost = (memberRow.member.totalCost ?? 0) + cost;
        await database.update(schema.oauthRouteUnitMembers).set({
          successCount: memberSuccessCount,
          totalLatencyMs: memberTotalLatencyMs,
          totalCost: memberTotalCost,
          lastUsedAt: nowIso,
          cooldownUntil: null,
          lastFailAt: null,
          consecutiveFailCount: 0,
          cooldownLevel: 0,
          updatedAt: nowIso,
        }).where(eq(schema.oauthRouteUnitMembers.id, memberRow.member.id)).run();
        healthSiteId = memberRow.account.siteId;
      }
    }

    await database.update(schema.routeChannels).set({
      successCount: nextSuccessCount,
      totalLatencyMs: nextTotalLatencyMs,
      totalCost: nextTotalCost,
      lastUsedAt: nowIso,
      cooldownUntil: null,
      lastFailAt: null,
      consecutiveFailCount: 0,
      cooldownLevel: 0,
    }).where(eq(schema.routeChannels.id, channelId)).run();

    return () => {
      recordSiteRuntimeSuccess(healthSiteId, latencyMs, modelName);
      if (ch.oauthRouteUnitId) invalidateRouteScopedCache(ch.routeId);
      patchCachedChannel(channelId, (channel) => {
        channel.successCount = nextSuccessCount;
        channel.totalLatencyMs = nextTotalLatencyMs;
        channel.totalCost = nextTotalCost;
        channel.lastUsedAt = nowIso;
        channel.cooldownUntil = null;
        channel.lastFailAt = null;
        channel.consecutiveFailCount = 0;
        channel.cooldownLevel = 0;
      });
    };
  }

  async recordProbeSuccess(
    channelId: number,
    latencyMs: number,
    modelName?: string | null,
    actualAccountId?: number,
  ) {
    await ensureSiteRuntimeHealthStateLoaded();
    const row = await db.select()
      .from(schema.routeChannels)
      .innerJoin(schema.accounts, eq(schema.routeChannels.accountId, schema.accounts.id))
      .where(eq(schema.routeChannels.id, channelId))
      .get();
    if (!row) return;

    const ch = row.route_channels;
    const account = row.accounts;
    if (typeof ch.oauthRouteUnitId === 'number' && ch.oauthRouteUnitId > 0) {
      const targetAccountId = Number.isFinite(actualAccountId) && (actualAccountId ?? 0) > 0
        ? Math.trunc(actualAccountId!)
        : account.id;
      const nowIso = new Date().toISOString();
      const memberRow = await db.select({
        member: schema.oauthRouteUnitMembers,
        account: schema.accounts,
      }).from(schema.oauthRouteUnitMembers)
        .innerJoin(schema.accounts, eq(schema.oauthRouteUnitMembers.accountId, schema.accounts.id))
        .where(and(
          eq(schema.oauthRouteUnitMembers.unitId, ch.oauthRouteUnitId),
          eq(schema.oauthRouteUnitMembers.accountId, targetAccountId),
        ))
        .get();

      if (memberRow) {
        await db.update(schema.oauthRouteUnitMembers).set({
          cooldownUntil: null,
          lastFailAt: null,
          consecutiveFailCount: 0,
          cooldownLevel: 0,
          updatedAt: nowIso,
        }).where(eq(schema.oauthRouteUnitMembers.id, memberRow.member.id)).run();
        recordSiteRuntimeSuccess(memberRow.account.siteId, latencyMs, modelName);
      } else {
        recordSiteRuntimeSuccess(account.siteId, latencyMs, modelName);
      }

      await db.update(schema.routeChannels).set({
        cooldownUntil: null,
        lastFailAt: null,
        consecutiveFailCount: 0,
        cooldownLevel: 0,
      }).where(eq(schema.routeChannels.id, channelId)).run();
      patchCachedChannel(channelId, (channel) => {
        channel.cooldownUntil = null;
        channel.lastFailAt = null;
        channel.consecutiveFailCount = 0;
        channel.cooldownLevel = 0;
      });
      invalidateRouteScopedCache(ch.routeId);
      return;
    }

    const needsChannelReset = !!ch.cooldownUntil
      || !!ch.lastFailAt
      || (ch.consecutiveFailCount ?? 0) > 0
      || (ch.cooldownLevel ?? 0) > 0;

    if (needsChannelReset) {
      await db.update(schema.routeChannels).set({
        cooldownUntil: null,
        lastFailAt: null,
        consecutiveFailCount: 0,
        cooldownLevel: 0,
      }).where(eq(schema.routeChannels.id, channelId)).run();
      patchCachedChannel(channelId, (channel) => {
        channel.cooldownUntil = null;
        channel.lastFailAt = null;
        channel.consecutiveFailCount = 0;
        channel.cooldownLevel = 0;
      });
    }

    recordSiteRuntimeSuccess(account.siteId, latencyMs, modelName);
  }

  /**
   * Clear persisted failure and cooldown state for the given channels.
   */
  async clearChannelFailureState(channelIds: number[]): Promise<number> {
    const normalizedChannelIds = Array.from(new Set(
      channelIds
        .filter((channelId): channelId is number => Number.isFinite(channelId) && channelId > 0)
        .map((channelId) => Math.trunc(channelId)),
    ));
    if (normalizedChannelIds.length === 0) return 0;

    await ensureSiteRuntimeHealthStateLoaded();
    const runtimeHealthRows = await db.select({
      siteId: schema.accounts.siteId,
      sourceModel: schema.routeChannels.sourceModel,
      routeModelPattern: schema.tokenRoutes.modelPattern,
    }).from(schema.routeChannels)
      .innerJoin(schema.accounts, eq(schema.routeChannels.accountId, schema.accounts.id))
      .innerJoin(schema.tokenRoutes, eq(schema.routeChannels.routeId, schema.tokenRoutes.id))
      .where(inArray(schema.routeChannels.id, normalizedChannelIds))
      .all();

    const result = await db.update(schema.routeChannels).set({
      failCount: 0,
      lastFailAt: null,
      consecutiveFailCount: 0,
      cooldownLevel: 0,
      cooldownUntil: null,
    }).where(inArray(schema.routeChannels.id, normalizedChannelIds)).run();

    if (clearRuntimeHealthStatesForChannels(runtimeHealthRows)) {
      siteRuntimeHealthPersistPending = true;
      await flushSiteRuntimeHealthPersistence();
    }

    invalidateTokenRouterCache();
    return Number(result?.changes || normalizedChannelIds.length);
  }

  /**
   * Record failure and set cooldown.
   */
  async recordFailure(
    channelId: number,
    context: SiteRuntimeFailureContext | string | null = {},
    actualAccountId?: number,
    sourceSnapshot?: ProxySourceSnapshot,
  ) {
    const termination = getRequestTerminationCause();
    if (termination === 'client_abort' || termination === 'timeout') return;
    await this.withOutcomeIdentity(channelId, actualAccountId, sourceSnapshot, (database, accountId) =>
      this.recordFailureInDatabase(database, channelId, context, accountId));
  }

  private async recordFailureInDatabase(database: typeof db, channelId: number, context: SiteRuntimeFailureContext | string | null, actualAccountId?: number) {
    const row = await database.select()
      .from(schema.routeChannels)
      .innerJoin(schema.accounts, eq(schema.routeChannels.accountId, schema.accounts.id))
      .innerJoin(schema.tokenRoutes, eq(schema.routeChannels.routeId, schema.tokenRoutes.id))
      .where(eq(schema.routeChannels.id, channelId))
      .get();
    if (!row) return;

    const ch = row.route_channels;
    const account = row.accounts;
    const route = row.token_routes;
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const normalizedContext: SiteRuntimeFailureContext = typeof context === 'string'
      ? { modelName: context }
      : (context ?? {});
    if (typeof ch.oauthRouteUnitId === 'number' && ch.oauthRouteUnitId > 0) {
      const targetAccountId = Number.isFinite(actualAccountId) && (actualAccountId ?? 0) > 0
        ? Math.trunc(actualAccountId!)
        : account.id;
      const memberRow = await database.select({
        member: schema.oauthRouteUnitMembers,
        account: schema.accounts,
        unit: schema.oauthRouteUnits,
      }).from(schema.oauthRouteUnitMembers)
        .innerJoin(schema.accounts, eq(schema.oauthRouteUnitMembers.accountId, schema.accounts.id))
        .innerJoin(schema.oauthRouteUnits, eq(schema.oauthRouteUnitMembers.unitId, schema.oauthRouteUnits.id))
        .where(and(
          eq(schema.oauthRouteUnitMembers.unitId, ch.oauthRouteUnitId),
          eq(schema.oauthRouteUnitMembers.accountId, targetAccountId),
        ))
        .get();
      if (memberRow) {
        const shortWindowLimitCooldownUntil = resolveShortWindowLimitCooldown(memberRow.account, normalizedContext, nowMs);
        const failCount = shortWindowLimitCooldownUntil ? 0 : ((memberRow.member.failCount ?? 0) + 1);
        const routeUnitStrategy = memberRow.unit.strategy === 'stick_until_unavailable'
          ? 'stick_until_unavailable'
          : 'round_robin';
        let cooldownUntil: string | null = null;
        let consecutiveFailCount = Math.max(0, memberRow.member.consecutiveFailCount ?? 0) + 1;
        let cooldownLevel = Math.max(0, memberRow.member.cooldownLevel ?? 0);

        if (shortWindowLimitCooldownUntil) {
          cooldownUntil = shortWindowLimitCooldownUntil;
          consecutiveFailCount = 0;
          cooldownLevel = 0;
        } else if (routeUnitStrategy === 'round_robin') {
          if (consecutiveFailCount >= ROUND_ROBIN_FAILURE_THRESHOLD) {
            cooldownLevel = Math.min(cooldownLevel + 1, ROUND_ROBIN_COOLDOWN_LEVELS_SEC.length - 1);
            const cooldownSec = resolveRoundRobinCooldownSec(cooldownLevel);
            cooldownUntil = cooldownSec > 0
              ? new Date(nowMs + clampFailureCooldownMs(cooldownSec * 1000)).toISOString()
              : null;
            consecutiveFailCount = 0;
          }
        } else {
          cooldownUntil = new Date(nowMs + resolveEffectiveFailureCooldownMs(failCount)).toISOString();
          consecutiveFailCount = 0;
          cooldownLevel = 0;
        }

        await database.update(schema.oauthRouteUnitMembers).set({
          failCount,
          lastFailAt: nowIso,
          consecutiveFailCount,
          cooldownLevel,
          cooldownUntil,
          updatedAt: nowIso,
        }).where(eq(schema.oauthRouteUnitMembers.id, memberRow.member.id)).run();
        return () => {
          // 用量限流只计入成员冷却，避免影响站点上的其他凭据。
          if (!shortWindowLimitCooldownUntil) recordSiteRuntimeFailure(memberRow.account.siteId, normalizedContext, nowMs);
          invalidateRouteScopedCache(route.id);
        };
      }
    }

    const shortWindowLimitCooldownUntil = resolveShortWindowLimitCooldown(account, normalizedContext, nowMs);
    const failCount = shortWindowLimitCooldownUntil ? 0 : ((ch.failCount ?? 0) + 1);
    const routeStrategy = resolveRouteStrategy(route);
    // 每次失败只更新实际请求的通道，避免一个凭据的限流状态覆盖其他独立渠道。
    let cooldownUntil: string | null = null;
    let consecutiveFailCount = Math.max(0, ch.consecutiveFailCount ?? 0) + 1;
    let cooldownLevel = Math.max(0, ch.cooldownLevel ?? 0);

    if (shortWindowLimitCooldownUntil) {
      cooldownUntil = shortWindowLimitCooldownUntil;
      consecutiveFailCount = 0;
      cooldownLevel = 0;
    } else if (routeStrategy === 'round_robin') {
      if (consecutiveFailCount >= ROUND_ROBIN_FAILURE_THRESHOLD) {
        cooldownLevel = Math.min(cooldownLevel + 1, ROUND_ROBIN_COOLDOWN_LEVELS_SEC.length - 1);
        const cooldownSec = resolveRoundRobinCooldownSec(cooldownLevel);
        cooldownUntil = cooldownSec > 0
          ? new Date(nowMs + clampFailureCooldownMs(cooldownSec * 1000)).toISOString()
          : null;
        consecutiveFailCount = 0;
      }
    } else {
      cooldownUntil = new Date(nowMs + resolveEffectiveFailureCooldownMs(failCount)).toISOString();
      consecutiveFailCount = 0;
      cooldownLevel = 0;
    }

    await database.update(schema.routeChannels).set({
      failCount,
      lastFailAt: nowIso,
      consecutiveFailCount,
      cooldownLevel,
      cooldownUntil,
    }).where(eq(schema.routeChannels.id, channelId)).run();

    return () => {
      patchCachedChannel(channelId, (channel) => {
        channel.failCount = failCount;
        channel.lastFailAt = nowIso;
        channel.cooldownUntil = cooldownUntil;
        channel.consecutiveFailCount = consecutiveFailCount;
        channel.cooldownLevel = cooldownLevel;
      });
      if (!shortWindowLimitCooldownUntil) recordSiteRuntimeFailure(account.siteId, normalizedContext, nowMs);
    };
  }

  /** 只查本页名称是否仍有显式配置。通配路由能匹配某个名称，并不代表它仍在目录中。 */
  async getConfiguredModelNames(models: string[], policy: DownstreamRoutingPolicy): Promise<Set<string>> {
    const routes = await loadEnabledRoutes();
    const requested = new Set(models);
    const names = new Set(buildVisibleEnabledRoutes(routes, requested)
      .map((route) => getExposedModelNameForRoute(route, policy))
      .filter((name) => requested.has(name)));
    const remaining = models.filter((name) => !names.has(name));
    if (!remaining.length) return names;

    const sources: Array<{ routeId: number; sourceModel: string | null }> = await db.select({
      routeId: schema.routeChannels.routeId, sourceModel: schema.routeChannels.sourceModel,
    }).from(schema.routeChannels).where(and(
      eq(schema.routeChannels.enabled, true), inArray(schema.routeChannels.sourceModel, remaining),
    )).all();
    const enabled = new Set(routes.filter((route) => !isExplicitGroupRoute(route)).map((route) => route.id));
    for (const source of sources) {
      if (enabled.has(source.routeId)) names.add(normalizeChannelSourceModel(source.sourceModel));
    }
    return names;
  }

  /** 默认只返回路由对外名称。需要具体模型的列表可以补充可直接请求的通道来源名。 */
  async getAvailableModels(
    downstreamPolicy?: DownstreamRoutingPolicy,
    options?: { includeChannelSourceModels?: boolean },
  ): Promise<string[]> {
    const routes = await loadEnabledRoutes();
    const exposed = buildVisibleEnabledRoutes(routes)
      .map((route) => getExposedModelNameForRoute(route, downstreamPolicy))
      .filter((name) => name.length > 0);
    const names = new Set(exposed);
    if (!options?.includeChannelSourceModels) return [...names];

    const policy = downstreamPolicy ?? DEFAULT_DOWNSTREAM_POLICY;
    const matches = await loadRouteMatches(routes, routes);
    const sources = new Set(routes.flatMap((route) => matches.get(route.id)?.configuredSourceModels ?? []));

    // 来源名可能只能通过别名或映射访问。按下游名称重新匹配，仅读取资格，不推进轮询或抽取权重。
    for (const model of sources) {
      if (names.has(model) || !isExactTokenRouteModelPattern(model)) continue;
      const route = matchEnabledRoute(routes, model, policy);
      const match = route && matches.get(route.id);
      if (!match) continue;
      const available = this.getAvailableCandidates(match, resolveMappedModel(model, match.route.modelMapping), {
        requestedModel: model, bypassSourceModelCheck: isRouteDisplayNameMatch(model, match.route.displayName),
        downstreamPolicy: policy,
      });
      if (available.length) names.add(model);
    }
    return [...names];
  }

  // --- Private methods ---

  private getAvailableCandidates(match: RouteMatch, mappedModel: string, options: CandidateSelectionOptions) {
    const { requestedModel, bypassSourceModelCheck, excludeChannelIds, nowIso, downstreamPolicy } = options;
    const eligible = match.channels.filter((candidate) => this.getCandidateEligibilityReasons(candidate, {
      requestedModel, bypassSourceModelCheck, excludeChannelIds, nowIso, downstreamPolicy,
      actualModel: resolveActualModelForSelectedChannel(requestedModel, match.route, mappedModel, candidate.channel.sourceModel),
    }).length === 0);
    return this.selectProtocolTier(eligible, match, mappedModel, options);
  }

  /** 每次换通道先排除已尝试项，再把最高可用档交给原来的路由策略。不要修改共享的路由快照。 */
  private selectProtocolTier(
    eligible: RouteChannelCandidate[],
    match: RouteMatch,
    mappedModel: string,
    options: CandidateSelectionOptions,
    explanations?: { candidateMap: Map<number, RouteDecisionCandidate>; summary: string[] },
  ): RouteChannelCandidate[] {
    const routing = options.downstreamPolicy?.protocolRouting;
    if (!routing || routing.mode === 'default') return eligible;
    const { protocol, mode } = routing;
    const evaluated: RouteChannelCandidate[] = [];
    for (const candidate of eligible) {
      const { channel } = candidate;
      const actualModel = resolveActualModelForSelectedChannel(options.requestedModel, match.route, mappedModel, channel.sourceModel);
      const pooled = isOauthRouteUnitCandidate(candidate);
      const members = pooled ? this.getEligibleRouteUnitMembers(candidate, { ...options, actualModel }) : [];
      const dispatchable = options.excludeChannelIds?.includes(channel.id)
        ? members.filter(({ member }) => !isChannelRecentlyFailed(member))
        : members;
      if (pooled && !dispatchable.length) {
        const decision = explanations?.candidateMap.get(channel.id);
        if (decision) Object.assign(decision, { eligible: false, reason: '路由池没有剩余可用成员' });
        continue;
      }
      const evidence = (pooled ? dispatchable : [candidate]).map((member) => protocolEvidence(member, actualModel));
      const { support, states } = evaluateProtocolSupport(evidence, protocol, routing);
      evaluated.push({
        ...candidate, protocolSupport: support,
        routeUnitMembers: pooled ? dispatchable.filter((_, index) => states[index] === support) : candidate.routeUnitMembers,
      });
    }
    // 只在新选路和解释时跨档避让熔断。复用会话仍按原协议档判断，避免无故换上游。
    // 先在所有可派发通道中避让，全部熔断时由原筛选器保留所有档。
    const { candidates, avoided } = mode === 'prefer' && options.runtimeHealth
      ? filterSiteRuntimeBrokenCandidatesByModel(evaluated, options.runtimeHealth.model, options.runtimeHealth.nowMs)
      : { candidates: evaluated, avoided: [] };
    const best = mode === 'strict' || candidates.some((row) => row.protocolSupport === 'supported') ? 'supported'
      : candidates.some((row) => row.protocolSupport === 'unknown') ? 'unknown' : 'unsupported';
    if (explanations) {
      if (avoided.length) explanations.summary.push(runtimeBreakerSummary(avoided));
      for (const { candidate, reason } of avoided) {
        const decision = explanations.candidateMap.get(candidate.channel.id);
        if (decision) {
          // 模拟稳定优先时也要跳过这些通道，展示原因仍以熔断为准。
          decision.protocolDisposition = 'deferred';
          decision.reason = reason;
        }
      }
      for (const candidate of candidates) {
        if (candidate.protocolSupport === best) continue;
        const decision = explanations.candidateMap.get(candidate.channel.id);
        if (!decision) continue;
        decision.eligible = mode !== 'strict';
        decision.protocolDisposition = mode === 'strict' ? 'excluded' : 'deferred';
        if (mode === 'strict') {
          decision.reason = candidate.protocolSupport === 'unknown'
            ? `${protocol} 协议支持情况未知，仅同协议，已排除`
            : `${protocol} 协议不支持当前请求，仅同协议，已排除`;
        } else {
          decision.reason = candidate.protocolSupport === 'unknown'
            ? `${protocol} 协议支持情况未知，优先同协议，已后移`
            : `${protocol} 协议不支持当前请求，优先同协议，已后移`;
        }
      }
    }
    return candidates.filter((row) => row.protocolSupport === best);
  }

  private async selectFromMatch(
    match: RouteMatch,
    requestedModel: string,
    downstreamPolicy: DownstreamRoutingPolicy,
    excludeChannelIds: number[] = [],
    recordSelection = true,
  ): Promise<SelectedChannel | null> {
    const mappedModel = resolveMappedModel(requestedModel, match.route.modelMapping);
    const requestedByDisplayName = isRouteDisplayNameMatch(requestedModel, match.route.displayName);
    const bypassSourceModelCheck = requestedByDisplayName;
    const routeStrategy = resolveRouteStrategy(match.route);
    const runtimeModelResolver = requestedByDisplayName
      ? ((candidate: RouteChannelCandidate) => normalizeChannelSourceModel(candidate.channel.sourceModel) || mappedModel)
      : mappedModel;

    const nowIso = new Date().toISOString();
    const nowMs = Date.now();
    const available = this.getAvailableCandidates(match, mappedModel, {
      requestedModel, bypassSourceModelCheck, excludeChannelIds, nowIso, downstreamPolicy,
      runtimeHealth: { model: runtimeModelResolver, nowMs },
    });

    if (available.length === 0) return null;

    if (routeStrategy === 'round_robin') {
      const breakerFiltered = filterSiteRuntimeBrokenCandidatesByModel(available, runtimeModelResolver, nowMs);
      const selected = this.selectRoundRobinCandidate(breakerFiltered.candidates);
      if (!selected) return null;
      return await this.finalizeSelectedCandidateForDispatch(
        selected,
        match,
        requestedModel,
        mappedModel,
        downstreamPolicy,
        recordSelection,
        nowIso,
        nowMs,
        undefined,
        undefined,
        false,
        excludeChannelIds,
      );
    }

    if (routeStrategy === 'stable_first') {
      const breakerFiltered = filterSiteRuntimeBrokenCandidatesByModel(available, runtimeModelResolver, nowMs);
      const candidates = filterRecentlyFailedCandidates(breakerFiltered.candidates, nowMs);
      const rotationKey = this.buildStableFirstRotationKey(match.route.id, requestedModel);
      const poolPlan = buildStableFirstPoolPlan(
        candidates,
        requestedByDisplayName ? runtimeModelResolver : mappedModel,
        nowMs,
      );
      const shouldUseObservation = (
        poolPlan.observationCandidates.length > 0
        && (
          poolPlan.primaryCandidates.length <= 0
          || (
            recordSelection
            && shouldUseStableFirstObservationCandidate(rotationKey, poolPlan.observationCandidates, nowMs, this.stableState)
          )
        )
      );
      const selectionPool = shouldUseObservation
        ? poolPlan.observationCandidates
        : (poolPlan.primaryCandidates.length > 0 ? poolPlan.primaryCandidates : poolPlan.observationCandidates);
      const selected = this.stableFirstSelect(
        selectionPool,
        requestedByDisplayName ? runtimeModelResolver : mappedModel,
        downstreamPolicy,
        nowMs,
        shouldUseObservation ? `${rotationKey}:observe` : rotationKey,
      );
      if (!selected) return null;
      return await this.finalizeSelectedCandidateForDispatch(
        selected,
        match,
        requestedModel,
        mappedModel,
        downstreamPolicy,
        recordSelection,
        nowIso,
        nowMs,
        rotationKey,
        `${rotationKey}:observe`,
        shouldUseObservation,
        excludeChannelIds,
      );
    }

    const layers = new Map<number, typeof available>();
    for (const candidate of available) {
      const priority = candidate.channel.priority ?? 0;
      const layer = layers.get(priority);
      if (layer) layer.push(candidate);
      else layers.set(priority, [candidate]);
    }

    const sortedLayers = [...layers].sort(([a], [b]) => a - b);
    for (const [, rawLayer] of sortedLayers) {
      const breakerFiltered = filterSiteRuntimeBrokenCandidatesByModel(rawLayer, runtimeModelResolver, nowMs);
      const candidates = filterRecentlyFailedCandidates(breakerFiltered.candidates, nowMs);
      const selected = this.weightedRandomSelect(
        candidates,
        requestedByDisplayName ? runtimeModelResolver : mappedModel,
        downstreamPolicy,
        nowMs,
        match.route.routingConfig,
      );
      if (!selected) continue;
      const resolved = await this.finalizeSelectedCandidateForDispatch(
        selected,
        match,
        requestedModel,
        mappedModel,
        downstreamPolicy,
        recordSelection,
        nowIso,
        nowMs,
        undefined,
        undefined,
        false,
        excludeChannelIds,
      );
      if (resolved) return resolved;
    }

    return null;
  }

  private async selectPreferredFromMatch(
    match: RouteMatch,
    requestedModel: string,
    preferredChannelId: number,
    downstreamPolicy: DownstreamRoutingPolicy,
    excludeChannelIds: number[],
    { forced, preview, pinnedAccountId }: PreferredChannelOptions,
  ): Promise<SelectedChannel | null> {
    // 指定通道和翻页先限定来源，再校验资格与协议。粘性首选仍与整条路由比较。
    let candidates = match;
    if (forced || pinnedAccountId !== undefined) {
      let pinned = match.channels.find(({ channel }) => channel.id === preferredChannelId);
      if (!pinned) return null;
      if (pinnedAccountId !== undefined) {
        if (isOauthRouteUnitCandidate(pinned)) {
          if (!pinned.routeUnit?.enabled) return null;
          pinned = {
            ...pinned,
            routeUnitMembers: pinned.routeUnitMembers.filter(({ account }) => account.id === pinnedAccountId),
          };
        } else if (pinned.account.id !== pinnedAccountId) return null;
      }
      candidates = { ...match, channels: [pinned] };
    }
    const mappedModel = resolveMappedModel(requestedModel, match.route.modelMapping);
    const requestedByDisplayName = isRouteDisplayNameMatch(requestedModel, match.route.displayName);
    const bypassSourceModelCheck = requestedByDisplayName;
    const routeStrategy = resolveRouteStrategy(match.route);
    const runtimeModelResolver = requestedByDisplayName
      ? ((candidate: RouteChannelCandidate) => normalizeChannelSourceModel(candidate.channel.sourceModel) || mappedModel)
      : mappedModel;

    const nowIso = new Date().toISOString();
    const nowMs = Date.now();
    const available = this.getAvailableCandidates(candidates, mappedModel, {
      requestedModel, bypassSourceModelCheck, excludeChannelIds, nowIso, downstreamPolicy,
    });

    const preferred = available.find((candidate) => candidate.channel.id === preferredChannelId);
    if (!preferred) return null;

    const breakerFiltered = filterSiteRuntimeBrokenCandidatesByModel([preferred], runtimeModelResolver, nowMs);
    if (breakerFiltered.candidates.length <= 0) return null;

    const selected = breakerFiltered.candidates.find((candidate) => candidate.channel.id === preferredChannelId);
    if (!selected) return null;
    if (!isOauthRouteUnitCandidate(selected) && routeStrategy !== 'round_robin' && isChannelRecentlyFailed(selected.channel, nowMs)) {
      return null;
    }
    const recordSelection = !preview && pinnedAccountId === undefined;
    return await this.finalizeSelectedCandidateForDispatch(
      selected,
      match,
      requestedModel,
      mappedModel,
      downstreamPolicy,
      recordSelection && (routeStrategy === 'round_robin' || routeStrategy === 'stable_first'),
      nowIso,
      nowMs,
      routeStrategy === 'stable_first' ? this.buildStableFirstRotationKey(match.route.id, requestedModel) : undefined,
      routeStrategy === 'stable_first' ? `${this.buildStableFirstRotationKey(match.route.id, requestedModel)}:observe` : undefined,
      false,
      excludeChannelIds,
    );
  }

  private async findRoute(model: string, downstreamPolicy: DownstreamRoutingPolicy, reloadChannels = false): Promise<RouteMatch | null> {
    const enabled = await loadEnabledRoutes();
    const matchedRoute = matchEnabledRoute(enabled, model, downstreamPolicy);
    if (!matchedRoute) return null;

    return this.loadRouteMatch(matchedRoute, enabled, reloadChannels);
  }

  private async findRouteById(routeId: number, downstreamPolicy: DownstreamRoutingPolicy): Promise<RouteMatch | null> {
    if (downstreamPolicy.allowedRouteIds.length > 0 && !downstreamPolicy.allowedRouteIds.includes(routeId)) {
      return null;
    }

    const enabled = await loadEnabledRoutes();
    const route = enabled.find((item) => item.id === routeId);
    if (!route) return null;

    return this.loadRouteMatch(route, enabled);
  }

  private async loadRouteMatch(route: RouteRow, enabled: RouteRow[], reloadChannels = false): Promise<RouteMatch> {
    return (await loadRouteMatches([route], enabled, reloadChannels)).get(route.id)!;
  }

  private resolveRouteUnitMemberTokenValue(candidate: {
    site: typeof schema.sites.$inferSelect;
    account: typeof schema.accounts.$inferSelect;
  }): string | null {
    if (usesManagementKey(candidate.site.platform)) return null;
    const oauthAccessToken = candidate.account.accessToken.trim();
    if (oauthAccessToken) return oauthAccessToken;
    const apiToken = candidate.account.apiToken?.trim();
    return apiToken || null;
  }

  private buildRouteUnitMemberDispatchCandidate(
    outerCandidate: RouteChannelCandidate,
    memberCandidate: RouteChannelCandidate['routeUnitMembers'][number],
  ): RouteChannelCandidate {
    return {
      ...outerCandidate,
      account: memberCandidate.account,
      site: memberCandidate.site,
      token: null,
    };
  }

  private getRouteUnitMemberEligibilityReasons(
    outerCandidate: RouteChannelCandidate,
    memberCandidate: RouteChannelCandidate['routeUnitMembers'][number],
    options: CandidateEligibilityOptions,
  ): string[] {
    const reasonParts: string[] = [];
    const bypassSourceModelCheck = options.bypassSourceModelCheck ?? false;
    const nowIso = options.nowIso ?? new Date().toISOString();

    if (!bypassSourceModelCheck && !channelSupportsRequestedModel(outerCandidate.channel.sourceModel, options.actualModel ?? options.requestedModel)) {
      reasonParts.push(`来源模型不匹配=${outerCandidate.channel.sourceModel || ''}`);
    }

    if (!outerCandidate.channel.enabled) reasonParts.push('通道禁用');

    if (memberCandidate.account.status !== 'active') {
      reasonParts.push(`账号状态=${memberCandidate.account.status}`);
    }

    if (isSiteDisabled(memberCandidate.site.status)) {
      reasonParts.push(`站点状态=${memberCandidate.site.status || 'disabled'}`);
    }

    const downstreamExclusionReason = this.resolveDownstreamExclusionReason(
      this.buildRouteUnitMemberDispatchCandidate(outerCandidate, memberCandidate),
      options.downstreamPolicy,
    );
    if (downstreamExclusionReason) {
      reasonParts.push(downstreamExclusionReason);
    }

    const tokenValue = this.resolveRouteUnitMemberTokenValue(memberCandidate);
    if (!tokenValue) reasonParts.push('令牌不可用');

    if (isOauthRouteUnitMemberCoolingDown(memberCandidate.member, nowIso)) {
      reasonParts.push('冷却中');
    }

    return reasonParts;
  }

  private getEligibleRouteUnitMembers(
    candidate: RouteChannelCandidate,
    options: CandidateEligibilityOptions,
  ): RouteChannelCandidate['routeUnitMembers'] {
    if (!isOauthRouteUnitCandidate(candidate)) return [];
    return candidate.routeUnitMembers.filter((memberCandidate) => (
      this.getRouteUnitMemberEligibilityReasons(candidate, memberCandidate, options).length === 0
    ));
  }

  private getRoundRobinRouteUnitMembers(
    members: RouteChannelCandidate['routeUnitMembers'],
  ): RouteChannelCandidate['routeUnitMembers'] {
    return [...members].sort((left, right) => {
      const selectionOrder = compareNullableTimeAsc(
        left.member.lastSelectedAt || left.member.lastUsedAt,
        right.member.lastSelectedAt || right.member.lastUsedAt,
      );
      if (selectionOrder !== 0) return selectionOrder;

      const usedOrder = compareNullableTimeAsc(left.member.lastUsedAt, right.member.lastUsedAt);
      if (usedOrder !== 0) return usedOrder;

      const sortOrder = (left.member.sortOrder ?? 0) - (right.member.sortOrder ?? 0);
      if (sortOrder !== 0) return sortOrder;

      return left.account.id - right.account.id;
    });
  }

  private getStickyPreferredRouteUnitMember(
    members: RouteChannelCandidate['routeUnitMembers'],
  ): RouteChannelCandidate['routeUnitMembers'][number] | null {
    return [...members].sort((left, right) => {
      const selectionOrder = compareNullableTimeDesc(
        left.member.lastSelectedAt || left.member.lastUsedAt,
        right.member.lastSelectedAt || right.member.lastUsedAt,
      );
      if (selectionOrder !== 0) return selectionOrder;

      const sortOrder = (left.member.sortOrder ?? 0) - (right.member.sortOrder ?? 0);
      if (sortOrder !== 0) return sortOrder;

      return left.account.id - right.account.id;
    })[0] ?? null;
  }

  private selectRouteUnitMember(
    candidate: RouteChannelCandidate,
    requestedModel: string,
    downstreamPolicy: DownstreamRoutingPolicy,
    nowIso: string,
    nowMs: number,
    excludeChannelIds: number[] = [],
  ): RouteChannelCandidate['routeUnitMembers'][number] | null {
    if (!isOauthRouteUnitCandidate(candidate)) return null;
    const eligibleMembers = this.getEligibleRouteUnitMembers(candidate, {
      requestedModel,
      bypassSourceModelCheck: true,
      excludeChannelIds: [],
      nowIso,
      downstreamPolicy,
    });
    if (eligibleMembers.length === 0) return null;

    const isRouteUnitFailover = excludeChannelIds.includes(candidate.channel.id);
    const healthyMembers = isRouteUnitFailover
      ? eligibleMembers.filter((memberCandidate) => !isChannelRecentlyFailed(memberCandidate.member, nowMs))
      : filterRecentlyFailedCandidates(
        eligibleMembers.map((memberCandidate) => ({
          memberCandidate,
          channel: memberCandidate.member,
        })),
        nowMs,
      ).map((item) => item.memberCandidate);
    const candidateMembers = healthyMembers.length > 0
      ? healthyMembers
      : (isRouteUnitFailover ? [] : eligibleMembers);
    if (candidate.routeUnit?.strategy === 'stick_until_unavailable') {
      const sticky = this.getStickyPreferredRouteUnitMember(candidateMembers);
      if (sticky) return sticky;
      return this.getRoundRobinRouteUnitMembers(candidateMembers)[0] ?? null;
    }

    return this.getRoundRobinRouteUnitMembers(candidateMembers)[0] ?? null;
  }

  private async recordRouteUnitMemberSelection(
    routeUnitId: number,
    accountId: number,
  ): Promise<void> {
    const nowIso = new Date().toISOString();
    await db.update(schema.oauthRouteUnitMembers).set({
      lastSelectedAt: nowIso,
      updatedAt: nowIso,
    }).where(and(
      eq(schema.oauthRouteUnitMembers.unitId, routeUnitId),
      eq(schema.oauthRouteUnitMembers.accountId, accountId),
    )).run();
    const routeRows = await db.select({
      routeId: schema.routeChannels.routeId,
    }).from(schema.routeChannels)
      .where(eq(schema.routeChannels.oauthRouteUnitId, routeUnitId))
      .all();
    const routeIds: number[] = Array.from(new Set<number>(
      routeRows
        .map((row) => Number(row.routeId))
        .filter((routeId): routeId is number => Number.isFinite(routeId) && routeId > 0),
    ));
    for (const routeId of routeIds) {
      invalidateRouteScopedCache(routeId);
    }
  }

  private resolveChannelTokenValue(candidate: {
    channel: typeof schema.routeChannels.$inferSelect;
    account: typeof schema.accounts.$inferSelect;
    site?: typeof schema.sites.$inferSelect | null;
    token: typeof schema.accountTokens.$inferSelect | null;
  }, actualModel?: string): string | null {
    if (usesManagementKey(candidate.site?.platform)) {
      const selected = candidate.channel.tokenId ? candidate.token?.token : candidate.account.apiToken;
      if (!selected?.trim() || selected.trim() === candidate.account.accessToken.trim() || getOauthInfoFromAccount(candidate.account)) return null;
    }
    if (candidate.token && !isAccountTokenCurrentIdentity(candidate.token, candidate.account)) return null;
    if (candidate.token && !isUsableAccountToken(candidate.token)) return null;
    if (candidate.token && actualModel !== undefined && !isAccountTokenModelAllowed(candidate.token.modelAllowlist, actualModel)) return null;
    if (candidate.channel.tokenId) {
      if (!candidate.token) return null;
      if (!isUsableAccountToken(candidate.token)) return null;
      const token = candidate.token.token.trim();
      return token ? token : null;
    }

    if (getOauthInfoFromAccount(candidate.account)) {
      const accessToken = candidate.account.accessToken.trim();
      if (accessToken) return accessToken;
      return null;
    }

    const fallback = candidate.account.apiToken?.trim();
    if (fallback) return fallback;

    return null;
  }

  private resolveDownstreamExclusionReason(
    candidate: RouteChannelCandidate,
    downstreamPolicy?: DownstreamRoutingPolicy,
  ): string | null {
    if (!downstreamPolicy) return null;

    if (downstreamPolicy.excludedSiteIds.includes(candidate.site.id)) {
      return '站点已被下游密钥排除';
    }

    for (const ref of downstreamPolicy.excludedCredentialRefs) {
      if (ref.kind === 'account_token') {
        if (
          candidate.channel.tokenId === ref.tokenId
          && candidate.token?.id === ref.tokenId
          && candidate.account.id === ref.accountId
          && candidate.site.id === ref.siteId
        ) {
          return 'API Key/令牌已被下游密钥排除';
        }
        continue;
      }

      if (
        candidate.channel.tokenId == null
        && candidate.account.id === ref.accountId
        && candidate.site.id === ref.siteId
      ) {
        const resolvedTokenValue = this.resolveChannelTokenValue(candidate);
        const accountApiToken = candidate.account.apiToken?.trim() || '';
        if (resolvedTokenValue && accountApiToken && resolvedTokenValue === accountApiToken) {
          return 'API Key/令牌已被下游密钥排除';
        }
      }
    }

    return null;
  }

  private getCandidateEligibilityReasons(
    candidate: RouteChannelCandidate,
    options: CandidateEligibilityOptions,
  ): string[] {
    const reasonParts: string[] = [];
    const bypassSourceModelCheck = options.bypassSourceModelCheck ?? false;
    const excludeChannelIds = options.excludeChannelIds ?? [];
    const nowIso = options.nowIso ?? new Date().toISOString();

    if (!bypassSourceModelCheck && !channelSupportsRequestedModel(candidate.channel.sourceModel, options.actualModel ?? options.requestedModel)) {
      reasonParts.push(`来源模型不匹配=${candidate.channel.sourceModel || ''}`);
    }

    if (!candidate.channel.enabled) reasonParts.push('通道禁用');

    if (isOauthRouteUnitCandidate(candidate)) {
      if (excludeChannelIds.includes(candidate.channel.id)) {
        // Route-unit failover should stay inside the same outer channel and switch members instead of
        // excluding the entire pool after one member fails.
      }

      if (this.getEligibleRouteUnitMembers(candidate, options).length === 0) {
        reasonParts.push(`路由池成员不可用（${candidate.routeUnit?.name || getOauthRouteUnitStrategyLabel(candidate.routeUnit?.strategy || 'round_robin')}）`);
      }
      return reasonParts;
    }

    if (isExplicitTokenChannel(candidate)) {
      if (candidate.account.status === 'disabled') {
        reasonParts.push(`账号状态=${candidate.account.status}`);
      }
    } else if (candidate.account.status !== 'active') {
      reasonParts.push(`账号状态=${candidate.account.status}`);
    }

    if (isSiteDisabled(candidate.site.status)) {
      reasonParts.push(`站点状态=${candidate.site.status || 'disabled'}`);
    }

    const downstreamExclusionReason = this.resolveDownstreamExclusionReason(candidate, options.downstreamPolicy);
    if (downstreamExclusionReason) {
      reasonParts.push(downstreamExclusionReason);
    }

    if (excludeChannelIds.includes(candidate.channel.id)) {
      reasonParts.push('当前请求已尝试');
    }

    const tokenValue = this.resolveChannelTokenValue(candidate, options.actualModel ?? options.requestedModel);
    if (!tokenValue) reasonParts.push('令牌不可用或实际模型不在允许范围');

    if (candidate.channel.cooldownUntil && candidate.channel.cooldownUntil > nowIso) {
      reasonParts.push('冷却中');
    }

    return reasonParts;
  }

  private getRoundRobinCandidates(candidates: RouteChannelCandidate[]): RouteChannelCandidate[] {
    return [...candidates].sort((left, right) => {
      const selectionOrder = compareNullableTimeAsc(
        left.channel.lastSelectedAt || left.channel.lastUsedAt,
        right.channel.lastSelectedAt || right.channel.lastUsedAt,
      );
      if (selectionOrder !== 0) return selectionOrder;

      const usedOrder = compareNullableTimeAsc(left.channel.lastUsedAt, right.channel.lastUsedAt);
      if (usedOrder !== 0) return usedOrder;

      return left.channel.id - right.channel.id;
    });
  }

  private selectRoundRobinCandidate(candidates: RouteChannelCandidate[]): RouteChannelCandidate | null {
    return this.getRoundRobinCandidates(candidates)[0] ?? null;
  }

  private compareStableFirstCandidates(left: RouteChannelCandidate, right: RouteChannelCandidate): number {
    return compareStableFirstCandidateOrder(left, right);
  }

  private buildStableFirstRotationKey(routeId: number, requestedModel: string): string {
    const normalizedModel = normalizeModelAlias(requestedModel)
      || normalizeRouteDisplayName(requestedModel).toLowerCase()
      || String(routeId);
    return `${routeId}:${normalizedModel}`;
  }

  private getStableFirstSiteOrder(candidates: RouteChannelCandidate[], siteId: number): number {
    let order = Number.POSITIVE_INFINITY;
    for (const candidate of candidates) {
      if (candidate.site.id !== siteId) continue;
      order = Math.min(order, candidate.channel.priority ?? 0);
    }
    return Number.isFinite(order) ? order : 0;
  }

  private getStableFirstOrderedSiteLeaderIndices(
    candidates: RouteChannelCandidate[],
    stableSiteLeaderIndices: number[],
  ): number[] {
    return [...stableSiteLeaderIndices].sort((leftIndex, rightIndex) => {
      const leftSiteId = candidates[leftIndex].site.id;
      const rightSiteId = candidates[rightIndex].site.id;
      const orderDiff = this.getStableFirstSiteOrder(candidates, leftSiteId)
        - this.getStableFirstSiteOrder(candidates, rightSiteId);
      if (orderDiff !== 0) return orderDiff;
      return candidates[leftIndex].channel.id - candidates[rightIndex].channel.id;
    });
  }

  private async recordChannelSelection(channelId: number): Promise<void> {
    const nowIso = new Date().toISOString();
    await db.update(schema.routeChannels).set({
      lastSelectedAt: nowIso,
    }).where(eq(schema.routeChannels.id, channelId)).run();

    patchCachedChannel(channelId, (channel) => {
      channel.lastSelectedAt = nowIso;
    });
  }

  private async finalizeSelectedCandidateForDispatch(
    selected: RouteChannelCandidate,
    match: RouteMatch,
    requestedModel: string,
    mappedModel: string,
    downstreamPolicy: DownstreamRoutingPolicy,
    recordSelection: boolean,
    nowIso: string,
    nowMs: number,
    stableFirstRotationKey?: string,
    stableFirstObservationKey?: string,
    usedObservation = false,
    excludeChannelIds: number[] = [],
  ): Promise<SelectedChannel | null> {
    let dispatchCandidate = selected;
    let resolvedRouteUnitMemberTokenValue: string | null = null;
    if (isOauthRouteUnitCandidate(selected)) {
      const member = this.selectRouteUnitMember(
        selected,
        requestedModel,
        downstreamPolicy,
        nowIso,
        nowMs,
        excludeChannelIds,
      );
      if (!member || !selected.routeUnit) return null;
      resolvedRouteUnitMemberTokenValue = this.resolveRouteUnitMemberTokenValue(member);
      dispatchCandidate = this.buildRouteUnitMemberDispatchCandidate(selected, member);
    }

    const actualModel = resolveActualModelForSelectedChannel(requestedModel, match.route, mappedModel, selected.channel.sourceModel);
    const lifecycle = getCurrentRequestLifecycle();
    const identity = lifecycle ? requestIdentityRevisions.get(lifecycle) ?? { accounts: new Map<number, number>(), tokens: new Map<number, number>() } : null;
    const pinnedAccount = identity?.accounts.get(dispatchCandidate.account.id);
    if (pinnedAccount !== undefined && pinnedAccount !== dispatchCandidate.account.identityRevision) return null;
    if (dispatchCandidate.token) {
      const pinnedToken = identity?.tokens.get(dispatchCandidate.token.id);
      if (pinnedToken !== undefined && pinnedToken !== dispatchCandidate.token.revision) return null;
    }
    const currentAccount: typeof schema.accounts.$inferSelect | undefined = await db.select().from(schema.accounts).where(eq(schema.accounts.id, dispatchCandidate.account.id)).get();
    if (!currentAccount || currentAccount.identityRevision !== dispatchCandidate.account.identityRevision || currentAccount.siteId !== dispatchCandidate.account.siteId) return null;
    if (dispatchCandidate.token) {
      const currentToken: typeof schema.accountTokens.$inferSelect | undefined = await db.select().from(schema.accountTokens).where(eq(schema.accountTokens.id, dispatchCandidate.token.id)).get();
      if (!currentToken || currentToken.revision !== dispatchCandidate.token.revision || !isUsableAccountToken(currentToken) || !isAccountTokenCurrentIdentity(currentToken, currentAccount) || !isAccountTokenModelAllowed(currentToken.modelAllowlist, actualModel)) return null;
    }
    const tokenValue = resolvedRouteUnitMemberTokenValue ?? this.resolveChannelTokenValue(dispatchCandidate, actualModel);
    if (!tokenValue) return null;
    if (lifecycle && identity) {
      identity.accounts.set(dispatchCandidate.account.id, dispatchCandidate.account.identityRevision);
      if (dispatchCandidate.token) identity.tokens.set(dispatchCandidate.token.id, dispatchCandidate.token.revision);
      requestIdentityRevisions.set(lifecycle, identity);
    }

    if (recordSelection) {
      if (selected.routeUnit) await this.recordRouteUnitMemberSelection(selected.routeUnit.id, dispatchCandidate.account.id);
      if (stableFirstRotationKey && stableFirstObservationKey) {
        rememberStableFirstSiteSelectionForKey(
          usedObservation ? stableFirstObservationKey : stableFirstRotationKey,
          dispatchCandidate.site.id,
          this.stableState,
        );
        updateStableFirstObservationProgress(stableFirstRotationKey, {
          usedObservation,
          selectedSiteId: dispatchCandidate.site.id,
          nowMs,
        }, this.stableState);
      }
      await this.recordChannelSelection(selected.channel.id);
    }

    return {
      ...dispatchCandidate,
      channel: selected.channel,
      tokenValue,
      tokenName: dispatchCandidate.token?.name || 'default',
      actualModel,
      sourceSnapshot: captureProxySourceSnapshot(dispatchCandidate),
    };
  }

  private weightedRandomSelect(
    candidates: RouteChannelCandidate[],
    modelName: string | ((candidate: RouteChannelCandidate) => string),
    downstreamPolicy: DownstreamRoutingPolicy,
    nowMs = Date.now(),
    routingConfig?: string | null,
  ) {
    return this.calculateWeightedSelection(candidates, modelName, downstreamPolicy, nowMs, 'weighted', undefined, routingConfig).selected;
  }

  private stableFirstSelect(
    candidates: RouteChannelCandidate[],
    modelName: string | ((candidate: RouteChannelCandidate) => string),
    downstreamPolicy: DownstreamRoutingPolicy,
    nowMs = Date.now(),
    stableFirstRotationKey?: string,
  ) {
    return this.calculateWeightedSelection(
      candidates,
      modelName,
      downstreamPolicy,
      nowMs,
      'stable_first',
      stableFirstRotationKey,
    ).selected;
  }

  private calculateWeightedSelection(
    candidates: RouteChannelCandidate[],
    modelName: string | ((candidate: RouteChannelCandidate) => string),
    downstreamPolicy: DownstreamRoutingPolicy,
    nowMs = Date.now(),
    selectionMode: WeightedSelectionMode = 'weighted',
    stableFirstRotationKey?: string,
    routingConfig?: string | null,
  ): WeightedSelectionResult {
    if (candidates.length === 0) {
      return {
        selected: null,
        details: [],
        stableSiteCount: 0,
      };
    }

    const { baseWeightFactor, valueScoreFactor, costWeight, balanceWeight, usageWeight } = resolveEffectiveRoutingWeights(routingConfig);
    const resolveModelName = typeof modelName === 'function'
      ? modelName
      : (() => modelName);
    const effectiveCosts = candidates.map((candidate) => resolveEffectiveUnitCost(candidate, resolveModelName(candidate)));
    const runtimeHealthDetails = candidates.map((candidate) => (
      getSiteRuntimeHealthDetails(candidate.site.id, resolveModelName(candidate), nowMs)
    ));
    const channelLoadSnapshots = candidates.map((candidate) => (
      proxyChannelCoordinator.getChannelLoadSnapshot({
        channelId: candidate.channel.id,
        accountExtraConfig: candidate.account.extraConfig,
        accountOauthProvider: candidate.account.oauthProvider,
      })
    ));

    const valueScores = candidates.map((c, i) => {
      const unitCost = effectiveCosts[i].unitCost;
      const balance = c.account.balance || 0;
      const totalUsed = (c.channel.successCount ?? 0) + (c.channel.failCount ?? 0);
      const recentUsage = Math.max(totalUsed, 1);
      return costWeight * (1 / unitCost) + balanceWeight * balance + usageWeight * (1 / recentUsage);
    });

    const maxVS = Math.max(...valueScores, 0.001);
    const minVS = Math.min(...valueScores, 0);
    const range = maxVS - minVS || 1;
    const normalizedVS = valueScores.map((v) => (v - minVS) / range);

    const baseContributions = candidates.map((c, i) => {
      const weight = c.channel.weight ?? 10;
      return (weight + 10) * (baseWeightFactor + normalizedVS[i] * valueScoreFactor);
    });

    // Avoid over-favoring a site that has many tokens/channels for the same route.
    // Site-level total contribution remains comparable, then split across its channels.
    const siteChannelCounts = new Map<number, number>();
    for (const candidate of candidates) {
      siteChannelCounts.set(candidate.site.id, (siteChannelCounts.get(candidate.site.id) || 0) + 1);
    }
    const siteHistoricalHealthMetrics = buildSiteHistoricalHealthMetrics(candidates);
    const getSiteMetrics = (siteId: number) => {
      const siteChannels = siteChannelCounts.get(siteId);
      const siteHistoricalHealth = siteHistoricalHealthMetrics.get(siteId);
      assert(siteChannels && siteHistoricalHealth);
      return { siteChannels, siteHistoricalHealth };
    };

    const contributions = candidates.map((candidate, i) => {
      const { siteChannels, siteHistoricalHealth } = getSiteMetrics(candidate.site.id);
      const runtimeMultiplier = runtimeHealthDetails[i].combinedMultiplier;
      const runtimeLoadMultiplier = resolveChannelRuntimeLoadMultiplier(channelLoadSnapshots[i]);
      if (selectionMode === 'stable_first') {
        const recentSuccessRate = resolveStableFirstSuccessRate(
          runtimeHealthDetails[i],
          siteHistoricalHealth.successRate,
        );
        let contribution = Math.max(1e-4, recentSuccessRate ** 2);
        contribution *= runtimeMultiplier;
        contribution *= runtimeLoadMultiplier;
        return contribution / siteChannels;
      }

      let contribution = baseContributions[i] / siteChannels;
      const downstreamSiteMultiplier = downstreamPolicy.siteWeightMultipliers[candidate.site.id] ?? 1;
      const normalizedDownstreamSiteMultiplier =
        (Number.isFinite(downstreamSiteMultiplier) && downstreamSiteMultiplier > 0)
          ? downstreamSiteMultiplier
          : 1;
      const siteGlobalWeight =
        (candidate.site.globalWeight != null && Number.isFinite(candidate.site.globalWeight) && candidate.site.globalWeight > 0)
          ? candidate.site.globalWeight
          : 1;
      const combinedSiteWeight = siteGlobalWeight * normalizedDownstreamSiteMultiplier;
      if (combinedSiteWeight > 0 && Number.isFinite(combinedSiteWeight)) {
        contribution *= combinedSiteWeight;
      }

      contribution *= runtimeMultiplier;
      contribution *= siteHistoricalHealth.multiplier;
      contribution *= runtimeLoadMultiplier;

      // If upstream price is unknown and we are using fallback unit cost,
      // apply an explicit penalty so raising fallback cost meaningfully lowers probability.
      if (effectiveCosts[i].source === 'fallback') {
        contribution *= 1 / Math.max(1, effectiveCosts[i].unitCost);
      }

      return contribution;
    });

    const totalContribution = contributions.reduce((a, b) => a + b, 0);
    const rankedIndices = candidates.map((_, index) => index)
      .sort((leftIndex, rightIndex) => {
        const contributionDiff = contributions[rightIndex] - contributions[leftIndex];
        if (Math.abs(contributionDiff) > 1e-9) {
          return contributionDiff > 0 ? 1 : -1;
        }
        return this.compareStableFirstCandidates(candidates[leftIndex], candidates[rightIndex]);
      });
    const rankByIndex: number[] = [];
    rankedIndices.forEach((candidateIndex, rank) => {
      rankByIndex[candidateIndex] = rank + 1;
    });
    const stableSiteLeaderIndices = selectionMode === 'stable_first'
      ? this.getStableFirstSiteLeaderIndices(candidates, contributions, rankedIndices)
      : [];
    const details = candidates.map((candidate, i) => {
      const probability = totalContribution > 0 ? contributions[i] / totalContribution : 0;
      const weight = candidate.channel.weight ?? 10;
      const cost = effectiveCosts[i];
      const costSourceText = cost.source === 'observed'
        ? '实测'
        : (cost.source === 'configured' ? '配置' : (cost.source === 'catalog' ? '目录' : '默认'));
      const { siteChannels, siteHistoricalHealth } = getSiteMetrics(candidate.site.id);
      const downstreamSiteMultiplier = downstreamPolicy.siteWeightMultipliers[candidate.site.id] ?? 1;
      const normalizedDownstreamSiteMultiplier =
        (Number.isFinite(downstreamSiteMultiplier) && downstreamSiteMultiplier > 0)
          ? downstreamSiteMultiplier
          : 1;
      const siteGlobalWeight =
        (candidate.site.globalWeight != null && Number.isFinite(candidate.site.globalWeight) && candidate.site.globalWeight > 0)
          ? candidate.site.globalWeight
          : 1;
      const combinedSiteWeight = siteGlobalWeight * normalizedDownstreamSiteMultiplier;
      const siteRuntimeDetail = runtimeHealthDetails[i];
      const siteHistoricalMultiplier = siteHistoricalHealth.multiplier;
      const historicalSuccessRateText = siteHistoricalHealth.successRate == null
        ? '—'
        : `${(siteHistoricalHealth.successRate * 100).toFixed(1)}%`;
      const historicalLatencyText = siteHistoricalHealth.avgLatencyMs == null
        ? '—'
        : `${siteHistoricalHealth.avgLatencyMs}ms`;
      const channelRuntimeLoad = channelLoadSnapshots[i];
      const runtimeHealthText = siteRuntimeDetail.modelKey
        ? `${siteRuntimeDetail.combinedMultiplier.toFixed(2)}（站点=${siteRuntimeDetail.globalMultiplier.toFixed(2)}，模型=${siteRuntimeDetail.modelMultiplier.toFixed(2)}）`
        : `${siteRuntimeDetail.globalMultiplier.toFixed(2)}`;
      const runtimeLoadText = formatChannelRuntimeLoad(channelRuntimeLoad);
      const recentSuccessRateText = `${(siteRuntimeDetail.recentSuccessRate * 100).toFixed(1)}%`;
      const stableFirstSuccessRate = resolveStableFirstSuccessRate(siteRuntimeDetail, siteHistoricalHealth.successRate);
      const stableFirstSuccessRateText = `${(stableFirstSuccessRate * 100).toFixed(1)}%`;
      const stableSiteOrder = this.getStableFirstSiteOrder(candidates, candidate.site.id);
      const reasonPrefix = selectionMode === 'stable_first'
        ? (
          candidates.length === 1
            ? '稳定优先（唯一可用候选'
            : `稳定优先（综合评分第 ${rankByIndex[i]} / ${candidates.length}`
        )
        : (
          candidates.length === 1
            ? '按权重随机（唯一可用候选'
            : '按权重随机'
        );
      const stablePoolText = selectionMode === 'stable_first'
        ? `，轮询顺位=P${stableSiteOrder}`
        : '';
      return {
        candidate,
        probability,
        reason: selectionMode === 'stable_first'
          ? `${reasonPrefix}，近期成功率=${recentSuccessRateText}（样本=${siteRuntimeDetail.recentSampleCount.toFixed(2)}，置信=${siteRuntimeDetail.recentConfidence.toFixed(2)}），回退成功率=${historicalSuccessRateText}，综合近期成功率=${stableFirstSuccessRateText}，运行时健康=${runtimeHealthText}，会话负载=${runtimeLoadText}，同站点通道=${siteChannels}${stablePoolText}，评分占比≈${(probability * 100).toFixed(1)}%）`
          : (
            candidates.length === 1
              ? `${reasonPrefix}，W=${weight}，成本=${costSourceText}:${cost.unitCost.toFixed(6)}，站点权重=${siteGlobalWeight.toFixed(2)}x下游倍率=${normalizedDownstreamSiteMultiplier.toFixed(2)}=${combinedSiteWeight.toFixed(2)}，运行时健康=${runtimeHealthText}，会话负载=${runtimeLoadText}，历史健康=${siteHistoricalMultiplier.toFixed(2)}（成功率=${historicalSuccessRateText}，均延迟=${historicalLatencyText}，样本=${siteHistoricalHealth.totalCalls}），同站点通道=${siteChannels}，概率≈${(probability * 100).toFixed(1)}%）`
              : `按权重随机（W=${weight}，成本=${costSourceText}:${cost.unitCost.toFixed(6)}，站点权重=${siteGlobalWeight.toFixed(2)}x下游倍率=${normalizedDownstreamSiteMultiplier.toFixed(2)}=${combinedSiteWeight.toFixed(2)}，运行时健康=${runtimeHealthText}，会话负载=${runtimeLoadText}，历史健康=${siteHistoricalMultiplier.toFixed(2)}（成功率=${historicalSuccessRateText}，均延迟=${historicalLatencyText}，样本=${siteHistoricalHealth.totalCalls}），同站点通道=${siteChannels}，概率≈${(probability * 100).toFixed(1)}%）`
          ),
      };
    });

    let selected: RouteChannelCandidate;
    if (selectionMode === 'weighted') {
      let rand = Math.random() * totalContribution;
      selected = candidates[candidates.length - 1];
      for (let i = 0; i < candidates.length; i++) {
        rand -= contributions[i];
        if (rand <= 0) {
          selected = candidates[i];
          break;
        }
      }
    } else {
      selected = this.selectStableFirstCandidate(
        candidates,
        contributions,
        rankedIndices,
        stableFirstRotationKey,
      );
    }

    return {
      selected,
      details,
      stableSiteCount: stableSiteLeaderIndices.length,
    };
  }

  private getStableFirstSiteLeaderIndices(
    candidates: RouteChannelCandidate[],
    contributions: number[],
    rankedIndices: number[],
  ): number[] {
    if (rankedIndices.length <= 1) return rankedIndices;

    const siteLeaderIndices: number[] = [];
    const seenSiteIds = new Set<number>();
    for (const index of rankedIndices) {
      const siteId = candidates[index].site.id;
      if (seenSiteIds.has(siteId)) continue;
      seenSiteIds.add(siteId);
      siteLeaderIndices.push(index);
    }

    if (siteLeaderIndices.length <= 1) return siteLeaderIndices;

    const bestContribution = contributions[siteLeaderIndices[0]];
    const stableSiteLeaderIndices = siteLeaderIndices.filter((index) => (
      isContributionCloseToBest(contributions[index], bestContribution)
    ));

    return stableSiteLeaderIndices.length > 0 ? stableSiteLeaderIndices : siteLeaderIndices;
  }

  private selectStableFirstCandidate(
    candidates: RouteChannelCandidate[],
    contributions: number[],
    rankedIndices: number[],
    stableFirstRotationKey?: string,
  ): RouteChannelCandidate {
    const stableSiteLeaderIndices = this.getStableFirstSiteLeaderIndices(candidates, contributions, rankedIndices);

    const orderedSiteLeaderIndices = this.getStableFirstOrderedSiteLeaderIndices(candidates, stableSiteLeaderIndices);
    const lastSelectedSiteId = stableFirstRotationKey
      ? this.stableState.selectedSites.get(stableFirstRotationKey)
      : undefined;
    const lastSelectedIndex = typeof lastSelectedSiteId === 'number'
      ? orderedSiteLeaderIndices.findIndex((index) => candidates[index].site.id === lastSelectedSiteId)
      : -1;
    const selectedSiteLeader = orderedSiteLeaderIndices[lastSelectedIndex >= 0
      ? ((lastSelectedIndex + 1) % orderedSiteLeaderIndices.length)
      : 0];
    return candidates[selectedSiteLeader];
  }
}

export const tokenRouter = new TokenRouter();

export const __tokenRouterTestUtils = {
  resolveMappedModel,
  getStableFirstRotationCacheSize: () => stableFirstLastSelectedSiteByKey.size,
  rememberStableFirstSiteSelectionForKey,
};
