import { normalizePlatformAlias } from '../../shared/platformIdentity.js';
import { coerceFiniteNumber, parseFiniteNumber, roundNonNegativeInteger } from '../shared/numbers.js';
import { sleep } from '../shared/async.js';
import { isMaskedTokenValue } from '../shared/maskedToken.js';
import type { ParsedProxyUsage } from './proxyUsageParser.js';
import { normalizeRatio, roundCost } from './pricingMath.js';
import { stripTrailingSlashes } from '../../shared/urlNormalization.js';
import { fetch } from 'undici';
import { resolvePlatformUserId } from './accountExtraConfig.js';
import { prefersNewApiSessionCookie } from './platforms/newApiProtocol.js';
import { readNewApiPanelJson } from './platforms/newApiShield.js';
import { withSiteRecordProxyRequestInit } from './siteProxy.js';

const SELF_LOG_FETCH_TIMEOUT_MS = 8_000;
const SELF_LOG_PAGE_SIZE = 20;
const MATCH_LOOKBACK_MS = 25_000;
const MATCH_LOOKAHEAD_MS = 120_000;
const MATCH_MAX_CREATED_DELTA_MS = 90_000;
const MATCH_MAX_LATENCY_DELTA_MS = 12_000;
const SUB2API_END_TOLERANCE_MS = 5_000;
const SUB2API_DURATION_TOLERANCE_MS = 2_000;
const SUB2API_RECHECK_MS = 150;
const SUB2API_RECHECK_TIMEOUT_MS = 1_000;
const SUB2API_CLAIM_LIMIT = 16_384;
const QUOTA_PER_UNIT = 500_000;

type ProxyUsage = Pick<ParsedProxyUsage, 'promptTokens' | 'completionTokens' | 'totalTokens'>;

interface ProxyUsageFallbackInput {
  site: {
    url: string;
    platform: string;
    apiKey?: string | null;
    useSystemProxy?: boolean | null;
    proxyUrl?: string | null;
  };
  account: {
    accessToken?: string | null;
    apiToken?: string | null;
    username?: string | null;
    extraConfig?: string | null;
    platformUserId?: number | null;
  };
  tokenValue?: string | null;
  tokenName?: string | null;
  modelName: string;
  requestStartedAtMs: number;
  requestEndedAtMs: number;
  localLatencyMs: number;
  upstreamUsagePresent: boolean;
  streamEnded?: boolean;
  clientRequestId?: string;
  usage: ProxyUsage & Partial<ParsedProxyUsage>;
}

export interface ProxyUsageFallbackResult extends ProxyUsage {
  recoveredFromSelfLog: boolean;
  estimatedCostFromQuota: number | null;
  selfLogBillingMeta: SelfLogBillingMeta | null;
  usageSource: 'upstream' | 'self-log' | 'unknown';
}

export interface SelfLogBillingMeta {
  modelRatio: number;
  nonInputModelRatio?: number;
  completionRatio: number;
  cacheRatio: number;
  cacheCreationRatio: number;
  groupRatio: number;
  cacheReadTokens: number;
  cacheCreationTokens: number;
  promptTokensIncludeCache: boolean;
}

export interface SelfLogItem {
  id?: string;
  requestId?: string;
  modelName: string;
  tokenName: string;
  tokenValue?: string;
  promptTokens: number;
  completionTokens: number;
  totalTokens: number;
  quota: number;
  recoveredCost?: number;
  createdAtMs: number;
  requestTimeMs: number;
  billingMeta: SelfLogBillingMeta | null;
}

interface SelfLogMatchInput extends Pick<ProxyUsageFallbackInput,
  'modelName' | 'tokenName' | 'tokenValue' | 'requestStartedAtMs' | 'requestEndedAtMs' | 'localLatencyMs' | 'clientRequestId'
> {
  sub2api?: boolean;
  usage?: ProxyUsageFallbackInput['usage'];
}

function toTimestampMs(value: unknown): number {
  if (typeof value === 'number' && Number.isFinite(value)) {
    if (value > 1_000_000_000_000) return Math.round(value);
    if (value > 1_000_000_000) return Math.round(value * 1000);
    return 0;
  }

  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (!trimmed) return 0;

    const numeric = Number(trimmed);
    if (Number.isFinite(numeric)) {
      return toTimestampMs(numeric);
    }

    const parsed = Date.parse(trimmed);
    return Number.isNaN(parsed) ? 0 : parsed;
  }

  return 0;
}

function normalizeUsage(usage: ProxyUsage): ProxyUsage {
  const promptTokens = roundNonNegativeInteger(usage.promptTokens);
  const completionTokens = roundNonNegativeInteger(usage.completionTokens);
  const totalTokensRaw = roundNonNegativeInteger(usage.totalTokens);
  const totalTokens = totalTokensRaw > 0 ? totalTokensRaw : (promptTokens + completionTokens);
  return {
    promptTokens,
    completionTokens,
    totalTokens,
  };
}

function isUsageMissing(usage: ProxyUsage): boolean {
  return usage.promptTokens <= 0 && usage.completionTokens <= 0 && usage.totalTokens <= 0;
}

export function shouldLookupSelfLog(
  platform: string,
  usage: ProxyUsage,
  upstreamUsagePresent?: boolean,
): boolean {
  const normalizedPlatform = normalizePlatformAlias(platform);
  if (normalizedPlatform === 'sub2api') return true;
  if (normalizedPlatform !== 'new-api') return false;
  const normalizedUsage = normalizeUsage(usage);
  const hasUpstreamUsage = upstreamUsagePresent ?? !isUsageMissing(normalizedUsage);
  return !hasUpstreamUsage;
}

function getArrayNode(value: unknown): unknown[] | null {
  if (Array.isArray(value)) return value;
  if (!value || typeof value !== 'object') return null;

  const record = value as Record<string, unknown>;
  if (Array.isArray(record.data)) return record.data;
  if (Array.isArray(record.items)) return record.items;
  return null;
}

function modelNameMatches(left: string, right: string): boolean {
  const normalizedLeft = left.trim().toLowerCase();
  const normalizedRight = right.trim().toLowerCase();
  if (!normalizedLeft || !normalizedRight) return false;
  if (normalizedLeft === normalizedRight) return true;
  if (normalizedLeft.endsWith(`/${normalizedRight}`)) return true;
  if (normalizedRight.endsWith(`/${normalizedLeft}`)) return true;

  const leftTail = normalizedLeft.split('/').pop() || '';
  const rightTail = normalizedRight.split('/').pop() || '';
  return !!leftTail && leftTail === rightTail;
}

function normalizeTokenMatchValue(value: string | null | undefined): string {
  return value?.trim() ?? '';
}

function getPayloadList(payload: unknown): unknown[] | null {
  const candidates = [
    payload,
    (payload as any)?.data,
    (payload as any)?.data?.data,
    (payload as any)?.data?.items,
    (payload as any)?.items,
  ];

  for (const candidate of candidates) {
    const list = getArrayNode(candidate);
    if (list) return list;
  }

  return null;
}

function mapSelfLogItem(raw: unknown, sub2api: boolean): SelfLogItem | null {
  if (!raw || typeof raw !== 'object') return null;
  const row = raw as Record<string, unknown>;

  const modelName = String(row.model_name ?? row.modelName ?? row.model ?? '').trim();
  if (!modelName) return null;

  const rawInput = row.prompt_tokens ?? row.promptTokens ?? row.input_tokens ?? row.inputTokens;
  const rawOutput = row.completion_tokens ?? row.completionTokens ?? row.output_tokens ?? row.outputTokens;
  if (sub2api && [rawInput, rawOutput].some((value) => (parseFiniteNumber(value) ?? -1) < 0)) return null;
  const promptTokens = roundNonNegativeInteger(rawInput);
  const completionTokens = roundNonNegativeInteger(rawOutput);
  const billingMeta = sub2api
    ? parseSub2ApiBillingMeta(row, promptTokens, completionTokens)
    : parseSelfLogBillingMeta(row.other);
  // Sub2API 的 input_tokens 已扣掉读写缓存，先统一到含缓存的口径。
  const inputTokens = sub2api && billingMeta
    ? promptTokens + billingMeta.cacheReadTokens + billingMeta.cacheCreationTokens
    : promptTokens;
  const totalTokensRaw = roundNonNegativeInteger(row.total_tokens ?? row.totalTokens);
  const totalTokens = !sub2api && totalTokensRaw > 0 ? totalTokensRaw : (inputTokens + completionTokens);
  const createdAtMs = toTimestampMs(row.created_at ?? row.createdAt);
  if (createdAtMs <= 0) return null;
  // Sub2API 的 total_cost 是倍率前金额，不能当作实际扣费。
  const recoveredCost = sub2api
    ? parseFiniteNumber(row.actual_cost ?? row.actualCost)
    : roundCost(coerceFiniteNumber(row.actual_cost ?? row.actualCost ?? row.total_cost ?? row.totalCost));
  const rawApiKey = row.api_key ?? row.apiKey;
  const apiKeyRecord = rawApiKey && typeof rawApiKey === 'object'
    ? rawApiKey as Record<string, unknown>
    : null;
  const tokenName = String(
    row.token_name
      ?? row.tokenName
      ?? apiKeyRecord?.name
      ?? '',
  ).trim();
  const tokenValue = normalizeTokenMatchValue(
    typeof apiKeyRecord?.key === 'string' ? apiKeyRecord.key : '',
  );
  const requestTimeMs = roundNonNegativeInteger(
    row.request_time
      ?? row.requestTime
      ?? row.duration_ms
      ?? row.durationMs,
  );

  return {
    ...(sub2api ? { id: String(row.id ?? ''), requestId: String(row.request_id ?? row.requestId ?? '') } : {}),
    modelName,
    tokenName,
    ...(tokenValue ? { tokenValue } : {}),
    promptTokens: inputTokens,
    completionTokens,
    totalTokens,
    quota: sub2api ? 0 : roundNonNegativeInteger(row.quota),
    ...(recoveredCost !== undefined && (recoveredCost > 0 || (sub2api && recoveredCost === 0)) ? { recoveredCost } : {}),
    createdAtMs,
    requestTimeMs,
    billingMeta,
  };
}

function parseSub2ApiBillingMeta(
  row: Record<string, unknown>, inputTokens: number, outputTokens: number,
): SelfLogBillingMeta {
  const cacheReadTokens = roundNonNegativeInteger(row.cache_read_tokens ?? row.cacheReadTokens);
  const cacheCreationTokens = roundNonNegativeInteger(row.cache_creation_tokens ?? row.cacheCreationTokens);
  // 分项费用为应用分组倍率之前的金额。换算到共享计价器的基准价（每百万输入 2 美元）。
  const unitPrice = (cost: unknown, tokens: number, fallback: number) => {
    const amount = parseFiniteNumber(cost);
    return tokens > 0 && amount != null && amount >= 0 ? amount / tokens : fallback;
  };
  const inputPrice = unitPrice(row.input_cost, inputTokens, 1 / QUOTA_PER_UNIT);
  // 输入免费时，输出和缓存仍可收费。仅这些分项使用标准单价作倍率分母。
  const ratioBase = inputPrice === 0 ? 1 / QUOTA_PER_UNIT : inputPrice;
  const ratio = (cost: unknown, tokens: number) => unitPrice(cost, tokens, inputPrice) / ratioBase;
  return {
    modelRatio: inputPrice * QUOTA_PER_UNIT,
    ...(inputPrice === 0 ? { nonInputModelRatio: 1 } : {}),
    completionRatio: ratio(row.output_cost, outputTokens),
    cacheRatio: ratio(row.cache_read_cost, cacheReadTokens),
    cacheCreationRatio: ratio(row.cache_creation_cost, cacheCreationTokens),
    groupRatio: normalizeRatio(row.rate_multiplier ?? row.rateMultiplier, 1),
    cacheReadTokens,
    cacheCreationTokens,
    promptTokensIncludeCache: true,
  };
}

function parseSelfLogBillingMeta(rawOther: unknown): SelfLogBillingMeta | null {
  let payload = rawOther;
  if (typeof rawOther === 'string') {
    const trimmed = rawOther.trim();
    if (!trimmed) return null;
    try {
      payload = JSON.parse(trimmed);
    } catch {
      return null;
    }
  }

  if (!payload || typeof payload !== 'object') return null;
  const other = payload as Record<string, unknown>;

  const modelRatio = normalizeRatio(other.model_ratio ?? other.modelRatio, 1);
  const completionRatio = normalizeRatio(
    other.completion_ratio ?? other.completionRatio,
    1,
  );
  const cacheRatio = normalizeRatio(
    other.cache_ratio ?? other.cacheRatio,
    1,
  );
  const cacheCreationRatio = normalizeRatio(
    other.cache_creation_ratio
      ?? other.cacheCreationRatio
      ?? other.create_cache_ratio
      ?? other.createCacheRatio,
    1,
  );
  const groupRatio = normalizeRatio(other.group_ratio ?? other.groupRatio, 1);
  const cacheReadTokens = roundNonNegativeInteger(
    other.cache_tokens ?? other.cacheTokens ?? other.cache_read_tokens ?? other.cacheReadTokens,
  );
  const cacheCreationTokens = roundNonNegativeInteger(
    other.cache_creation_tokens
      ?? other.cacheCreationTokens
      ?? other.create_cache_tokens
      ?? other.createCacheTokens,
  );

  const hasMeaningfulData = (
    cacheReadTokens > 0
    || cacheCreationTokens > 0
    || modelRatio !== 1
    || completionRatio !== 1
    || cacheRatio !== 1
    || cacheCreationRatio !== 1
    || groupRatio !== 1
  );
  if (!hasMeaningfulData) return null;

  return {
    modelRatio,
    completionRatio,
    cacheRatio,
    cacheCreationRatio,
    groupRatio,
    cacheReadTokens,
    cacheCreationTokens,
    promptTokensIncludeCache: true,
  };
}

function buildTokenCandidates(input: ProxyUsageFallbackInput): string[] {
  const candidates = [
    input.account.accessToken,
    input.tokenValue,
    input.account.apiToken,
  ]
    .map((value) => (typeof value === 'string' ? value.trim() : ''))
    .filter(Boolean);
  return Array.from(new Set(candidates));
}

function resolveSelfLogUserId(input: ProxyUsageFallbackInput): number | undefined {
  const direct = roundNonNegativeInteger(input.account.platformUserId);
  if (direct > 0) return direct;
  return resolvePlatformUserId(input.account.extraConfig, input.account.username);
}

async function fetchSelfLogPayload(
  baseUrl: string, token: string, input: ProxyUsageFallbackInput, timeoutMs: number,
): Promise<unknown> {
  const controller = new AbortController();
  const timeoutHandle = setTimeout(() => {
    controller.abort();
  }, timeoutMs);

  try {
    const platform = normalizePlatformAlias(input.site.platform);
    if (platform === 'sub2api') {
      const query = new URLSearchParams({
        page: '1',
        page_size: String(SELF_LOG_PAGE_SIZE),
        model: input.modelName,
      });
      const response = await fetch(`${baseUrl}/api/v1/usage?${query.toString()}`, withSiteRecordProxyRequestInit(input.site, {
        method: 'GET',
        headers: {
          Authorization: `Bearer ${token}`,
        },
        signal: controller.signal,
      }));

      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }

      const text = await response.text();
      if (!text.trim()) return null;

      try {
        return JSON.parse(text);
      } catch {
        return null;
      }
    }

    const query = `p=0&page=1&page_size=${SELF_LOG_PAGE_SIZE}&size=${SELF_LOG_PAGE_SIZE}&order=-created_at`;
    const url = `${baseUrl}/api/log/self?${query}`;
    const userId = resolveSelfLogUserId(input);
    return await readNewApiPanelJson(url, token, {
      signal: controller.signal,
      preferSessionCookie: prefersNewApiSessionCookie(token),
      headers: userId ? { 'New-Api-User': String(userId) } : {},
      prepare: (options) => withSiteRecordProxyRequestInit(input.site, options),
    });
  } finally {
    clearTimeout(timeoutHandle);
  }
}

async function fetchSelfLogMatch(input: ProxyUsageFallbackInput, matchInput: SelfLogMatchInput): Promise<SelfLogItem | null> {
  const baseUrl = stripTrailingSlashes(input.site.url);
  const { sub2api } = matchInput;
  let deadline = Date.now() + SELF_LOG_FETCH_TIMEOUT_MS;
  async function readPage(token: string) {
    const remaining = sub2api ? deadline - Date.now() : SELF_LOG_FETCH_TIMEOUT_MS;
    if (remaining <= 0) return null;
    try {
      const rows = getPayloadList(await fetchSelfLogPayload(baseUrl, token, input, remaining));
      return rows && extractSelfLogItems(rows, sub2api);
    } catch (error) {
      console.warn('[proxy-usage] 上游用量日志查询失败', error);
      return null;
    }
  }

  const retryTokens: string[] = [];
  let items: SelfLogItem[] = [];
  const key = (item: SelfLogItem) => sub2ApiLogKey(baseUrl, item);
  const claim = (item: SelfLogItem) => claimSub2ApiLog(key(item));
  const claimWithCost = (item: SelfLogItem) => item.recoveredCost != null && claim(item);
  for (const token of buildTokenCandidates(input)) {
    const page = await readPage(token);
    if (!page) continue;
    if (!page.length) {
      // 空页只说明这个凭据暂时没有记录。后续凭据和补查共享短时限，不按凭据叠加。
      if (sub2api) {
        retryTokens.push(token);
        const budget = SUB2API_RECHECK_TIMEOUT_MS + (input.streamEnded ? SUB2API_RECHECK_MS : 0);
        deadline = Math.min(deadline, Date.now() + budget);
      }
      continue;
    }
    if (!sub2api) return findBestSelfLogMatch(page, matchInput);
    items = page;
    const matched = findBestSelfLogMatch(items, matchInput, claimWithCost);
    if (matched) return matched;
    retryTokens.unshift(token);
    break;
  }

  // 异步写入可能晚于转发完成。流结束后只等一次，优先补查已返回记录的凭据。
  if (input.streamEnded && retryTokens.length && deadline - Date.now() > SUB2API_RECHECK_MS) {
    await sleep(SUB2API_RECHECK_MS);
    deadline = Math.min(deadline, Date.now() + SUB2API_RECHECK_TIMEOUT_MS);
    for (const token of retryTokens) {
      const page = await readPage(token);
      if (!page?.length) continue;
      // 仅替换同一笔已补齐费用的旧记录。翻页挤走的其他候选仍参与消歧。
      const completed = new Set(page.filter((item) => item.recoveredCost != null).map(key));
      items = items.filter((item) => item.recoveredCost != null || !completed.has(key(item))).concat(page);
      const matched = findBestSelfLogMatch(items, matchInput, claimWithCost);
      if (matched) return matched;
    }
  }
  // 费用仍缺失时，只有本地缺用量的请求会实际采用账单的 token 数。
  return !matchInput.usage && items.length ? findBestSelfLogMatch(items, matchInput, claim) : null;
}

export function extractSelfLogItems(payload: unknown, sub2api = false): SelfLogItem[] {
  const rows = getPayloadList(payload) ?? [];
  const items = rows
    .map((row) => mapSelfLogItem(row, sub2api))
    .filter((item): item is SelfLogItem => item !== null)
    .sort((a, b) => b.createdAtMs - a.createdAtMs);

  return items;
}

function sub2ApiLogKey(baseUrl: string, item: SelfLogItem): string {
  const identity = item.id || item.requestId || [
    item.modelName, item.createdAtMs, item.requestTimeMs, item.promptTokens, item.completionTokens,
    item.billingMeta?.cacheReadTokens, item.billingMeta?.cacheCreationTokens,
  ];
  return JSON.stringify([baseUrl, identity]);
}

// 同一面板的并发查询会读到相同的页。检查和登记之间不能 await，也不保留令牌或账单正文。
const claimedSub2ApiLogs = new Map<string, number>();
function claimSub2ApiLog(key: string): boolean {
  const now = Date.now();
  for (const [claimedKey, expires] of claimedSub2ApiLogs) {
    if (expires > now) break;
    claimedSub2ApiLogs.delete(claimedKey);
  }
  if (claimedSub2ApiLogs.has(key) || claimedSub2ApiLogs.size >= SUB2API_CLAIM_LIMIT) return false;
  claimedSub2ApiLogs.set(key, now + 2 * MATCH_MAX_CREATED_DELTA_MS + SELF_LOG_FETCH_TIMEOUT_MS);
  return true;
}

function matchesSub2ApiUsage(item: SelfLogItem, input: SelfLogMatchInput): boolean {
  const delta = Math.abs(item.createdAtMs - input.requestEndedAtMs);
  const usage = input.usage;
  if (!usage) {
    // 面板只计上游处理时间。本地还包括等待、重试和转发，不能给上游耗时设对称下限。
    return delta <= SUB2API_END_TOLERANCE_MS && item.requestTimeMs > 0
      && item.requestTimeMs <= input.localLatencyMs + SUB2API_DURATION_TOLERANCE_MS;
  }
  if (delta > MATCH_MAX_CREATED_DELTA_MS || usage.completionTokens !== item.completionTokens) return false;
  const reported = usage.reportedCache ?? { read: usage.cacheReadTokens, creation: usage.cacheCreationTokens };
  if (isUsageMissing(usage) && !reported.read && !reported.creation) return item.totalTokens === 0;
  const read = item.billingMeta?.cacheReadTokens ?? 0;
  const created = item.billingMeta?.cacheCreationTokens ?? 0;
  if (reported.read != null && reported.read !== read) return false;
  if (reported.creation != null && reported.creation !== created) return false;
  const included = usage.promptTokensIncludeCache ?? reported.includedInPrompt;
  return (included !== false && usage.promptTokens === item.promptTokens)
    || (included !== true && usage.promptTokens === item.promptTokens - read - created);
}

export function findBestSelfLogMatch(
  items: SelfLogItem[], input: SelfLogMatchInput, claim: (item: SelfLogItem) => boolean = () => true,
): SelfLogItem | null {
  const requestedModel = input.modelName.trim();
  if (!requestedModel || items.length === 0) return null;

  const windowStart = input.requestStartedAtMs - MATCH_LOOKBACK_MS;
  const windowEnd = input.requestEndedAtMs + MATCH_LOOKAHEAD_MS;
  let candidates = items.filter((item) => (
    modelNameMatches(item.modelName, requestedModel)
    && item.createdAtMs >= windowStart
    && item.createdAtMs <= windowEnd
    && (item.totalTokens > 0 || item.quota > 0 || item.requestTimeMs > 0 || (input.sub2api && item.recoveredCost != null))
  ));
  if (candidates.length === 0) return null;

  const tokenValue = normalizeTokenMatchValue(input.tokenValue);
  const tokenName = input.tokenName?.trim().toLowerCase();
  if (input.sub2api) {
    const requestId = input.clientRequestId && `client:${input.clientRequestId}`;
    if (requestId && candidates.some((item) => item.requestId?.startsWith('client:'))) {
      candidates = candidates.filter((item) => item.requestId === requestId);
    }
    candidates = candidates.filter((item) => {
      if (!matchesSub2ApiUsage(item, input)) return false;
      if (tokenValue && item.tokenValue && !isMaskedTokenValue(item.tokenValue)) return item.tokenValue === tokenValue;
      if (tokenName && item.tokenName) return item.tokenName.toLowerCase() === tokenName;
      return !!input.usage || (!!requestId && requestId === item.requestId);
    });
    const [first] = candidates;
    // 同时完成的请求不能靠排序或耗时猜测。只有结算结果等价时才可互换。
    if (!first || candidates.some((item) => item.recoveredCost !== first.recoveredCost
      || item.promptTokens !== first.promptTokens || item.completionTokens !== first.completionTokens
      || JSON.stringify(item.billingMeta) !== JSON.stringify(first.billingMeta))) return null;
    return candidates.find(claim) ?? null;
  }

  if (tokenValue) {
    const tokenValueMatched = candidates.filter((item) => normalizeTokenMatchValue(item.tokenValue) === tokenValue);
    if (tokenValueMatched.length > 0) {
      candidates = tokenValueMatched;
    }
  }

  if (tokenName) {
    const tokenMatched = candidates.filter((item) => item.tokenName.trim().toLowerCase() === tokenName);
    if (tokenMatched.length > 0) {
      candidates = tokenMatched;
    }
  }

  let best: SelfLogItem | null = null;
  let bestScore = Number.POSITIVE_INFINITY;

  for (const candidate of candidates) {
    const createdAtDelta = Math.abs(candidate.createdAtMs - input.requestEndedAtMs);
    const latencyDelta = (input.localLatencyMs > 0 && candidate.requestTimeMs > 0)
      ? Math.abs(candidate.requestTimeMs - input.localLatencyMs)
      : 0;
    const score = createdAtDelta + (latencyDelta * 2);

    if (score < bestScore) {
      best = candidate;
      bestScore = score;
    }
  }

  if (!best) return null;

  const createdDelta = Math.abs(best.createdAtMs - input.requestEndedAtMs);
  if (createdDelta > MATCH_MAX_CREATED_DELTA_MS) return null;

  if (input.localLatencyMs > 0 && best.requestTimeMs > 0) {
    const latencyDelta = Math.abs(best.requestTimeMs - input.localLatencyMs);
    if (latencyDelta > MATCH_MAX_LATENCY_DELTA_MS) return null;
  }

  return best;
}

function toQuotaCost(quota: number): number {
  return roundCost(roundNonNegativeInteger(quota) / QUOTA_PER_UNIT);
}

export async function resolveProxyUsageWithSelfLogFallback(
  input: ProxyUsageFallbackInput,
): Promise<ProxyUsageFallbackResult> {
  const normalizedUsage = normalizeUsage(input.usage);
  const hasUpstreamUsage = input.upstreamUsagePresent ?? !isUsageMissing(normalizedUsage);
  const fallbackUsageSource = hasUpstreamUsage ? 'upstream' : 'unknown';
  const fallback: ProxyUsageFallbackResult = {
    ...normalizedUsage,
    recoveredFromSelfLog: false,
    estimatedCostFromQuota: null,
    selfLogBillingMeta: null,
    usageSource: fallbackUsageSource,
  };

  if (!shouldLookupSelfLog(input.site.platform, normalizedUsage, hasUpstreamUsage)) {
    return fallback;
  }

  try {
    const sub2api = normalizePlatformAlias(input.site.platform) === 'sub2api';
    const matched = await fetchSelfLogMatch(input, {
      ...input,
      sub2api,
      usage: hasUpstreamUsage ? { ...input.usage, ...normalizedUsage } : undefined,
    });

    if (!matched) return fallback;

    const normalizedMatched = normalizeUsage(matched);
    const useMatchedTokens = sub2api || !isUsageMissing(normalizedMatched);
    const preserveUsage = sub2api && hasUpstreamUsage;
    const selfLogBillingMeta = preserveUsage && matched.billingMeta ? {
      ...matched.billingMeta,
      promptTokensIncludeCache: input.usage.promptTokensIncludeCache ?? (normalizedUsage.promptTokens === matched.promptTokens),
    } : matched.billingMeta;

    return {
      ...(useMatchedTokens && !preserveUsage ? normalizedMatched : normalizedUsage),
      recoveredFromSelfLog: true,
      estimatedCostFromQuota: matched.recoveredCost ?? (matched.quota > 0 ? toQuotaCost(matched.quota) : null),
      selfLogBillingMeta,
      usageSource: useMatchedTokens ? 'self-log' : fallbackUsageSource,
    };
  } catch (error) {
    console.warn('[proxy-usage] 从上游日志恢复用量失败', error);
    return fallback;
  }
}
