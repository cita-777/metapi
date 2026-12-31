import { pullSseEventsWithDone } from '../transformers/shared/streamEvents.js';
import { asRecord, isRecord } from '../shared/values.js';
import { parseFiniteNumber, roundNonNegativeInteger } from '../shared/numbers.js';
import {
  applyGeminiUsageSummary, normalizeGeminiUsage, readGeminiUsageSummary, type GeminiUsageSummary,
} from '../transformers/gemini/generate-content/usage.js';

export interface ParsedProxyUsage {
  promptTokens: number;
  completionTokens: number;
  totalTokens: number;
  cacheReadTokens: number;
  cacheCreationTokens: number;
  promptTokensIncludeCache: boolean | null;
  // 流中候选与思考、普通提示与工具提示可能分别更新，合并前不能丢掉分项。
  geminiUsage?: GeminiUsageSummary;
  // Chat / Responses 的输出总数已含思考。这里只保留实报明细，不再加到计费数量。
  reasoningTokens?: number;
  // 账单匹配只看上游实际报告的分项。通用计费仍沿用原来的计数和缺省值。
  reportedCache?: { read?: number; creation?: number; includedInPrompt?: boolean | null };
}

const ZERO_USAGE: ParsedProxyUsage = {
  promptTokens: 0,
  completionTokens: 0,
  totalTokens: 0,
  cacheReadTokens: 0,
  cacheCreationTokens: 0,
  promptTokensIncludeCache: null,
  reportedCache: {},
};

const CACHE_READ_KEYS = [
  'cache_read_input_tokens',
  'cacheReadInputTokens',
  'prompt_cache_hit_tokens',
  'promptCacheHitTokens',
  'cached_tokens',
  'cachedTokens',
  'cache_read_tokens',
  'cacheReadTokens',
] as const;

const CACHE_CREATION_KEYS = [
  'cache_creation_input_tokens',
  'cacheCreationInputTokens',
  'cache_creation_tokens',
  'cacheCreationTokens',
] as const;

const USAGE_DIRECT_KEYS = [
  'prompt_tokens',
  'promptTokens',
  'prompt_token_count',
  'promptTokenCount',
  'input_tokens',
  'inputTokens',
  'input_token_count',
  'inputTokenCount',
  'completion_tokens',
  'completionTokens',
  'completion_token_count',
  'completionTokenCount',
  'output_tokens',
  'outputTokens',
  'output_token_count',
  'outputTokenCount',
  'total_tokens',
  'totalTokens',
  'total_token_count',
  'totalTokenCount',
  ...CACHE_READ_KEYS,
  ...CACHE_CREATION_KEYS,
  'claude_cache_creation_5_m_tokens',
  'claudeCacheCreation5mTokens',
  'claude_cache_creation_1_h_tokens',
  'claudeCacheCreation1hTokens',
] as const;

const USAGE_DETAIL_KEYS = [
  'prompt_tokens_details',
  'promptTokensDetails',
  'input_tokens_details',
  'inputTokensDetails',
  'completion_tokens_details',
  'completionTokensDetails',
  'output_tokens_details',
  'outputTokensDetails',
  'cache_creation',
  'cacheCreation',
] as const;

function hasReportedUsage(record: Record<string, unknown>): boolean {
  return USAGE_DIRECT_KEYS.some(key => isReportedCount(record[key])) || USAGE_DETAIL_KEYS.some(key => {
    const details = record[key];
    return isRecord(details) && Object.values(details).some(isReportedCount);
  });
}

function collectUsageCandidates(payload: unknown): Array<Record<string, unknown>> {
  const candidates: Array<Record<string, unknown>> = [];
  const visited = new Set<object>();
  const queue: unknown[] = [];

  const enqueue = (value: unknown) => {
    if (!value || typeof value !== 'object') return;
    queue.push(value);
  };

  // 先读顶层用量，避免正文里的同名字段抢占候选顺序。
  enqueue(payload);
  const root = asRecord(payload);
  if (root) {
    for (const key of ['usage', 'usageMetadata', 'usage_metadata', 'token_usage', 'tokenUsage']) {
      enqueue(root[key]);
    }
  }

  // Guard against unexpectedly deep/large payloads.
  let inspected = 0;
  const MAX_INSPECT = 200;

  while (queue.length > 0 && inspected < MAX_INSPECT) {
    const current = queue.shift();
    inspected += 1;

    if (Array.isArray(current)) {
      for (const item of current) enqueue(item);
      continue;
    }

    if (!isRecord(current)) continue;
    if (visited.has(current)) continue;
    visited.add(current);
    candidates.push(current);

    for (const value of Object.values(current)) {
      enqueue(value);
    }
  }

  return candidates;
}

// 只接受数字和数字字符串。Number([999])、Number(true) 等隐式转换会凭空增加计费量。
function tokenCount(value: unknown) {
  return roundNonNegativeInteger(parseFiniteNumber(value));
}

function firstPositiveInt(record: Record<string, unknown>, keys: readonly string[]): number {
  for (const key of keys) {
    const value = tokenCount(record[key]);
    if (value > 0) return value;
  }
  return 0;
}

function sumNumericFields(value: unknown): number {
  if (!isRecord(value)) return 0;
  return Object.values(value).reduce<number>((sum, item) => sum + tokenCount(item), 0);
}

function detectPromptTokensIncludeCache(record: Record<string, unknown>): boolean | null {
  const hasAnthropicCacheFields = [
    'cache_read_input_tokens',
    'cacheReadInputTokens',
    'cache_creation_input_tokens',
    'cacheCreationInputTokens',
    'cache_creation',
    'cacheCreation',
    'claude_cache_creation_5_m_tokens',
    'claudeCacheCreation5mTokens',
    'claude_cache_creation_1_h_tokens',
    'claudeCacheCreation1hTokens',
  ].some((key) => key in record);
  if (hasAnthropicCacheFields) return false;

  const hasDetailCacheFields = [
    'prompt_tokens_details',
    'promptTokensDetails',
    'input_tokens_details',
    'inputTokensDetails',
    'prompt_cache_hit_tokens',
    'promptCacheHitTokens',
  ].some((key) => key in record);
  if (hasDetailCacheFields) return true;

  return null;
}

function isReportedCount(value: unknown): boolean {
  return (parseFiniteNumber(value) ?? -1) >= 0;
}

function getCacheUsage(record: Record<string, unknown>) {
  const prompt = asRecord(record.prompt_tokens_details);
  const input = asRecord(record.input_tokens_details);
  const promptCamel = asRecord(record.promptTokensDetails);
  const inputCamel = asRecord(record.inputTokensDetails);
  const creation = asRecord(record.cache_creation);
  const creationCamel = asRecord(record.cacheCreation);
  const readDetails = [prompt?.cached_tokens, promptCamel?.cachedTokens, input?.cached_tokens, inputCamel?.cachedTokens];
  const creationDetails = [
    prompt?.cache_creation_tokens, promptCamel?.cacheCreationTokens, input?.cache_creation_tokens, inputCamel?.cacheCreationTokens,
  ];
  const splits = [
    [creation?.ephemeral_5m_input_tokens, creation?.ephemeral_1h_input_tokens],
    [creationCamel?.ephemeral5mInputTokens, creationCamel?.ephemeral1hInputTokens],
    [record.claude_cache_creation_5_m_tokens, record.claude_cache_creation_1_h_tokens],
    [record.claudeCacheCreation5mTokens, record.claudeCacheCreation1hTokens],
  ];
  const cacheReadTokens = firstPositiveInt(record, CACHE_READ_KEYS) || Math.max(...readDetails.map(tokenCount));
  const cacheCreationTokens = firstPositiveInt(record, CACHE_CREATION_KEYS)
    || Math.max(...splits.map(([a, b]) => tokenCount(a) + tokenCount(b)))
    || Math.max(...creationDetails.map(tokenCount));
  const readReported = CACHE_READ_KEYS.some((key) => isReportedCount(record[key])) || readDetails.some(isReportedCount);
  const creationReported = CACHE_CREATION_KEYS.some((key) => isReportedCount(record[key]))
    || creationDetails.some(isReportedCount) || splits.some((pair) => pair.some(isReportedCount));
  return {
    cacheReadTokens,
    cacheCreationTokens,
    reportedCache: {
      read: readReported ? cacheReadTokens : undefined,
      creation: creationReported ? cacheCreationTokens : undefined,
    },
  };
}

function parseUsageRecord(record: Record<string, unknown>) {
  const outputDetails = asRecord(record.completion_tokens_details ?? record.output_tokens_details
    ?? record.completionTokensDetails ?? record.outputTokensDetails);
  const reasoningTokens = parseFiniteNumber(outputDetails?.reasoning_tokens ?? outputDetails?.reasoningTokens);
  let promptTokens = firstPositiveInt(record, [
    'prompt_tokens',
    'promptTokens',
    'prompt_token_count',
    'promptTokenCount',
    'input_tokens',
    'inputTokens',
    'input_token_count',
    'inputTokenCount',
  ]);
  let completionTokens = firstPositiveInt(record, [
    'completion_tokens',
    'completionTokens',
    'completion_token_count',
    'completionTokenCount',
    'output_tokens',
    'outputTokens',
    'output_token_count',
    'outputTokenCount',
  ]);
  let totalTokens = firstPositiveInt(record, [
    'total_tokens',
    'totalTokens',
    'total_token_count',
    'totalTokenCount',
  ]);

  if (promptTokens <= 0) {
    promptTokens = Math.max(
      sumNumericFields(record.prompt_tokens_details),
      sumNumericFields(record.promptTokensDetails),
      sumNumericFields(record.input_tokens_details),
      sumNumericFields(record.inputTokensDetails),
    );
  }

  if (completionTokens <= 0) {
    completionTokens = Math.max(
      sumNumericFields(record.completion_tokens_details),
      sumNumericFields(record.completionTokensDetails),
      sumNumericFields(record.output_tokens_details),
      sumNumericFields(record.outputTokensDetails),
    );
  }

  if (totalTokens <= 0) {
    totalTokens = promptTokens + completionTokens;
  }

  if (promptTokens <= 0 && totalTokens > completionTokens) {
    promptTokens = totalTokens - completionTokens;
  }
  if (completionTokens <= 0 && totalTokens > promptTokens) {
    completionTokens = totalTokens - promptTokens;
  }

  return {
    promptTokens,
    completionTokens,
    totalTokens: Math.max(totalTokens, promptTokens + completionTokens),
    ...getCacheUsage(record),
    ...(reasoningTokens != null && reasoningTokens >= 0 && { reasoningTokens: Math.round(reasoningTokens) }),
    promptTokensIncludeCache: detectPromptTokensIncludeCache(record),
  };
}

export function captureGeminiUsage(geminiUsage: GeminiUsageSummary): {
  parsedUsage: ParsedProxyUsage;
  upstreamUsagePresent: boolean;
} {
  const upstreamUsagePresent = Object.keys(geminiUsage).length > 0;
  if (!upstreamUsagePresent) return { parsedUsage: { ...ZERO_USAGE }, upstreamUsagePresent };
  const { promptTokens, completionTokens, totalTokens, cacheReadTokens, cacheCreationTokens } = normalizeGeminiUsage(geminiUsage);
  return {
    upstreamUsagePresent,
    parsedUsage: {
      promptTokens, completionTokens, totalTokens, cacheReadTokens, cacheCreationTokens,
      promptTokensIncludeCache: true,
      reportedCache: { read: geminiUsage.cachedContentTokenCount },
      geminiUsage,
    },
  };
}

// 补全和嵌入只有一份用量回执。候选、向量和扩展里的同名字段不能参与计费。
export function readDirectUsage(payload: unknown): ParsedProxyUsage | null {
  if (!isRecord(payload)) return null;
  const gemini: GeminiUsageSummary = {};
  if (applyGeminiUsageSummary(gemini, payload)) {
    const { parsedUsage, upstreamUsagePresent } = captureGeminiUsage(gemini);
    return upstreamUsagePresent ? parsedUsage : null;
  }
  for (const record of [payload.usage, payload.token_usage, payload.tokenUsage, payload]) {
    if (isRecord(record) && hasReportedUsage(record)) return selectUsage([record], payload);
  }
  return null;
}

export function parseProxyUsage(payload: unknown): ParsedProxyUsage {
  if (!payload || typeof payload !== 'object') return { ...ZERO_USAGE };
  const geminiUsage = readGeminiUsageSummary(payload);
  if (geminiUsage) return captureGeminiUsage(geminiUsage).parsedUsage;
  return selectUsage(collectUsageCandidates(payload), payload);
}

function selectUsage(candidates: Record<string, unknown>[], root: unknown): ParsedProxyUsage {
  let best = { ...ZERO_USAGE };
  let bestScore = -1;

  for (const candidate of candidates) {
    if (!hasReportedUsage(candidate)) continue;
    const parsed = parseUsageRecord(candidate);
    const score = parsed.totalTokens * 10_000 + parsed.promptTokens + parsed.completionTokens;
    if (parsed.totalTokens === 0 && candidate !== root) {
      // 仅带缓存的嵌套帧不参与通用计费，仍须保留它对账单归属的约束。
      if (bestScore <= 0 && parsed.reasoningTokens !== undefined) best.reasoningTokens = parsed.reasoningTokens;
      const cache = parsed.reportedCache;
      if (bestScore <= 0 && (cache.read != null || cache.creation != null)
        && best.reportedCache?.read == null && best.reportedCache?.creation == null) {
        best.reportedCache = { ...cache, includedInPrompt: parsed.promptTokensIncludeCache };
      }
    } else if (score > bestScore) {
      best = parsed;
      bestScore = score;
    }
  }

  return best;
}

export function hasProxyUsagePayload(payload: unknown): boolean {
  if (!payload || typeof payload !== 'object') return false;
  const geminiUsage = readGeminiUsageSummary(payload);
  if (geminiUsage) return Object.keys(geminiUsage).length > 0;
  const candidates = collectUsageCandidates(payload);
  return candidates.some(hasReportedUsage);
}

export function mergeProxyUsage(base: ParsedProxyUsage, incoming: ParsedProxyUsage): ParsedProxyUsage {
  if (incoming.geminiUsage) {
    return base.geminiUsage
      ? captureGeminiUsage({ ...base.geminiUsage, ...incoming.geminiUsage }).parsedUsage
      : incoming;
  }
  if (base.geminiUsage) return base;

  const baseCacheReadTokens = roundNonNegativeInteger(base.cacheReadTokens);
  const baseCacheCreationTokens = roundNonNegativeInteger(base.cacheCreationTokens);
  const incomingCacheReadTokens = roundNonNegativeInteger(incoming.cacheReadTokens);
  const incomingCacheCreationTokens = roundNonNegativeInteger(incoming.cacheCreationTokens);

  const promptTokens = Math.max(roundNonNegativeInteger(base.promptTokens), roundNonNegativeInteger(incoming.promptTokens));
  const completionTokens = Math.max(roundNonNegativeInteger(base.completionTokens), roundNonNegativeInteger(incoming.completionTokens));
  const totalTokens = Math.max(
    roundNonNegativeInteger(base.totalTokens),
    roundNonNegativeInteger(incoming.totalTokens),
    promptTokens + completionTokens,
  );
  const cacheReadTokens = Math.max(baseCacheReadTokens, incomingCacheReadTokens);
  const cacheCreationTokens = Math.max(baseCacheCreationTokens, incomingCacheCreationTokens);
  const promptTokensIncludeCache = incoming.promptTokensIncludeCache ?? base.promptTokensIncludeCache;
  const mergeReported = (count: number, a?: number, b?: number) => (
    count > 0 || a != null || b != null ? Math.max(count, a ?? 0, b ?? 0) : undefined
  );

  return {
    promptTokens,
    completionTokens,
    totalTokens,
    cacheReadTokens,
    cacheCreationTokens,
    promptTokensIncludeCache: promptTokensIncludeCache ?? null,
    ...((base.reasoningTokens !== undefined || incoming.reasoningTokens !== undefined) && {
      reasoningTokens: Math.max(base.reasoningTokens ?? 0, incoming.reasoningTokens ?? 0),
    }),
    reportedCache: {
      read: mergeReported(cacheReadTokens, base.reportedCache?.read, incoming.reportedCache?.read),
      creation: mergeReported(cacheCreationTokens, base.reportedCache?.creation, incoming.reportedCache?.creation),
      includedInPrompt: incoming.reportedCache?.includedInPrompt ?? base.reportedCache?.includedInPrompt,
    },
  };
}

export function pullSseDataEvents(buffer: string): { events: string[]; rest: string } {
  const { events, rest } = pullSseEventsWithDone(buffer);
  return { events: events.map(({ data }) => data).filter((data) => data && data !== '[DONE]'), rest };
}
