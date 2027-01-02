import { pullSseEventsWithDone } from '../transformers/shared/streamEvents.js';
import { asRecord, isRecord } from '../shared/values.js';
import { parseFiniteNumber } from '../shared/numbers.js';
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

const countFields = {
  prompt: [
    'prompt_tokens', 'promptTokens', 'prompt_token_count', 'promptTokenCount',
    'input_tokens', 'inputTokens', 'input_token_count', 'inputTokenCount',
  ],
  completion: [
    'completion_tokens', 'completionTokens', 'completion_token_count', 'completionTokenCount',
    'output_tokens', 'outputTokens', 'output_token_count', 'outputTokenCount',
  ],
  total: ['total_tokens', 'totalTokens', 'total_token_count', 'totalTokenCount'],
  read: [
    'cache_read_input_tokens', 'cacheReadInputTokens', 'prompt_cache_hit_tokens', 'promptCacheHitTokens',
    'cached_tokens', 'cachedTokens', 'cache_read_tokens', 'cacheReadTokens',
  ],
  creation: [
    'cache_creation_input_tokens', 'cacheCreationInputTokens', 'cache_creation_tokens', 'cacheCreationTokens',
  ],
};

type CountField = keyof typeof countFields;
const fields = new Map<string, CountField | 'inputDetails' | 'outputDetails' | 'cacheDetails' | 'split'>([
  ['prompt_tokens_details', 'inputDetails'], ['promptTokensDetails', 'inputDetails'],
  ['input_tokens_details', 'inputDetails'], ['inputTokensDetails', 'inputDetails'],
  ['completion_tokens_details', 'outputDetails'], ['completionTokensDetails', 'outputDetails'],
  ['output_tokens_details', 'outputDetails'], ['outputTokensDetails', 'outputDetails'],
  ['cache_creation', 'cacheDetails'], ['cacheCreation', 'cacheDetails'],
  ['claude_cache_creation_5_m_tokens', 'split'], ['claudeCacheCreation5mTokens', 'split'],
  ['claude_cache_creation_1_h_tokens', 'split'], ['claudeCacheCreation1hTokens', 'split'],
]);
for (const field of Object.keys(countFields) as CountField[]) {
  for (const key of countFields[field]) fields.set(key, field);
}

// 只接受数字和数字字符串。Number([999])、Number(true) 等隐式转换会凭空增加计费量。
function tokenCount(value: unknown): number | undefined {
  const count = parseFiniteNumber(value);
  return count != null && count >= 0 ? Math.round(count) : undefined;
}

function resolveAliases(record: Record<string, unknown>, field: CountField) {
  for (const key of countFields[field]) {
    const count = tokenCount(record[key]);
    if (count) return count;
  }
  return 0;
}

function sumDetails(value: unknown) {
  if (!isRecord(value)) return undefined;
  let sum: number | undefined;
  for (const name in value) {
    // 兼容缺总数的分项回执，不能把耗时、费用和倍率等其他单位也相加。
    if (!name.endsWith('_tokens') && !name.endsWith('Tokens')) continue;
    const count = tokenCount(value[name]);
    if (count !== undefined) sum = (sum ?? 0) + count;
  }
  return sum;
}

function larger(a: number | undefined, b: number | undefined) {
  if (a == null) return b;
  return b == null ? a : Math.max(a, b);
}

function splitCreation(short: unknown, long: unknown) {
  const a = tokenCount(short);
  const b = tokenCount(long);
  if (a != null || b != null) return (a ?? 0) + (b ?? 0);
}

function parseUsageRecord(record: Record<string, unknown>): ParsedProxyUsage | null {
  let counts: Partial<Record<CountField, number>> | undefined;
  let prompt: number | undefined;
  let completion: number | undefined;
  let cached: number | undefined;
  let created: number | undefined;
  let split: number | undefined;
  let promptTokensIncludeCache: boolean | null = null;
  let hasCreationDetails = false;

  // 大多数流式帧没有用量。按实际字段查找，不为它们构造空读数。
  for (const key in record) {
    const field = fields.get(key);
    if (!field) continue;
    const raw = record[key];
    switch (field) {
      case 'inputDetails': {
        promptTokensIncludeCache ??= true;
        if (!isRecord(raw)) break;
        prompt = larger(prompt, sumDetails(raw));
        const snake = key === 'prompt_tokens_details' || key === 'input_tokens_details';
        cached = larger(cached, tokenCount(snake ? raw.cached_tokens : raw.cachedTokens));
        created = larger(created, tokenCount(snake
          ? raw.cache_write_tokens ?? raw.cache_creation_tokens
          : raw.cacheWriteTokens ?? raw.cacheCreationTokens));
        break;
      }
      case 'outputDetails':
        completion = larger(completion, sumDetails(raw));
        break;
      case 'cacheDetails':
        promptTokensIncludeCache = false;
        if (!isRecord(raw)) break;
        hasCreationDetails ||= sumDetails(raw) != null;
        split = larger(split, key === 'cache_creation'
          ? splitCreation(raw.ephemeral_5m_input_tokens, raw.ephemeral_1h_input_tokens)
          : splitCreation(raw.ephemeral5mInputTokens, raw.ephemeral1hInputTokens));
        break;
      case 'split':
        promptTokensIncludeCache = false;
        split = larger(split, larger(
          splitCreation(record.claude_cache_creation_5_m_tokens, record.claude_cache_creation_1_h_tokens),
          splitCreation(record.claudeCacheCreation5mTokens, record.claudeCacheCreation1hTokens),
        ));
        break;
      default: {
        if (key === 'cache_read_input_tokens' || key === 'cacheReadInputTokens'
          || key === 'cache_creation_input_tokens' || key === 'cacheCreationInputTokens') promptTokensIncludeCache = false;
        else if (key === 'prompt_cache_hit_tokens' || key === 'promptCacheHitTokens') promptTokensIncludeCache ??= true;
        const value = tokenCount(raw);
        if (value == null) break;
        counts ??= { prompt: undefined, completion: undefined, total: undefined, read: undefined, creation: undefined };
        // 同一分项有多个别名时遵守原有优先级，不依赖 JSON 键顺序。
        counts[field] = counts[field] === undefined ? value : resolveAliases(record, field);
      }
    }
  }
  if (!counts && prompt == null && completion == null && split == null && !hasCreationDetails) return null;

  let promptTokens = counts?.prompt || prompt || 0;
  let completionTokens = counts?.completion || completion || 0;
  const total = counts?.total ?? 0;
  const cacheReadTokens = counts?.read || cached || 0;
  const cacheCreationTokens = counts?.creation || split || created || 0;
  // 兼容网关可能额外给出包含缓存的总量。只有差额能覆盖全部缓存时才按此口径反推。
  const separateCache = promptTokensIncludeCache === false ? cacheReadTokens + cacheCreationTokens : 0;
  if (!promptTokens && total > completionTokens) {
    promptTokens = total - completionTokens;
    if (separateCache && promptTokens >= separateCache) promptTokensIncludeCache = true;
  } else if (!completionTokens && total > promptTokens) {
    completionTokens = total - promptTokens;
    if (completionTokens >= separateCache) completionTokens -= separateCache;
  }
  const usage: ParsedProxyUsage = {
    promptTokens, completionTokens, totalTokens: Math.max(total, promptTokens + completionTokens),
    cacheReadTokens, cacheCreationTokens, promptTokensIncludeCache,
    reportedCache: {
      read: counts?.read != null || cached != null ? cacheReadTokens : undefined,
      creation: counts?.creation != null || split != null || created != null ? cacheCreationTokens : undefined,
    },
  };
  if (completion != null) {
    const details = asRecord(record.completion_tokens_details ?? record.output_tokens_details
      ?? record.completionTokensDetails ?? record.outputTokensDetails);
    const reasoning = tokenCount(details?.reasoning_tokens ?? details?.reasoningTokens);
    if (reasoning != null) usage.reasoningTokens = reasoning;
  }
  return usage;
}

interface CapturedUsage {
  parsedUsage: ParsedProxyUsage;
  upstreamUsagePresent: boolean;
  choiceOutputs?: Map<number, number>;
}

export function captureGeminiUsage(geminiUsage: GeminiUsageSummary): CapturedUsage {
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

function readReceipt(value: unknown): ParsedProxyUsage | null {
  if (!isRecord(value)) return null;
  const usage = parseUsageRecord(value);
  if (!usage || usage.totalTokens) return usage;
  // 只报缓存时保留账单匹配依据，不把缓存数当成普通计费量。
  const cache = usage.reportedCache;
  const result = { ...ZERO_USAGE };
  if (usage.reasoningTokens !== undefined) result.reasoningTokens = usage.reasoningTokens;
  if (cache?.read != null || cache?.creation != null) {
    result.reportedCache = { ...cache, includedInPrompt: usage.promptTokensIncludeCache };
  }
  return result;
}

// Gemini 可能逐帧拆分上报。先合并分项，再归一化一次。
type UsageSnapshot = ParsedProxyUsage | GeminiUsageSummary;

function readEnvelope(frame: Record<string, unknown>): UsageSnapshot | null {
  const metadata = frame.usageMetadata ?? frame.usage_metadata;
  if (isRecord(metadata)) {
    const gemini: GeminiUsageSummary = {};
    if (applyGeminiUsageSummary(gemini, frame)) return gemini;
  }
  return readReceipt(frame.usage) ?? readReceipt(frame.token_usage) ?? readReceipt(frame.tokenUsage)
    ?? readReceipt(metadata);
}

function readFrame(frame: Record<string, unknown>): UsageSnapshot | null {
  // 原样转发和协议转换采用相同顺序。Responses 和 message_start 的回执在内层。
  const inner = asRecord(frame.response) ?? asRecord(frame.message);
  if (inner && !Array.isArray(frame.choices) && !Array.isArray(frame.results)) {
    const receipt = readEnvelope(inner);
    if (receipt || inner.usage != null || Array.isArray(inner.candidates)) return receipt;
  }
  return readEnvelope(frame);
}

// 只沿协议回执所在的封装层读取，不遍历生成内容、工具参数、元数据或文档。
function readSnapshot(payload: unknown): UsageSnapshot | null {
  if (Array.isArray(payload) || (isRecord(payload) && Array.isArray(payload.response))) {
    const gemini = readGeminiUsageSummary(payload);
    if (gemini) return gemini;
  }
  if (!isRecord(payload)) return null;
  const direct = readFrame(payload);
  if (direct || Array.isArray(payload.candidates)) return direct;
  if (!Array.isArray(payload.choices) && !Array.isArray(payload.results)
    && (isRecord(payload.data) || isRecord(payload.result) || isRecord(payload.response) || isRecord(payload.error))) {
    const frames = new Set([payload]);
    for (const frame of frames) {
      for (const key of ['data', 'result', 'response', 'error']) {
        const inner = frame[key];
        if (!isRecord(inner) || frames.has(inner)) continue;
        const receipt = readFrame(inner);
        if (receipt) return receipt;
        frames.add(inner);
      }
    }
  }
  if (Array.isArray(payload.results) && isRecord(payload.meta)) {
    const usage = readReceipt(payload.meta.billed_units) ?? readReceipt(payload.meta.tokens);
    if (usage) return usage;
  }
  return parseUsageRecord(payload);
}

function normalizeSnapshot(snapshot: UsageSnapshot | null, previous?: ParsedProxyUsage): ParsedProxyUsage | null {
  if (!snapshot) return null;
  if ('promptTokens' in snapshot) return previous ? mergeProxyUsage(previous, snapshot) : snapshot;
  const merged = previous?.geminiUsage ? { ...previous.geminiUsage, ...snapshot } : snapshot;
  const { parsedUsage, upstreamUsagePresent } = captureGeminiUsage(merged);
  return upstreamUsagePresent ? parsedUsage : null;
}

// 补全和嵌入只有一份用量回执。候选、向量和扩展里的同名字段不能参与计费。
export function readDirectUsage(payload: unknown): ParsedProxyUsage | null {
  if (!isRecord(payload)) return null;
  return normalizeSnapshot(readEnvelope(payload) ?? parseUsageRecord(payload));
}

export function parseProxyUsage(payload: unknown): ParsedProxyUsage {
  return captureProxyUsage(payload).parsedUsage;
}

// 未上报的帧不改变已有读数。明确的零仍是回执。
function captureSnapshot(snapshot: UsageSnapshot | null, previous?: CapturedUsage): CapturedUsage {
  const parsedUsage = normalizeSnapshot(snapshot, previous?.upstreamUsagePresent ? previous.parsedUsage : undefined);
  if (!parsedUsage) return previous ?? { parsedUsage: { ...ZERO_USAGE }, upstreamUsagePresent: false };
  return { parsedUsage, upstreamUsagePresent: true };
}

// Groq 把总回执放在 x_groq.usage。Kimi 各候选共享输入，输出按 index 分开上报。
// 总回执一旦出现就取代候选合计，不能将二者相加。
export function captureChatUsage(
  frame: Record<string, unknown>, previous?: CapturedUsage, receipt: UsageSnapshot | null = readReceipt(frame.usage),
): CapturedUsage {
  const aggregate = receipt ?? readReceipt(asRecord(frame.x_groq)?.usage);
  if (aggregate) return captureSnapshot(aggregate, previous?.choiceOutputs ? undefined : previous);
  if (!Array.isArray(frame.choices) || (previous?.upstreamUsagePresent && !previous.choiceOutputs)) {
    return captureSnapshot(null, previous);
  }
  let current = previous;
  for (const choice of frame.choices) {
    if (!isRecord(choice) || !isRecord(choice.usage)) continue;
    const usage = readReceipt(choice.usage);
    if (!usage) continue;
    const index = choice.index ?? 0;
    if (typeof index !== 'number' || !Number.isSafeInteger(index) || index < 0) continue;
    const outputs = current?.choiceOutputs ?? new Map<number, number>();
    const parsed = current?.upstreamUsagePresent ? mergeProxyUsage(current.parsedUsage, usage) : usage;
    const count = (current?.parsedUsage.completionTokens ?? 0) - (outputs.get(index) ?? 0) + usage.completionTokens;
    outputs.set(index, usage.completionTokens);
    parsed.completionTokens = count;
    parsed.totalTokens = parsed.promptTokens + count;
    current = { parsedUsage: parsed, choiceOutputs: outputs, upstreamUsagePresent: true };
  }
  return captureSnapshot(null, current);
}

export function captureProxyUsage(payload?: unknown, previous?: CapturedUsage): CapturedUsage {
  const snapshot = readSnapshot(payload);
  if (isRecord(payload) && (Array.isArray(payload.choices) || isRecord(payload.x_groq) || (snapshot && previous?.choiceOutputs))) {
    return captureChatUsage(payload, previous, snapshot);
  }
  return captureSnapshot(snapshot, previous);
}

// 原样转发已经定位了回执，不能把回执内的扩展当作另一份响应。
export function captureUsageRecord(receipt: unknown, previous: CapturedUsage) {
  return isRecord(receipt) ? captureSnapshot(parseUsageRecord(receipt), previous) : previous;
}

function mergeReported(count: number, a?: number, b?: number) {
  return count > 0 || a != null || b != null ? Math.max(count, a ?? 0, b ?? 0) : undefined;
}

export function mergeProxyUsage(base: ParsedProxyUsage, incoming: ParsedProxyUsage): ParsedProxyUsage {
  if (incoming.geminiUsage) {
    return base.geminiUsage
      ? captureGeminiUsage({ ...base.geminiUsage, ...incoming.geminiUsage }).parsedUsage
      : incoming;
  }
  if (base.geminiUsage) return base;

  // 两端都是已解析的非负整数。只合并快照，不再次转换上游字段。
  const promptTokens = Math.max(base.promptTokens, incoming.promptTokens);
  const completionTokens = Math.max(base.completionTokens, incoming.completionTokens);
  const totalTokens = Math.max(base.totalTokens, incoming.totalTokens, promptTokens + completionTokens);
  const cacheReadTokens = Math.max(base.cacheReadTokens, incoming.cacheReadTokens);
  const cacheCreationTokens = Math.max(base.cacheCreationTokens, incoming.cacheCreationTokens);
  const usage: ParsedProxyUsage = {
    promptTokens,
    completionTokens,
    totalTokens,
    cacheReadTokens,
    cacheCreationTokens,
    promptTokensIncludeCache: incoming.promptTokensIncludeCache ?? base.promptTokensIncludeCache,
    reportedCache: {
      read: mergeReported(cacheReadTokens, base.reportedCache?.read, incoming.reportedCache?.read),
      creation: mergeReported(cacheCreationTokens, base.reportedCache?.creation, incoming.reportedCache?.creation),
      includedInPrompt: incoming.reportedCache?.includedInPrompt ?? base.reportedCache?.includedInPrompt,
    },
  };
  if (base.reasoningTokens !== undefined || incoming.reasoningTokens !== undefined) {
    usage.reasoningTokens = Math.max(base.reasoningTokens ?? 0, incoming.reasoningTokens ?? 0);
  }
  return usage;
}

export function pullSseDataEvents(buffer: string): { events: string[]; rest: string } {
  const { events, rest } = pullSseEventsWithDone(buffer);
  return { events: events.map(({ data }) => data).filter((data) => data && data !== '[DONE]'), rest };
}
