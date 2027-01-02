import { parseFiniteNumber } from '../../../shared/numbers.js';
import { isRecord } from '../../../shared/values.js';
import { createEmptyNormalizedUsage, mergeNormalizedUsage, type NormalizedUsage } from '../../shared/normalized.js';

export const geminiTokenFields = [
  ['promptTokenCount', 'prompt_token_count'],
  ['toolUsePromptTokenCount', 'tool_use_prompt_token_count'],
  ['candidatesTokenCount', 'candidates_token_count'],
  ['thoughtsTokenCount', 'thoughts_token_count'],
  ['cachedContentTokenCount', 'cached_content_token_count'],
  ['totalTokenCount', 'total_token_count'],
] as const;

export type GeminiUsageSummary = Partial<Record<typeof geminiTokenFields[number][0], number>>;

const fieldNames = new Map<string, keyof GeminiUsageSummary>();
for (const [key, alias] of geminiTokenFields) {
  fieldNames.set(key, key);
  fieldNames.set(alias, key);
}

// Gemini 按分项上报累计快照。只替换实际出现的有效计数，保留显式的零。
export function applyGeminiUsageSummary(usage: GeminiUsageSummary, payload: unknown): boolean {
  if (!isRecord(payload)) return false;
  const metadata = payload.usageMetadata === undefined ? payload.usage_metadata : payload.usageMetadata;
  if (!isRecord(metadata)) return false;
  let recognized = false;
  for (const name in metadata) {
    const key = fieldNames.get(name);
    if (!key || (key !== name && metadata[key] !== undefined)) continue;
    const raw = metadata[name];
    if (raw === undefined) continue;
    recognized = true;
    const value = parseFiniteNumber(raw);
    if (value !== undefined && value >= 0) usage[key] = Math.round(value);
  }
  return recognized;
}

// 空快照表示 Gemini 没有上报用量，不能再到候选、工具参数里找计数。
export function readGeminiUsageSummary(payload: unknown): GeminiUsageSummary | undefined {
  const inner = isRecord(payload) && Array.isArray(payload.response) ? payload.response : payload;
  const summary: GeminiUsageSummary = {};
  let gemini = false;
  for (const frame of Array.isArray(inner) ? inner : [inner]) {
    if (!isRecord(frame)) continue;
    const item = isRecord(frame.response) ? frame.response : frame;
    if (applyGeminiUsageSummary(summary, item) || Array.isArray(item.candidates)) gemini = true;
  }
  return gemini ? summary : undefined;
}

export function normalizeGeminiUsage(usage: GeminiUsageSummary) {
  // 提示数已含缓存，工具执行后回给模型的提示另计。思考与候选分别上报。
  const promptTokens = (usage.promptTokenCount ?? 0) + (usage.toolUsePromptTokenCount ?? 0);
  const reasoningTokens = usage.thoughtsTokenCount ?? 0;
  const completionTokens = (usage.candidatesTokenCount ?? 0) + reasoningTokens;
  const cachedTokens = usage.cachedContentTokenCount ?? 0;
  return {
    promptTokens,
    completionTokens,
    totalTokens: Math.max(usage.totalTokenCount ?? 0, promptTokens + completionTokens),
    cachedTokens,
    cacheReadTokens: cachedTokens,
    cacheCreationTokens: 0,
    reasoningTokens,
  };
}

export function extractGeminiUsage(payload: unknown): NormalizedUsage {
  const summary = isRecord(payload) && payload.candidates instanceof Map && isRecord(payload.usage)
    ? payload.usage
    : readGeminiUsageSummary(payload);
  return summary ? normalizeGeminiUsage(summary) : createEmptyNormalizedUsage();
}

export const geminiGenerateContentUsage = {
  empty: createEmptyNormalizedUsage,
  fromPayload: extractGeminiUsage,
  merge: mergeNormalizedUsage,
};
