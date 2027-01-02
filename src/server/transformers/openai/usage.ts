import { asRecord } from '../../shared/values.js';
import { usageIncludingCache, type UsageCounts } from '../shared/normalized.js';

// 缓存读与思考分别包含在输入和输出中。明细只展示上游实报的分项，保留显式零。
export function openAiUsageDetails(usage: unknown, format: 'chat' | 'responses') {
  const summary = asRecord(usage);
  const counts = asRecord(summary?.geminiUsage);
  const cached = counts?.cachedContentTokenCount ?? asRecord(summary?.reportedCache)?.read;
  const reasoning = counts?.thoughtsTokenCount ?? summary?.reasoningTokens;
  const details: Record<string, Record<string, number>> = {};
  if (typeof cached === 'number') {
    details[format === 'chat' ? 'prompt_tokens_details' : 'input_tokens_details'] = { cached_tokens: cached };
  }
  if (typeof reasoning === 'number') {
    details[format === 'chat' ? 'completion_tokens_details' : 'output_tokens_details'] = { reasoning_tokens: reasoning };
  }
  return details;
}

export function buildResponsesUsage(usage: UsageCounts): Record<string, unknown> {
  const counts = usageIncludingCache(usage);
  const details = openAiUsageDetails(usage, 'responses');
  if (usage.cacheReadTokens) (details.input_tokens_details ??= {}).cached_tokens = usage.cacheReadTokens;
  if (usage.cacheCreationTokens) (details.input_tokens_details ??= {}).cache_creation_tokens = usage.cacheCreationTokens;
  return {
    input_tokens: counts.promptTokens,
    output_tokens: counts.completionTokens,
    total_tokens: counts.totalTokens,
    ...details,
  };
}
