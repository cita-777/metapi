import { asRecord } from '../../shared/values.js';

// 转换 Gemini 时，缓存和思考已分别包含在输入和输出中。明细只展示上游实报的分项。
export function geminiUsageDetails(usage: unknown, format: 'chat' | 'responses') {
  const counts = asRecord(asRecord(usage)?.geminiUsage);
  if (!counts) return {};
  const details: Record<string, Record<string, number>> = {};
  if (typeof counts.cachedContentTokenCount === 'number') {
    details[format === 'chat' ? 'prompt_tokens_details' : 'input_tokens_details'] = { cached_tokens: counts.cachedContentTokenCount };
  }
  if (typeof counts.thoughtsTokenCount === 'number') {
    details[format === 'chat' ? 'completion_tokens_details' : 'output_tokens_details'] = { reasoning_tokens: counts.thoughtsTokenCount };
  }
  return details;
}
