import { asFiniteNumber } from '../../../shared/numbers.js';
import { isRecord } from '../../../shared/values.js';
import { createEmptyNormalizedUsage, mergeNormalizedUsage, type NormalizedUsage } from '../../shared/normalized.js';
import { type GeminiGenerateContentAggregateState } from './aggregator.js';

function isAggregateState(value: unknown): value is GeminiGenerateContentAggregateState {
  return isRecord(value) && Array.isArray(value.parts) && isRecord(value.usage);
}

export function extractGeminiUsage(payload: unknown): NormalizedUsage {
  const usageMetadata = isAggregateState(payload)
    ? payload.usage
    : (isRecord(payload) && isRecord(payload.usageMetadata) ? payload.usageMetadata : null);

  if (!usageMetadata) {
    return createEmptyNormalizedUsage();
  }

  const promptTokens = asFiniteNumber(usageMetadata.promptTokenCount, null) ?? 0;
  const candidatesTokenCount = asFiniteNumber(usageMetadata.candidatesTokenCount, null) ?? 0;
  const thoughtsTokenCount = asFiniteNumber(usageMetadata.thoughtsTokenCount, null) ?? 0;
  const completionTokens = candidatesTokenCount + thoughtsTokenCount;
  const totalTokens = asFiniteNumber(usageMetadata.totalTokenCount, null) ?? (promptTokens + completionTokens);
  const cachedTokens = asFiniteNumber(usageMetadata.cachedContentTokenCount, null) ?? 0;
  const reasoningTokens = thoughtsTokenCount;

  return {
    promptTokens,
    completionTokens,
    totalTokens,
    cachedTokens,
    cacheReadTokens: cachedTokens,
    cacheCreationTokens: 0,
    reasoningTokens,
  };
}

export const geminiGenerateContentUsage = {
  empty: createEmptyNormalizedUsage,
  fromPayload: extractGeminiUsage,
  merge: mergeNormalizedUsage,
};
