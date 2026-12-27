import { isRecord, cloneJsonValue } from '../../../shared/values.js';
import { selectGeminiRequestFields } from './inbound.js';
import { normalizeGeminiUsage } from './usage.js';
import {
  applyGeminiGenerateContentAggregate,
  createGeminiGenerateContentAggregateState,
  type GeminiGenerateContentAggregateState,
} from './aggregator.js';
import {
  toTransformerMetadataRecord,
  type TransformerMetadata,
} from '../../shared/normalized.js';
import {
  resolveGeminiGenerateContentUrl,
  resolveGeminiModelsUrl,
  resolveGeminiNativeBaseUrl,
} from './urlResolver.js';

type GeminiRecord = Record<string, unknown>;

function isAggregateState(value: unknown): value is GeminiGenerateContentAggregateState {
  return isRecord(value) && Array.isArray(value.parts) && Array.isArray(value.groundingMetadata) && Array.isArray(value.citations);
}

function ensureAggregateState(payload: unknown): GeminiGenerateContentAggregateState {
  if (isAggregateState(payload)) return payload;

  const state = createGeminiGenerateContentAggregateState();
  const chunks = Array.isArray(payload) ? payload : [payload];
  for (const chunk of chunks) {
    applyGeminiGenerateContentAggregate(state, chunk);
  }
  return state;
}

function buildUsageMetadata(state: GeminiGenerateContentAggregateState): GeminiRecord | undefined {
  if (!state.usageMetadata && !Object.keys(state.usage).length) return undefined;
  const metadata = { ...cloneJsonValue(state.usageMetadata), ...state.usage };
  // 后续帧可能只更新分项。只在合成整包时补齐旧总数，保留上游原始快照。
  if (state.hasMergedUsage && state.usage.totalTokenCount !== undefined) {
    metadata.totalTokenCount = normalizeGeminiUsage(state.usage).totalTokens;
  }
  return metadata;
}

function buildCandidates(state: GeminiGenerateContentAggregateState): GeminiRecord[] {
  return state.candidates.map((candidate) => {
    const next: GeminiRecord = { ...candidate.metadata, index: candidate.index };
    if (candidate.finishReason) next.finishReason = candidate.finishReason;
    if (candidate.contentMetadata || candidate.parts.length > 0) {
      next.content = { role: 'model', ...candidate.contentMetadata, parts: candidate.parts };
    }
    if (candidate.groundingMetadata) next.groundingMetadata = candidate.groundingMetadata;
    if (candidate.citationMetadata) next.citationMetadata = candidate.citationMetadata;
    return next;
  });
}

function extractOrderedCandidateMetadata(
  state: GeminiGenerateContentAggregateState,
  key: 'groundingMetadata' | 'citationMetadata',
): GeminiRecord[] {
  if (state.candidates.length > 0) {
    return state.candidates
      .slice()
      .sort((left, right) => left.index - right.index)
      .map((candidate) => candidate[key])
      .filter((item): item is GeminiRecord => isRecord(item))
      .map((item) => cloneJsonValue(item));
  }

  const fallback = key === 'groundingMetadata' ? state.groundingMetadata : state.citations;
  return fallback.map((item) => cloneJsonValue(item));
}

function extractOrderedThoughtSignatures(
  state: GeminiGenerateContentAggregateState,
): {
  all: string[];
  preferred: string | undefined;
} {
  const ordered = new Set<string>();
  const preferredThoughts = new Set<string>();

  const candidates = state.candidates.length > 0
    ? state.candidates.slice().sort((left, right) => left.index - right.index)
    : [{ index: 0, finishReason: state.finishReason, parts: state.parts }];

  for (const candidate of candidates) {
    for (const part of candidate.parts) {
      if (!isRecord(part) || typeof part.thoughtSignature !== 'string' || !part.thoughtSignature.trim()) {
        continue;
      }
      ordered.add(part.thoughtSignature);
      if (part.thought === true) {
        preferredThoughts.add(part.thoughtSignature);
      }
    }
  }

  const orderedList = [...ordered];
  const preferred = [...preferredThoughts][0]
    ?? (orderedList.length === 1 ? orderedList[0] : undefined);

  return {
    all: orderedList.length > 0 ? orderedList : [...state.thoughtSignatures],
    preferred,
  };
}

function ensurePassthrough(metadata: TransformerMetadata): Record<string, unknown> {
  if (!metadata.passthrough) metadata.passthrough = {};
  return metadata.passthrough;
}

function extractRequestSemantics(raw: unknown): TransformerMetadata {
  if (!isRecord(raw)) return {};
  const requestPayload = selectGeminiRequestFields(raw, 'compatible', false);

  const metadata: TransformerMetadata = {};
  const passthrough = ensurePassthrough(metadata);
  if (requestPayload.systemInstruction !== undefined) {
    passthrough.systemInstruction = cloneJsonValue(requestPayload.systemInstruction);
  }
  if (requestPayload.cachedContent !== undefined) {
    passthrough.cachedContent = cloneJsonValue(requestPayload.cachedContent);
  }
  if (requestPayload.safetySettings !== undefined) {
    metadata.geminiSafetySettings = cloneJsonValue(requestPayload.safetySettings);
  }
  if (requestPayload.toolConfig !== undefined) {
    passthrough.toolConfig = cloneJsonValue(requestPayload.toolConfig);
  }

  const generationConfig = isRecord(requestPayload.generationConfig) ? requestPayload.generationConfig : null;
  if (generationConfig) {
    for (const [key, value] of Object.entries(generationConfig)) {
      if (key === 'imageConfig') metadata.geminiImageConfig = cloneJsonValue(value);
      else passthrough[key] = cloneJsonValue(value);
    }
  }

  if (Array.isArray(requestPayload.tools) && requestPayload.tools.length > 0) {
    passthrough.tools = cloneJsonValue(requestPayload.tools);
  }

  if (metadata.passthrough && Object.keys(metadata.passthrough).length <= 0) {
    delete metadata.passthrough;
  }

  return metadata;
}

export function serializeGeminiGenerateContentAggregateResponse(
  payload: GeminiGenerateContentAggregateState | unknown,
): GeminiRecord {
  const state = ensureAggregateState(payload);
  const response: GeminiRecord = { ...state.metadata };
  if (state.responseId) response.responseId = state.responseId;
  if (state.modelVersion) response.modelVersion = state.modelVersion;
  if (state.candidates.length > 0) response.candidates = buildCandidates(state);

  const usageMetadata = buildUsageMetadata(state);
  if (usageMetadata) {
    response.usageMetadata = usageMetadata;
  }

  return response;
}

export function extractGeminiGenerateContentTransformerMetadata(payload: unknown, requestPayload?: unknown): TransformerMetadata {
  const state = ensureAggregateState(payload);
  const metadata = extractRequestSemantics(requestPayload);

  const citations = extractOrderedCandidateMetadata(state, 'citationMetadata');
  const groundingMetadata = extractOrderedCandidateMetadata(state, 'groundingMetadata');
  const thoughtSignatures = extractOrderedThoughtSignatures(state);

  if (citations.length > 0) metadata.citations = citations;
  if (groundingMetadata.length > 0) metadata.groundingMetadata = groundingMetadata;
  if (thoughtSignatures.all.length > 0) {
    if (thoughtSignatures.preferred) {
      metadata.thoughtSignature = thoughtSignatures.preferred;
    }
    metadata.thoughtSignatures = thoughtSignatures.all;
  }
  const usageMetadata = buildUsageMetadata(state);
  if (usageMetadata) metadata.usageMetadata = usageMetadata;

  return metadata;
}

export function extractGeminiGenerateContentResponseMetadata(payload: unknown, requestPayload?: unknown): GeminiRecord {
  return toTransformerMetadataRecord(extractGeminiGenerateContentTransformerMetadata(payload, requestPayload)) ?? {};
}

export const geminiGenerateContentResponseBridge = {
  resolveBaseUrl: resolveGeminiNativeBaseUrl,
  resolveModelsUrl: resolveGeminiModelsUrl,
  resolveActionUrl: resolveGeminiGenerateContentUrl,
  extractTransformerMetadata: extractGeminiGenerateContentTransformerMetadata,
  extractResponseMetadata: extractGeminiGenerateContentResponseMetadata,
  serializeAggregateResponse: serializeGeminiGenerateContentAggregateResponse,
};
