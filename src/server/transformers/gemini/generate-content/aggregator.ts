import { isDeepStrictEqual } from 'node:util';
import { isRecord, cloneJsonValue } from '../../../shared/values.js';
type GeminiRecord = Record<string, unknown>;

function stableSerialize(value: unknown): string {
  return JSON.stringify(value);
}

function mergeJsonArrays(existing: unknown[], incoming: unknown[]): unknown[] {
  const merged = existing.map((item) => cloneJsonValue(item));
  const seen = new Set(merged.map((item) => stableSerialize(item)));
  for (const item of incoming) {
    const cloned = cloneJsonValue(item);
    const serialized = stableSerialize(cloned);
    if (seen.has(serialized)) continue;
    seen.add(serialized);
    merged.push(cloned);
  }
  return merged;
}

function mergeJsonValues(existing: unknown, incoming: unknown): unknown {
  if (incoming === undefined) return cloneJsonValue(existing);
  if (existing === undefined) return cloneJsonValue(incoming);
  if (Array.isArray(existing) && Array.isArray(incoming)) {
    return mergeJsonArrays(existing, incoming);
  }
  if (isRecord(existing) && isRecord(incoming)) {
    return mergeJsonRecords(existing, incoming);
  }
  return cloneJsonValue(incoming);
}

function mergeJsonRecords(existing: GeminiRecord, incoming: GeminiRecord): GeminiRecord {
  const merged: GeminiRecord = Object.fromEntries(
    Object.entries(existing).map(([key, value]) => [key, cloneJsonValue(value)]),
  );

  for (const [key, value] of Object.entries(incoming)) {
    merged[key] = mergeJsonValues(merged[key], value);
  }

  return merged;
}

function mergeSafetyRatings(previous: unknown, incoming: unknown[]): unknown[] {
  const ratings = new Map<string, unknown>();
  for (const rating of [...(Array.isArray(previous) ? previous : []), ...incoming]) {
    // 同一类别只保留最新整条记录。缺少类别的扩展项仍按原内容区分。
    const key = isRecord(rating) && typeof rating.category === 'string' && rating.category
      ? `category:${rating.category}`
      : stableSerialize(rating);
    ratings.set(key, rating);
  }
  return cloneJsonValue([...ratings.values()]);
}

function appendLogprobs(previous: unknown, incoming: GeminiRecord): GeminiRecord {
  const result = isRecord(previous) ? previous : {};
  for (const [key, value] of Object.entries(incoming)) {
    if (key === 'chosenCandidates' || key === 'topCandidates') {
      if (!Array.isArray(value)) continue;
      // 每个元素对应一次解码。只复制本帧的新位置，不能按内容去重。
      const steps = Array.isArray(result[key]) ? result[key] : [];
      for (const step of value) steps.push(cloneJsonValue(step));
      result[key] = steps;
    } else if (key === 'logProbabilitySum') {
      if (typeof value === 'number' && Number.isFinite(value)) result[key] = value;
    } else {
      result[key] = mergeJsonValues(result[key], value);
    }
  }
  return result;
}

function applyResponseMetadata(
  target: GeminiRecord,
  fields: GeminiRecord,
  scope: 'response' | 'promptFeedback' | 'candidate',
): void {
  for (const [key, value] of Object.entries(fields)) {
    if (scope === 'response' && key === 'promptFeedback' && isRecord(value)) {
      const feedback = isRecord(target[key]) ? target[key] : {};
      applyResponseMetadata(feedback, value, 'promptFeedback');
      target[key] = feedback;
    } else if (scope !== 'response' && key === 'safetyRatings') {
      if (Array.isArray(value)) target[key] = mergeSafetyRatings(target[key], value);
    } else if (scope === 'candidate' && key === 'logprobsResult') {
      if (isRecord(value)) target[key] = appendLogprobs(target[key], value);
    } else if (scope === 'candidate' && key === 'avgLogprobs') {
      // 候选平均值和全部 token 的对数概率和均取上游的最近一次有效报告。
      if (typeof value === 'number' && Number.isFinite(value)) target[key] = value;
    } else {
      target[key] = mergeJsonValues(target[key], value);
    }
  }
}

function pushUniqueJson(target: GeminiRecord[], incoming: GeminiRecord): void {
  const serialized = stableSerialize(incoming);
  if (target.some((item) => stableSerialize(item) === serialized)) return;
  target.push(cloneJsonValue(incoming));
}

function isTextPart(value: unknown): value is GeminiRecord & { text: string } {
  return isRecord(value) && typeof value.text === 'string';
}

function appendPart(
  state: GeminiGenerateContentAggregateState,
  candidate: GeminiGenerateContentCandidateAggregate,
  part: GeminiRecord,
): void {
  const previous = candidate.parts.at(-1);
  if (isTextPart(previous) && isTextPart(part)) {
    const { text: _previousText, ...previousFields } = previous;
    const { text, ...fields } = part;
    if (isDeepStrictEqual(previousFields, fields)) {
      previous.text += text;
      return;
    }
  }

  const next = cloneJsonValue(part);
  candidate.parts.push(next);
  state.parts.push(next);
  if (typeof part.thoughtSignature === 'string' && part.thoughtSignature.trim()
      && !state.thoughtSignatures.includes(part.thoughtSignature)) {
    state.thoughtSignatures.push(part.thoughtSignature);
  }
}

export type GeminiGenerateContentUsageSummary = {
  promptTokenCount?: number | null;
  candidatesTokenCount?: number | null;
  totalTokenCount?: number | null;
  cachedContentTokenCount?: number | null;
  thoughtsTokenCount?: number | null;
};

// 只读协议中的用量快照，跨帧保留之前已上报的分项。候选或工具参数里的同名字段不参与计费。
export function applyGeminiUsageSummary(usage: GeminiGenerateContentUsageSummary, payload: unknown): void {
  if (!isRecord(payload) || !isRecord(payload.usageMetadata)) return;
  for (const key of [
    'promptTokenCount', 'candidatesTokenCount', 'totalTokenCount', 'cachedContentTokenCount', 'thoughtsTokenCount',
  ] as const) {
    const value = payload.usageMetadata[key];
    if (typeof value === 'number' && Number.isFinite(value) && value >= 0) usage[key] = value;
  }
}

export type GeminiGenerateContentCandidateAggregate = {
  index: number;
  metadata?: GeminiRecord;
  contentMetadata?: GeminiRecord;
  finishReason: string | null;
  parts: GeminiRecord[];
  groundingMetadata?: GeminiRecord;
  citationMetadata?: GeminiRecord;
};

export type GeminiGenerateContentAggregateState = {
  metadata?: GeminiRecord;
  responseId: string | null;
  modelVersion: string | null;
  finishReason: string | null;
  parts: GeminiRecord[];
  citations: GeminiRecord[];
  groundingMetadata: GeminiRecord[];
  thoughtSignatures: string[];
  usage: GeminiGenerateContentUsageSummary;
  usageMetadata?: GeminiRecord;
  candidates: GeminiGenerateContentCandidateAggregate[];
};

export function createGeminiGenerateContentAggregateState(): GeminiGenerateContentAggregateState {
  return {
    responseId: null,
    modelVersion: null,
    finishReason: null,
    parts: [],
    citations: [],
    groundingMetadata: [],
    thoughtSignatures: [],
    usage: {},
    candidates: [],
  };
}

export function geminiCandidateIndex(index: unknown): number {
  return typeof index === 'number' && Number.isFinite(index) ? Math.max(0, Math.trunc(index)) : 0;
}

// 下标只在当前帧内推断。先预留所有显式下标，以免缺省项和后面的乱序候选合并。
export function* indexedGeminiCandidates(candidates: unknown[]) {
  const used = candidates.length > 1 ? new Set<number>() : null;
  if (used) {
    for (const candidate of candidates) {
      if (isRecord(candidate) && candidate.index != null) used.add(geminiCandidateIndex(candidate.index));
    }
  }
  let free = 0;
  for (const [position, candidate] of candidates.entries()) {
    if (!isRecord(candidate)) continue;
    let index = geminiCandidateIndex(candidate.index ?? position);
    if (used && candidate.index == null) {
      if (used.has(index)) {
        while (used.has(free)) free += 1;
        index = free;
      }
      used.add(index);
    }
    yield [index, candidate] as const;
  }
}

function ensureCandidateAggregate(
  state: GeminiGenerateContentAggregateState,
  index: number,
): GeminiGenerateContentCandidateAggregate {
  let existing = state.candidates.find((candidate) => candidate.index === index);
  if (!existing) {
    existing = {
      index,
      finishReason: null,
      parts: [],
    };
    state.candidates.push(existing);
    state.candidates.sort((left, right) => left.index - right.index);
  }
  return existing;
}

export function applyGeminiGenerateContentAggregate(
  state: GeminiGenerateContentAggregateState,
  payload: unknown,
): GeminiGenerateContentAggregateState {
  const payloads = Array.isArray(payload) ? payload : [payload];
  for (const item of payloads) {
    if (!isRecord(item)) continue;
    const { responseId, modelVersion, candidates, usageMetadata, ...fields } = item;
    if (typeof responseId === 'string' && responseId.trim()) state.responseId = responseId;
    if (typeof modelVersion === 'string' && modelVersion.trim()) state.modelVersion = modelVersion;
    if (Object.keys(fields).length) applyResponseMetadata(state.metadata ??= {}, fields, 'response');
    if (isRecord(usageMetadata)) {
      // 明细取最近一次快照，计费用的分项只接受有效数字，避免后续空值抹掉已有用量。
      state.usageMetadata = { ...state.usageMetadata, ...cloneJsonValue(usageMetadata) };
      applyGeminiUsageSummary(state.usage, item);
    }

    if (!Array.isArray(candidates)) continue;
    if (candidates.length === 0) state.metadata = { ...state.metadata, candidates: [] };
    for (const [index, candidate] of indexedGeminiCandidates(candidates)) {
      const { index: _index, content, finishReason, groundingMetadata, citationMetadata, ...extra } = candidate;
      const aggregate = ensureCandidateAggregate(state, index);
      if (Object.keys(extra).length) applyResponseMetadata(aggregate.metadata ??= {}, extra, 'candidate');
      if (isRecord(groundingMetadata)) {
        pushUniqueJson(state.groundingMetadata, groundingMetadata);
        aggregate.groundingMetadata = mergeJsonRecords(aggregate.groundingMetadata ?? {}, groundingMetadata);
      }
      if (isRecord(citationMetadata)) {
        pushUniqueJson(state.citations, citationMetadata);
        aggregate.citationMetadata = mergeJsonRecords(aggregate.citationMetadata ?? {}, citationMetadata);
      }
      if (typeof finishReason === 'string' && finishReason.trim()) {
        state.finishReason = finishReason;
        aggregate.finishReason = finishReason;
      }
      if (isRecord(content)) {
        const { parts, ...contentFields } = content;
        aggregate.contentMetadata = { ...aggregate.contentMetadata, ...cloneJsonValue(contentFields) };
        if (Array.isArray(parts)) {
          for (const part of parts) {
            if (isRecord(part)) appendPart(state, aggregate, part);
          }
        }
      }
    }
  }

  return state;
}
