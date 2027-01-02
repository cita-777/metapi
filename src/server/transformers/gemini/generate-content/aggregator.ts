import { isDeepStrictEqual } from 'node:util';
import { isRecord, cloneJsonValue } from '../../../shared/values.js';
import { applyGeminiUsageSummary, geminiTokenFields, type GeminiUsageSummary } from './usage.js';
type GeminiRecord = Record<string, unknown>;

function copyField(target: GeminiRecord, key: string, value: unknown) {
  if (key === '__proto__') {
    Object.defineProperty(target, key, { value: cloneJsonValue(value), writable: true, enumerable: true, configurable: true });
  } else target[key] = cloneJsonValue(value);
}

// 累计的对象由本次聚合独占。第一次见到数组时照原样复制，后续帧只追加未出现的元素。
function mergeField(state: GeminiGenerateContentAggregateState, target: GeminiRecord, key: string, value: unknown): void {
  const previous = Object.hasOwn(target, key) ? target[key] : undefined;
  if (value === undefined && previous !== undefined) return;
  if (Array.isArray(previous) && Array.isArray(value)) {
    const index = state.arrayKeys ??= new WeakMap();
    let keys = index.get(previous);
    if (!keys) {
      keys = new Set(previous.map(item => JSON.stringify(item)));
      index.set(previous, keys);
    }
    for (const item of value) {
      const serialized = JSON.stringify(item);
      if (keys.has(serialized)) continue;
      keys.add(serialized);
      previous.push(cloneJsonValue(item));
    }
  } else if (isRecord(previous) && isRecord(value)) {
    mergeFields(state, previous, value);
  } else copyField(target, key, value);
}

function mergeFields(state: GeminiGenerateContentAggregateState, target: GeminiRecord, fields: GeminiRecord) {
  for (const [key, value] of Object.entries(fields)) mergeField(state, target, key, value);
}

function mergeSafetyRatings(previous: unknown, incoming: unknown[]): unknown[] {
  const ratings = new Map<string, unknown>();
  for (const rating of [...(Array.isArray(previous) ? previous : []), ...incoming]) {
    // 同一类别只保留最新整条记录。缺少类别的扩展项仍按原内容区分。
    const key = isRecord(rating) && typeof rating.category === 'string' && rating.category
      ? `category:${rating.category}`
      : JSON.stringify(rating);
    ratings.set(key, rating);
  }
  return cloneJsonValue([...ratings.values()]);
}

function appendLogprobs(state: GeminiGenerateContentAggregateState, previous: unknown, incoming: GeminiRecord): GeminiRecord {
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
      mergeField(state, result, key, value);
    }
  }
  return result;
}

function applyResponseMetadata(
  state: GeminiGenerateContentAggregateState,
  target: GeminiRecord,
  key: string, value: unknown,
  scope: 'response' | 'promptFeedback' | 'candidate',
): void {
  if (scope === 'response' && key === 'promptFeedback' && isRecord(value)) {
    const feedback = isRecord(target[key]) ? target[key] : {};
    for (const name of Object.keys(value)) applyResponseMetadata(state, feedback, name, value[name], 'promptFeedback');
    target[key] = feedback;
  } else if (scope !== 'response' && key === 'safetyRatings') {
    if (Array.isArray(value)) target[key] = mergeSafetyRatings(target[key], value);
  } else if (scope === 'candidate' && key === 'logprobsResult') {
    if (isRecord(value)) target[key] = appendLogprobs(state, target[key], value);
  } else if (scope === 'candidate' && key === 'avgLogprobs') {
    // 候选平均值和全部 token 的对数概率和均取上游的最近一次有效报告。
    if (typeof value === 'number' && Number.isFinite(value)) target[key] = value;
  } else {
    mergeField(state, target, key, value);
  }
}

function isTextPart(value: unknown): value is GeminiRecord & { text: string } {
  return isRecord(value) && typeof value.text === 'string';
}

function canJoinText(previous: GeminiRecord, part: GeminiRecord) {
  const previousKeys = Object.keys(previous);
  const keys = Object.keys(part);
  if (previousKeys.length !== keys.length) return false;
  for (const key of keys) {
    if (key !== 'text' && (!Object.hasOwn(previous, key) || !isDeepStrictEqual(previous[key], part[key]))) return false;
  }
  return true;
}

function appendPart(candidate: GeminiGenerateContentCandidateAggregate, part: GeminiRecord) {
  const previous = candidate.parts.at(-1);
  if (isTextPart(previous) && isTextPart(part) && canJoinText(previous, part)) previous.text += part.text;
  else candidate.parts.push(cloneJsonValue(part));
}

type GeminiGenerateContentCandidateAggregate = {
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
  usage: GeminiUsageSummary;
  usageMetadata?: GeminiRecord;
  hasMergedUsage?: boolean;
  candidates: Map<number, GeminiGenerateContentCandidateAggregate>;
  arrayKeys?: WeakMap<unknown[], Set<string>>;
};

export function createGeminiGenerateContentAggregateState(): GeminiGenerateContentAggregateState {
  return {
    responseId: null,
    modelVersion: null,
    usage: {},
    candidates: new Map(),
  };
}

function geminiCandidateIndex(index: unknown): number {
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
  let existing = state.candidates.get(index);
  if (!existing) {
    existing = {
      index,
      finishReason: null,
      parts: [],
    };
    state.candidates.set(index, existing);
  }
  return existing;
}

function applyCandidate(state: GeminiGenerateContentAggregateState, index: number, candidate: GeminiRecord) {
  const aggregate = ensureCandidateAggregate(state, index);
  for (const key of Object.keys(candidate)) {
    const value = candidate[key];
    switch (key) {
      case 'index':
        break;
      case 'finishReason':
        if (typeof value === 'string' && value.trim()) aggregate.finishReason = value;
        break;
      case 'groundingMetadata':
      case 'citationMetadata':
        if (isRecord(value)) mergeFields(state, aggregate[key] ??= {}, value);
        break;
      case 'content': {
        if (!isRecord(value)) break;
        const metadata = aggregate.contentMetadata ??= {};
        for (const name of Object.keys(value)) {
          if (name !== 'parts') copyField(metadata, name, value[name]);
        }
        if (Array.isArray(value.parts)) {
          for (const part of value.parts) {
            if (isRecord(part)) appendPart(aggregate, part);
          }
        }
        break;
      }
      default:
        applyResponseMetadata(state, aggregate.metadata ??= {}, key, value, 'candidate');
    }
  }
}

export function applyGeminiGenerateContentAggregate(
  state: GeminiGenerateContentAggregateState,
  payload: unknown,
): GeminiGenerateContentAggregateState {
  const payloads = Array.isArray(payload) ? payload : [payload];
  for (const item of payloads) {
    if (!isRecord(item)) continue;
    for (const key of Object.keys(item)) {
      switch (key) {
        case 'responseId':
        case 'modelVersion': {
          const value = item[key];
          if (typeof value === 'string' && value.trim()) state[key] = value;
          break;
        }
        case 'candidates':
        case 'usageMetadata':
        case 'usage_metadata':
          break;
        default:
          applyResponseMetadata(state, state.metadata ??= {}, key, item[key], 'response');
      }
    }
    const { candidates, usageMetadata = item.usage_metadata } = item;
    if (isRecord(usageMetadata)) {
      // 明细取最近一次快照，计费用的分项只接受有效数字，避免后续空值抹掉已有用量。
      state.usageMetadata = { ...state.usageMetadata, ...cloneJsonValue(usageMetadata) };
      const hadUsage = Object.keys(state.usage).length > 0;
      if (applyGeminiUsageSummary(state.usage, item) && hadUsage) state.hasMergedUsage = true;
      // 聚合响应由 state.usage 写回小驼峰计数，不能再输出旧的下划线别名。
      for (const [, alias] of geminiTokenFields) delete state.usageMetadata[alias];
    }

    if (!Array.isArray(candidates)) continue;
    if (candidates.length === 0) state.metadata = { ...state.metadata, candidates: [] };
    if (candidates.length === 1) {
      const candidate = candidates[0];
      if (isRecord(candidate)) applyCandidate(state, geminiCandidateIndex(candidate.index), candidate);
    } else {
      for (const [index, candidate] of indexedGeminiCandidates(candidates)) applyCandidate(state, index, candidate);
    }
  }

  return state;
}
