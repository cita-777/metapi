import { hasPartialToolArguments } from '../../shared/protocolLifecycle.js';
import { flushThinkTagDelta } from '../../shared/thinkTagParser.js';
import { serializeSse } from '../../shared/streamEvents.js';
import { asTrimmedString, isRecord, cloneJsonValue } from '../../../shared/values.js';
import { ensureResponseId } from './responseId.js';
import { geminiUsageDetails } from '../usage.js';
import {
  isEmptyArgumentsObject, shouldKeepFunctionArguments, stringifyToolInput,
  unboundResponsesTextIndex, type StreamTransformContext,
} from '../../shared/normalized.js';
import type { OpenAiResponsesStreamEvent } from './streamBridge.js';

function cloneRecord(value: unknown): Record<string, unknown> | null {
  if (!isRecord(value)) return null;
  return { ...value };
}

function ensureOutputItemId(rawId: string, prefix: string, index: number): string {
  const trimmed = rawId.trim();
  if (trimmed) return trimmed;
  return `${prefix}_${index}`;
}

function serializeDone(): string {
  return 'data: [DONE]\n\n';
}

type ResponsesUsageSummary = {
  promptTokens: number;
  completionTokens: number;
  totalTokens: number;
  cacheReadTokens?: number;
  cacheCreationTokens?: number;
  promptTokensIncludeCache?: boolean | null;
};

const emptyArgumentsPlaceholder = Symbol('responses.function_call.empty_arguments');
type AggregateOutputItem = Record<string, unknown> & { [emptyArgumentsPlaceholder]?: true };
type AggregateOutputMetaCarrier = AggregateOutputItem & { [key: symbol]: true | undefined };
type SparseText = { id: string; index: number; first: number };

const generatedMessageId = Symbol('responses.message.generated_id');
const outputTextDoneMarker = Symbol('responses.output_text.done');
const contentPartDoneMarker = Symbol('responses.content_part.done');
const reasoningSummaryTextDoneMarker = Symbol('responses.reasoning_summary_text.done');
const reasoningSummaryPartDoneMarker = Symbol('responses.reasoning_summary_part.done');
const functionCallArgumentsDoneMarker = Symbol('responses.function_call_arguments.done');
const customToolInputDoneMarker = Symbol('responses.custom_tool_call_input.done');
const outputItemDoneMarker = Symbol('responses.output_item.done');

export type OpenAiResponsesAggregateState = {
  modelName: string;
  responseId: string | null;
  createdAt: number | null;
  outputItems: Array<AggregateOutputItem | undefined>;
  outputIndexById: Record<string, number>;
  messageIndex: number | null;
  unboundTextIndices: Set<number>;
  unindexedTextIndices: Set<number>;
  textIndexAliases?: Map<number, number>;
  pendingText?: SparseText & { frames: Record<string, unknown>[] };
  reasoningIndexById: Record<string, number>;
  functionIndexById: Record<string, number>;
  customToolIndexById: Record<string, number>;
  imageGenerationIndexById: Record<string, number>;
  usageExtras: Record<string, unknown>;
  nativeResponses?: boolean;
  sequence: number;
  toolOutputIndices: Map<number, number>;
  completed: boolean;
  failed: boolean;
  incomplete: boolean;
};

export function createOpenAiResponsesAggregateState(modelName: string): OpenAiResponsesAggregateState {
  return {
    modelName,
    responseId: null,
    createdAt: null,
    outputItems: [],
    outputIndexById: Object.create(null),
    messageIndex: null,
    unboundTextIndices: new Set(),
    unindexedTextIndices: new Set(),
    reasoningIndexById: {},
    functionIndexById: {},
    customToolIndexById: {},
    imageGenerationIndexById: {},
    usageExtras: {},
    sequence: 0,
    toolOutputIndices: new Map(),
    completed: false,
    failed: false,
    incomplete: false,
  };
}

// 原生 Responses 事件沿用上游序号。只有跨协议和整包拆流在这里分配序号。
function writeEvent(state: OpenAiResponsesAggregateState, type: string, fields: Record<string, unknown>): string {
  return serializeSse(type, { type, ...fields, ...(!state.nativeResponses && { sequence_number: state.sequence++ }) });
}

function createResponseSnapshot(
  state: OpenAiResponsesAggregateState,
  context: StreamTransformContext,
  template?: Record<string, unknown>,
) {
  state.responseId = ensureResponseId(asTrimmedString(template?.id) || context.id);
  state.createdAt = typeof template?.created_at === 'number' ? template.created_at : context.created;
  return {
    ...template, id: state.responseId, object: 'response', created_at: state.createdAt,
    model: asTrimmedString(template?.model) || context.model, status: 'in_progress',
    output: [], output_text: '', usage: null, error: null, incomplete_details: null,
  };
}

function beginResponse(state: OpenAiResponsesAggregateState, context: StreamTransformContext, created?: Record<string, unknown>) {
  if (state.nativeResponses || state.sequence) return [];
  const response = created ?? createResponseSnapshot(state, context);
  return [
    writeEvent(state, 'response.created', { response }),
    writeEvent(state, 'response.in_progress', { response }),
  ];
}

function markTerminalMarker(item: AggregateOutputItem, marker: symbol): void {
  (item as AggregateOutputMetaCarrier)[marker] = true;
}

function hasTerminalMarker(item: AggregateOutputItem, marker: symbol): boolean {
  return (item as AggregateOutputMetaCarrier)[marker] === true;
}

function mergeUsageExtras(
  state: OpenAiResponsesAggregateState,
  usagePayload: unknown,
): void {
  if (!isRecord(usagePayload)) return;
  for (const [key, value] of Object.entries(usagePayload)) {
    if (key === 'input_tokens' || key === 'output_tokens' || key === 'total_tokens') continue;
    state.usageExtras[key] = cloneJsonValue(value);
  }
}

function rememberOutputId(state: OpenAiResponsesAggregateState, index: number, item: AggregateOutputItem) {
  const itemId = asTrimmedString(item.id);
  if (itemId) {
    state.outputIndexById[itemId] = index;
  }
  const itemType = asTrimmedString(item.type).toLowerCase();
  const callId = asTrimmedString(item.call_id);
  if (itemType === 'function_call') {
    if (callId) state.functionIndexById[callId] = index;
    if (itemId) state.functionIndexById[itemId] = index;
  }
  if (itemType === 'custom_tool_call') {
    if (callId) state.customToolIndexById[callId] = index;
    if (itemId) state.customToolIndexById[itemId] = index;
  }
  if (itemType === 'image_generation_call' && itemId) {
    state.imageGenerationIndexById[itemId] = index;
  }
  if (itemType === 'reasoning' && itemId) {
    state.reasoningIndexById[itemId] = index;
  }
  if (itemType === 'message' && state.messageIndex === null) {
    state.messageIndex = index;
  }
}

function preserveTerminalMarkers(source: AggregateOutputItem | undefined, target: AggregateOutputItem): void {
  if (!source) return;

  const itemMarkers = [
    generatedMessageId,
    outputItemDoneMarker,
    functionCallArgumentsDoneMarker,
    customToolInputDoneMarker,
  ];
  for (const marker of itemMarkers) {
    if (hasTerminalMarker(source, marker)) {
      markTerminalMarker(target, marker);
    }
  }

  const sourceContent = Array.isArray(source.content) ? source.content : [];
  const targetContent = Array.isArray(target.content) ? target.content : [];
  for (let index = 0; index < Math.min(sourceContent.length, targetContent.length); index += 1) {
    const sourcePart = sourceContent[index];
    const targetPart = targetContent[index];
    if (!isRecord(sourcePart) || !isRecord(targetPart)) continue;
    if (hasTerminalMarker(sourcePart, outputTextDoneMarker)) {
      markTerminalMarker(targetPart, outputTextDoneMarker);
    }
    if (hasTerminalMarker(sourcePart, contentPartDoneMarker)) {
      markTerminalMarker(targetPart, contentPartDoneMarker);
    }
  }

  const sourceSummary = Array.isArray(source.summary) ? source.summary : [];
  const targetSummary = Array.isArray(target.summary) ? target.summary : [];
  for (let index = 0; index < Math.min(sourceSummary.length, targetSummary.length); index += 1) {
    const sourcePart = sourceSummary[index];
    const targetPart = targetSummary[index];
    if (!isRecord(sourcePart) || !isRecord(targetPart)) continue;
    if (hasTerminalMarker(sourcePart, reasoningSummaryTextDoneMarker)) {
      markTerminalMarker(targetPart, reasoningSummaryTextDoneMarker);
    }
    if (hasTerminalMarker(sourcePart, reasoningSummaryPartDoneMarker)) {
      markTerminalMarker(targetPart, reasoningSummaryPartDoneMarker);
    }
  }
}

function isTerminalStatus(value: unknown): boolean {
  const status = asTrimmedString(value).toLowerCase();
  return status === 'completed' || status === 'failed' || status === 'incomplete';
}

function resolveCompatibleOutputIndex(
  state: OpenAiResponsesAggregateState,
  expectedType: string,
  rawIndex: unknown,
  ...candidateIds: Array<unknown>
): number {
  const resolved = resolveOutputIndex(state, rawIndex, ...candidateIds);
  const existing = state.outputItems[resolved];
  if (!existing || asTrimmedString(existing.type).toLowerCase() === expectedType) return resolved;
  return state.outputItems.length;
}

function snapshotOutputItemForAdded(item: AggregateOutputItem): AggregateOutputItem {
  const next = cloneJsonValue(item);
  const itemType = asTrimmedString(next.type).toLowerCase();

  if (itemType === 'message') {
    next.content = [];
  } else if (itemType === 'reasoning') {
    next.summary = [];
  } else if (itemType === 'function_call') {
    next.arguments = '';
  } else if (itemType === 'custom_tool_call') {
    next.input = '';
  } else if (itemType === 'image_generation_call') {
    next.result = null;
    next.partial_images = [];
  }

  next.status = 'in_progress';
  return next;
}

function serializeOutputItemAdded(state: OpenAiResponsesAggregateState, index: number, item: AggregateOutputItem): string {
  return writeEvent(state, 'response.output_item.added', {
    output_index: index,
    item: snapshotOutputItemForAdded(item),
  });
}

function snapshotPartForAdded(part: AggregateOutputItem): AggregateOutputItem {
  const next = cloneJsonValue(part);
  const partType = asTrimmedString(next.type).toLowerCase();
  if (
    (partType === 'output_text' || partType === 'text' || partType === 'summary_text')
    && typeof next.text === 'string'
  ) {
    next.text = '';
  }
  if (partType === 'refusal') next.refusal = '';
  return next;
}

function serializeContentPartAdded(
  state: OpenAiResponsesAggregateState,
  outputIndex: number,
  itemId: string,
  contentIndex: number,
  part: AggregateOutputItem,
): string {
  return writeEvent(state, 'response.content_part.added', {
    output_index: outputIndex,
    item_id: itemId,
    content_index: contentIndex,
    part: snapshotPartForAdded(part),
  });
}

function serializeReasoningSummaryPartAdded(
  state: OpenAiResponsesAggregateState,
  outputIndex: number,
  itemId: string,
  summaryIndex: number,
  part: AggregateOutputItem,
): string {
  return writeEvent(state, 'response.reasoning_summary_part.added', {
    item_id: itemId,
    output_index: outputIndex,
    summary_index: summaryIndex,
    part: snapshotPartForAdded(part),
  });
}

function preservePartText(previous: unknown, incoming: AggregateOutputItem) {
  if (!isRecord(previous) || previous.type !== incoming.type) return;
  const field = incoming.type === 'refusal' ? 'refusal' : 'text';
  if (!incoming[field] && previous[field]) incoming[field] = previous[field];
}

function setOutputItem(
  state: OpenAiResponsesAggregateState,
  index: number,
  item: AggregateOutputItem,
): AggregateOutputItem {
  const existing = state.outputItems[index];
  const current = existing ?? {};
  const incoming = cloneJsonValue(item);
  const next = {
    ...current,
    ...incoming,
  };
  if (current.type === 'message' && incoming.type === 'message' && current.id && incoming.id) {
    // 稀疏流已向客户端声明了消息 ID。迟到的上游 ID 只用于定位，不能在完成快照里改名。
    const id = asTrimmedString(incoming.id);
    state.unboundTextIndices.delete(index);
    state.unindexedTextIndices.delete(index);
    if (hasTerminalMarker(current, generatedMessageId) || state.outputIndexById[id] === index) {
      state.outputIndexById[id] = index;
      next.id = current.id;
    }
  }
  if (Array.isArray(current.summary) && (!Array.isArray(incoming.summary) || incoming.summary.length <= 0)) {
    next.summary = current.summary;
  }
  if (Array.isArray(current.content)) {
    const content = Array.isArray(incoming.content) ? incoming.content : [];
    for (const [position, previous] of current.content.entries()) {
      const part = content[position];
      if (!part) content[position] = previous;
      else if (isRecord(part)) preservePartText(previous, part);
    }
    next.content = content;
  }
  if (current.type === 'function_call') {
    if (shouldKeepFunctionArguments(current.arguments, incoming.arguments)
      || (current[emptyArgumentsPlaceholder] && isEmptyArgumentsObject(incoming.arguments))) {
      next.arguments = current.arguments;
    }
    if (next[emptyArgumentsPlaceholder] && stringifyToolInput(next.arguments)?.trim()) delete next[emptyArgumentsPlaceholder];
  }
  if (
    Array.isArray(current.partial_images)
    && (!Array.isArray(incoming.partial_images) || incoming.partial_images.length <= 0)
  ) {
    next.partial_images = current.partial_images;
  }
  preserveTerminalMarkers(existing, next);
  state.outputItems[index] = next;
  rememberOutputId(state, index, next);
  return next;
}

function ensureOutputItem(
  state: OpenAiResponsesAggregateState,
  index: number,
  factory: () => AggregateOutputItem,
): AggregateOutputItem {
  const existing = state.outputItems[index];
  if (existing) return existing;
  return setOutputItem(state, index, factory());
}

function resolveOutputIndex(
  state: OpenAiResponsesAggregateState,
  rawIndex: unknown,
  ...candidateIds: Array<unknown>
): number {
  if (typeof rawIndex === 'number' && Number.isFinite(rawIndex)) {
    return Math.max(0, Math.trunc(rawIndex));
  }
  for (const rawId of candidateIds) {
    const itemId = asTrimmedString(rawId);
    if (itemId && state.outputIndexById[itemId] !== undefined) {
      return state.outputIndexById[itemId];
    }
  }
  return state.outputItems.length;
}

function opensOutputText(payload?: Record<string, unknown>): boolean {
  return payload?.type === 'response.output_text.delta'
    || (payload?.type === 'response.content_part.added' && isRecord(payload.part) && payload.part.type === 'output_text');
}

function messageText(item: AggregateOutputItem | undefined, contentIndex = 0): string {
  const part = Array.isArray(item?.content) ? item.content[contentIndex] : undefined;
  return isRecord(part) && part.type === 'output_text' && typeof part.text === 'string' ? part.text : '';
}

function messageOutputIndex(
  state: OpenAiResponsesAggregateState, id: string, rawIndex?: unknown, text?: unknown, contentIndex = 0,
) {
  const known = id ? state.outputIndexById[id] : undefined;
  if (typeof rawIndex === 'number') {
    if (known !== undefined && known !== rawIndex) (state.textIndexAliases ??= new Map()).set(rawIndex, known);
    return known ?? state.textIndexAliases?.get(rawIndex) ?? rawIndex;
  }
  if (!id || known !== undefined) return known;
  const index = unboundResponsesTextIndex(state.unboundTextIndices);
  if (index === undefined || typeof text !== 'string') return undefined;
  const prefix = messageText(state.outputItems[index], contentIndex);
  return prefix && text.startsWith(prefix) ? index : undefined;
}

function ensureMessageItem(
  state: OpenAiResponsesAggregateState,
  payload?: Record<string, unknown>,
) {
  const itemId = asTrimmedString(payload?.item_id);
  const contentIndex = typeof payload?.content_index === 'number' && Number.isFinite(payload.content_index)
    ? Math.max(0, Math.trunc(payload.content_index)) : 0;
  const preferredIndex = messageOutputIndex(
    state, itemId, payload?.output_index, payload?.type === 'response.output_text.done' ? payload.text : undefined, contentIndex,
  ) ?? (itemId ? undefined : state.messageIndex);
  const index = resolveCompatibleOutputIndex(state, 'message', preferredIndex, itemId);
  const created = !state.outputItems[index];
  const item = ensureOutputItem(state, index, () => ({
    id: ensureOutputItemId(itemId, 'msg', index),
    type: 'message',
    role: 'assistant',
    status: 'in_progress',
    content: [],
  }));
  if (created && !itemId) markTerminalMarker(item, generatedMessageId);
  if (itemId) {
    if (!item.id) item.id = itemId;
    state.outputIndexById[itemId] = index;
  }
  if (created && opensOutputText(payload)) {
    if (!itemId) state.unboundTextIndices.add(index);
    else if (payload?.output_index == null) state.unindexedTextIndices.add(index);
  }
  if ((itemId && payload?.output_index != null)
    || payload?.type === 'response.output_text.done' || payload?.type === 'response.content_part.done') {
    state.unboundTextIndices.delete(index);
    state.unindexedTextIndices.delete(index);
  }
  const content: unknown[] = Array.isArray(item.content) ? item.content : [];
  item.content = content;
  state.messageIndex = index;
  return { index, item, content, contentIndex, created };
}

function ensureReasoningItem(
  state: OpenAiResponsesAggregateState,
  itemIdRaw: unknown,
  indexHint?: unknown,
): { index: number; item: AggregateOutputItem; summaryParts: unknown[]; created: boolean } {
  const itemId = asTrimmedString(itemIdRaw);
  const existingIndex = itemId
    ? state.reasoningIndexById[itemId]
    : Object.values(state.reasoningIndexById)[0];
  const index = existingIndex !== undefined
    ? resolveCompatibleOutputIndex(state, 'reasoning', existingIndex, itemId)
    : resolveCompatibleOutputIndex(state, 'reasoning', indexHint, itemId);
  const created = !state.outputItems[index];
  const item = ensureOutputItem(state, index, () => ({
    id: ensureOutputItemId(itemId, 'rs', index),
    type: 'reasoning',
    status: 'in_progress',
    summary: [],
  }));
  const summaryParts = Array.isArray(item.summary) ? item.summary : [];
  item.summary = summaryParts;
  return { index, item, summaryParts, created };
}

function ensureReasoningSummaryPart(
  state: OpenAiResponsesAggregateState,
  itemIdRaw: unknown,
  summaryIndexRaw: unknown,
  indexHint?: unknown,
): {
  item: AggregateOutputItem;
  summary: AggregateOutputItem;
  summaryParts: unknown[];
  index: number;
  summaryIndex: number;
  created: boolean;
  itemCreated: boolean;
  partCreated: boolean;
} {
  const reasoningState = ensureReasoningItem(state, itemIdRaw, indexHint);
  const summaryIndex = typeof summaryIndexRaw === 'number' && Number.isFinite(summaryIndexRaw)
    ? Math.max(0, Math.trunc(summaryIndexRaw))
    : 0;
  const { summaryParts } = reasoningState;
  const existing = summaryParts[summaryIndex];
  const partCreated = !isRecord(existing);
  const part = partCreated ? { type: 'summary_text', text: '' } : existing;
  if (partCreated) summaryParts[summaryIndex] = part;
  return {
    item: reasoningState.item,
    summary: part,
    summaryParts,
    index: reasoningState.index,
    summaryIndex,
    created: reasoningState.created || partCreated,
    itemCreated: reasoningState.created,
    partCreated,
  };
}

function ensureToolItem(
  state: OpenAiResponsesAggregateState,
  type: 'function_call' | 'custom_tool_call',
  payload: Record<string, unknown>,
): { index: number; item: AggregateOutputItem; created: boolean } {
  const itemId = asTrimmedString(payload.item_id);
  const callId = asTrimmedString(payload.call_id);
  const name = asTrimmedString(payload.name);
  const isFunction = type === 'function_call';
  const field = isFunction ? 'arguments' : 'input';
  const indices = isFunction ? state.functionIndexById : state.customToolIndexById;
  const existingIndex = (callId ? indices[callId] : undefined) ?? (itemId ? indices[itemId] : undefined);
  const index = resolveCompatibleOutputIndex(state, type, existingIndex ?? payload.output_index, itemId, callId);
  const created = !state.outputItems[index];
  const item = ensureOutputItem(state, index, () => ({
    id: ensureOutputItemId(itemId || (isFunction ? callId : ''), isFunction ? 'fc' : 'ct', index),
    type,
    status: 'in_progress',
    call_id: ensureOutputItemId(callId || itemId, 'call', index),
    name,
    [field]: '',
  }));
  // item_id 可以定位输出项，只有显式 call_id 能更新已经声明的调用 ID。
  if (callId || (itemId && !asTrimmedString(item.call_id))) item.call_id = callId || itemId;
  if (name) item.name = name;
  item[field] = stringifyToolInput(item[field]) ?? '';
  return { index, item, created };
}

function ensureImageGenerationItem(
  state: OpenAiResponsesAggregateState,
  itemIdRaw: unknown,
  indexHint?: number,
): { index: number; item: AggregateOutputItem; partialImages: unknown[]; created: boolean } {
  const itemId = asTrimmedString(itemIdRaw);
  const existingIndex = itemId ? state.imageGenerationIndexById[itemId] : undefined;
  const index = existingIndex !== undefined
    ? resolveCompatibleOutputIndex(state, 'image_generation_call', existingIndex, itemId)
    : resolveCompatibleOutputIndex(state, 'image_generation_call', indexHint, itemId);
  const created = !state.outputItems[index];
  const item = ensureOutputItem(state, index, () => ({
    id: ensureOutputItemId(itemId, 'img', index),
    type: 'image_generation_call',
    status: 'in_progress',
    result: null,
    partial_images: [],
  }));
  const partialImages = Array.isArray(item.partial_images) ? item.partial_images : [];
  item.partial_images = partialImages;
  return { index, item, partialImages, created };
}

function buildUsagePayload(usage: ResponsesUsageSummary): Record<string, unknown> {
  const payload: Record<string, unknown> = {
    input_tokens: usage.promptTokens,
    output_tokens: usage.completionTokens,
    total_tokens: usage.totalTokens,
  };
  const inputDetails: Record<string, unknown> = {};
  if ((usage.cacheReadTokens || 0) > 0) inputDetails.cached_tokens = usage.cacheReadTokens;
  if ((usage.cacheCreationTokens || 0) > 0) inputDetails.cache_creation_tokens = usage.cacheCreationTokens;
  if (Object.keys(inputDetails).length > 0) payload.input_tokens_details = inputDetails;
  return {
    ...payload,
    ...geminiUsageDetails(usage, 'responses'),
  };
}

function collectOutputText(state: OpenAiResponsesAggregateState): string {
  const parts: string[] = [];
  for (const item of state.outputItems) {
    if (!item) continue;
    if (asTrimmedString(item.type).toLowerCase() !== 'message') continue;
    const content = Array.isArray(item.content) ? item.content : [];
    for (const part of content) {
      if (!isRecord(part)) continue;
      const type = asTrimmedString(part.type).toLowerCase();
      if ((type === 'output_text' || type === 'text') && typeof part.text === 'string' && part.text) {
        parts.push(part.text);
      }
    }
  }
  return parts.join('');
}

function hydrateStateFromTerminalResponseOutput(
  state: OpenAiResponsesAggregateState,
  responsePayload: Record<string, unknown> | null | undefined,
): void {
  if (!Array.isArray(responsePayload?.output)) return;

  for (let index = 0; index < responsePayload.output.length; index += 1) {
    const item = responsePayload.output[index];
    if (!isRecord(item)) continue;
    const itemType = asTrimmedString(item.type).toLowerCase();
    if (!itemType) continue;
    // 终帧可能只列出部分输出项，数组位置不能覆盖此前通过 ID 定位的消息。
    const id = asTrimmedString(item.id);
    let preferredIndex: number | undefined;
    if (itemType === 'message' && id) {
      const text = messageText(item);
      preferredIndex = messageOutputIndex(state, id, item.output_index, text);
      if (preferredIndex === undefined && state.unboundTextIndices.has(index)) {
        const prefix = messageText(state.outputItems[index]);
        preferredIndex = text && prefix && !text.startsWith(prefix) ? state.outputItems.length : index;
      }
    } else {
      preferredIndex = state.outputIndexById[id];
    }
    const resolvedIndex = resolveCompatibleOutputIndex(state, itemType, preferredIndex ?? index, item.id, item.call_id);
    setOutputItem(state, resolvedIndex, cloneJsonValue(item));
  }
}

function materializeResponse(
  state: OpenAiResponsesAggregateState,
  streamContext: StreamTransformContext,
  usage: ResponsesUsageSummary,
  responseTemplate?: Record<string, unknown> | null,
  statusOverride?: 'completed' | 'failed' | 'incomplete',
): Record<string, unknown> {
  const base = responseTemplate ?? {};
  const responseId = ensureResponseId(
    asTrimmedString(base.id)
    || state.responseId
    || streamContext.id
    || state.modelName,
  );
  const createdAt = (
    typeof base.created_at === 'number' && Number.isFinite(base.created_at)
      ? base.created_at
      : (typeof base.created === 'number' && Number.isFinite(base.created) ? base.created : null)
  ) ?? state.createdAt ?? Math.floor(Date.now() / 1000);
  const aggregatedOutput = state.outputItems
    .filter((item): item is AggregateOutputItem => item !== undefined)
    .map((item) => {
      const status = asTrimmedString(item.status).toLowerCase();
      return {
        ...item,
        status: status && status !== 'in_progress'
          ? status
          : (state.failed ? 'failed' : state.incomplete ? 'incomplete' : 'completed'),
      };
    });
  const output = aggregatedOutput.length > 0
    ? aggregatedOutput
    : (Array.isArray(base.output) ? cloneJsonValue(base.output) : []);
  const outputText = collectOutputText(state)
    || (typeof base.output_text === 'string' ? base.output_text : '');

  return {
    ...base,
    id: responseId,
    object: 'response',
    created_at: createdAt,
    status: statusOverride ?? (state.failed ? 'failed' : state.incomplete ? 'incomplete' : 'completed'),
    model: asTrimmedString(base.model) || streamContext.model || state.modelName,
    output,
    output_text: outputText,
    usage: { ...buildUsagePayload(usage), ...state.usageExtras },
  };
}

function serializeOriginalResponsesEvent(eventType: string, payload: Record<string, unknown>): string[] {
  return [serializeSse(eventType, payload)];
}

function mergeImageGenerationFields(
  item: AggregateOutputItem,
  payload: Record<string, unknown>,
): void {
  const passthroughKeys = [
    'background',
    'output_format',
    'quality',
    'size',
    'revised_prompt',
    'mime_type',
  ] as const;

  for (const key of passthroughKeys) {
    if (payload[key] !== undefined) {
      item[key] = cloneJsonValue(payload[key]);
    }
  }
}

function sparseTextCandidate(state: OpenAiResponsesAggregateState, payload: Record<string, unknown>): SparseText | undefined {
  if (!opensOutputText(payload)) return;
  const id = asTrimmedString(payload.item_id);
  const index = typeof payload.output_index === 'number' ? payload.output_index : undefined;
  if (id && index === undefined && state.outputIndexById[id] === undefined) {
    const first = unboundResponsesTextIndex(state.unboundTextIndices);
    if (first !== undefined) return { id, index: first, first };
  } else if (!id && index !== undefined && !state.textIndexAliases?.has(index)) {
    const first = unboundResponsesTextIndex(state.unindexedTextIndices);
    if (first !== undefined && (first === index || !state.outputItems[index])) {
      return { id: asTrimmedString(state.outputItems[first]?.id), index, first };
    }
  }
}

function outputEventItemId(payload?: Record<string, unknown>): string {
  return asTrimmedString(payload?.item_id ?? (isRecord(payload?.item) ? payload.item.id : undefined));
}

function resolvesSparseText(pending: SparseText, payload?: Record<string, unknown>): boolean {
  if (!payload || payload.type === 'response.completed'
    || payload.type === 'response.incomplete' || payload.type === 'response.failed') return true;
  const id = outputEventItemId(payload);
  return (id === pending.id || payload.output_index === pending.index)
    && ((!!id && typeof payload.output_index === 'number')
      || payload.type === 'response.output_text.done' || payload.type === 'response.output_item.done');
}

function bindSparseText(
  state: OpenAiResponsesAggregateState, { first, id, index }: SparseText,
  frames: Record<string, unknown>[], start: number, end: number, payload?: Record<string, unknown>,
): boolean {
  const eventId = outputEventItemId(payload);
  let together = eventId === id && payload?.output_index === index;
  const single = eventId ? eventId === id && payload?.output_index == null : payload?.output_index === index;
  const contentIndex = typeof frames[start].content_index === 'number' ? frames[start].content_index : 0;
  let snapshot: unknown;
  if (single && payload?.type === 'response.output_text.done') snapshot = payload.text;
  if (single && payload?.type === 'response.output_item.done' && isRecord(payload.item)) {
    snapshot = messageText(payload.item, contentIndex);
  }
  if (isRecord(payload?.response) && Array.isArray(payload.response.output)) {
    const message = payload.response.output.find((entry) => isRecord(entry) && entry.type === 'message' && entry.id === id);
    snapshot = messageText(message, contentIndex);
  }
  const prefix = messageText(state.outputItems[first], contentIndex);
  if (!together && prefix && typeof snapshot === 'string' && snapshot.startsWith(prefix)) {
    const deltas = frames.slice(start, end).filter((frame) =>
      frame.type === 'response.output_text.delta' && (frame.content_index ?? 0) === contentIndex
      && (asTrimmedString(frame.item_id) === id || frame.output_index === index));
    together = snapshot.startsWith(deltas.map((frame) => frame.delta).join(''), prefix.length);
  }
  // 仅带 ID 的消息可能先占用了同号槽位；若是两条消息，给后到的下标另开一项。
  const separateIndex = state.unindexedTextIndices.has(first) && first === index ? state.outputItems.length : index;
  const target = together ? first : separateIndex;
  if (target !== index) (state.textIndexAliases ??= new Map()).set(index, target);
  if (together) {
    state.outputIndexById[id] = first;
    state.unboundTextIndices.delete(first);
    state.unindexedTextIndices.delete(first);
  }
  return together;
}

function flushSparseText(
  state: OpenAiResponsesAggregateState,
  context: StreamTransformContext,
  usage: ResponsesUsageSummary,
  payload?: Record<string, unknown>,
): string[] {
  const pending = state.pendingText;
  if (!pending || !resolvesSparseText(pending, payload)) return [];
  delete state.pendingText;
  const lines: string[] = [];
  const { frames } = pending;
  // 逐帧重放。后续消息可以由队内的配对事件确认，也可以由同一个终帧排空。
  for (const [start, frame] of frames.entries()) {
    const candidate = start === 0 ? pending : sparseTextCandidate(state, frame);
    if (candidate) {
      let end = start + 1;
      while (end < frames.length && !resolvesSparseText(candidate, frames[end])) end++;
      const evidence = frames[end] ?? payload;
      if (!resolvesSparseText(candidate, evidence)) {
        state.pendingText = { ...candidate, frames: frames.slice(start) };
        break;
      }
      const together = bindSparseText(state, candidate, frames, start, end, evidence);
      if (together && frame.type === 'response.content_part.added') continue;
    }
    lines.push(...applyOriginalResponsesPayload(state, String(frame.type), frame, context, usage));
  }
  return lines;
}

function finishFunctionArguments(item: AggregateOutputItem) {
  if (!item[emptyArgumentsPlaceholder]) return;
  if (!stringifyToolInput(item.arguments)?.trim()) item.arguments = '{}';
  delete item[emptyArgumentsPlaceholder];
}

function applyOriginalResponsesPayload(
  state: OpenAiResponsesAggregateState,
  eventType: string,
  payload: Record<string, unknown>,
  streamContext: StreamTransformContext,
  usage: ResponsesUsageSummary,
): string[] {
  switch (eventType) {
    case 'response.output_item.added':
    case 'response.output_item.done': {
      const item = cloneRecord(payload.item) || {};
      const itemType = asTrimmedString(item.type).toLowerCase();
      const id = outputEventItemId(payload);
      // 先到的无下标正文可能已占用工具声明的下标，后续事件沿用实际分配的位置。
      const outputIndex = resolveCompatibleOutputIndex(state, itemType, itemType === 'message'
        ? messageOutputIndex(state, id, payload.output_index,
          eventType === 'response.output_item.done' ? messageText(item) : undefined)
        : state.outputIndexById[id] ?? payload.output_index, id);
      if (Object.keys(item).length > 0) {
        if (itemType === 'reasoning') {
          const reasoningState = ensureReasoningItem(state, item.id, outputIndex);
          const preservedSummary = !Array.isArray(item.summary) || item.summary.length === 0
            ? reasoningState.summaryParts
            : null;
          const next = {
            ...reasoningState.item,
            ...item,
          };
          if (eventType === 'response.output_item.done' && !asTrimmedString(next.status)) {
            next.status = 'completed';
          }
          if (preservedSummary) {
            next.summary = preservedSummary;
          }
          const stored = setOutputItem(state, reasoningState.index, next);
          if (preservedSummary) {
            stored.summary = preservedSummary;
          }
          if (eventType === 'response.output_item.done') {
            markTerminalMarker(stored, outputItemDoneMarker);
          }
          return [
            ...(eventType === 'response.output_item.done' ? buildMissingSubordinateDoneEventsForItem(state, stored, reasoningState.index) : []),
            ...serializeOriginalResponsesEvent(eventType, {
              ...payload,
              output_index: reasoningState.index,
              item: stored,
            }),
          ];
        }
        const existing = state.outputItems[outputIndex] ?? {};
        const next = {
          ...existing,
          ...item,
        };
        if (eventType === 'response.output_item.done' && !asTrimmedString(next.status)) {
          next.status = 'completed';
        }
        const preservedContent = (
          (!Array.isArray(item.content) || item.content.length === 0) && Array.isArray(existing.content)
        )
          ? existing.content
          : null;
        const preservedSummary = (
          (!Array.isArray(item.summary) || item.summary.length === 0) && Array.isArray(existing.summary)
        )
          ? existing.summary
          : null;
        const preservedPartialImages = (
          (!Array.isArray(item.partial_images) || item.partial_images.length === 0) && Array.isArray(existing.partial_images)
        )
          ? existing.partial_images
          : null;
        if (preservedContent) next.content = preservedContent;
        if (preservedSummary) next.summary = preservedSummary;
        if (preservedPartialImages) next.partial_images = preservedPartialImages;
        const stored = setOutputItem(state, outputIndex, next);
        if (preservedContent) stored.content = preservedContent;
        if (preservedSummary) stored.summary = preservedSummary;
        if (preservedPartialImages) stored.partial_images = preservedPartialImages;
        if (eventType === 'response.output_item.done') {
          finishFunctionArguments(stored);
          markTerminalMarker(stored, outputItemDoneMarker);
        }
      }
      const stored = state.outputItems[outputIndex];
      if (eventType === 'response.output_item.added' && stored?.type === 'function_call'
        && isEmptyArgumentsObject(stored.arguments)) {
        // 回退值与增量分开，空白不能消耗回退，也不能让失败帧带上完整参数。
        stored[emptyArgumentsPlaceholder] = true;
        stored.arguments = '';
      }
      return [
        ...(eventType === 'response.output_item.done' && stored
          ? buildMissingSubordinateDoneEventsForItem(state, stored, outputIndex)
          : []),
        ...serializeOriginalResponsesEvent(eventType, {
          ...payload,
          ...((stored?.type === 'message' || typeof payload.output_index === 'number') && { output_index: outputIndex }),
          item: state.outputItems[outputIndex] ?? payload.item,
        }),
      ];
    }
    case 'response.content_part.added':
    case 'response.content_part.done': {
      const lines: string[] = [];
      const messageState = ensureMessageItem(state, payload);
      const message = messageState.item;
      if (messageState.created) {
        lines.push(serializeOutputItemAdded(state, messageState.index, message));
      }
      const { content, contentIndex } = messageState;
      const existing = content[contentIndex];
      let part = isRecord(existing) ? existing : null;
      const incomingPart = cloneRecord(payload.part);
      const partCreated = !part && !!incomingPart;
      if (incomingPart) {
        part = part ? { ...part, ...incomingPart } : incomingPart;
        preservePartText(existing, part);
        content[contentIndex] = part;
      }
      if (eventType === 'response.content_part.done' && partCreated && part) {
        lines.push(serializeContentPartAdded(state, messageState.index, asTrimmedString(message.id), contentIndex, part));
      }
      if (eventType === 'response.content_part.done' && part) {
        markTerminalMarker(part, contentPartDoneMarker);
      }
      return [
        ...lines,
        ...serializeOriginalResponsesEvent(eventType, {
          ...payload,
          ...(part && { part }),
          content_index: contentIndex,
          output_index: messageState.index,
          item_id: asTrimmedString(message.id) || payload.item_id,
        }),
      ];
    }
    case 'response.refusal.delta':
    case 'response.refusal.done':
    case 'response.output_text.delta':
    case 'response.output_text.done': {
      const lines: string[] = [];
      const { index, item, content, contentIndex, created } = ensureMessageItem(state, payload);
      if (created) lines.push(serializeOutputItemAdded(state, index, item));
      const type = eventType.startsWith('response.refusal.') ? 'refusal' : 'output_text';
      const field = type === 'refusal' ? 'refusal' : 'text';
      const previous = content[contentIndex];
      const part = isRecord(previous) && previous.type === type ? previous : { type, [field]: '' };
      if (part !== previous) {
        content[contentIndex] = part;
        lines.push(serializeContentPartAdded(state, index, asTrimmedString(item.id), contentIndex, part));
      }
      const done = eventType.endsWith('.done');
      if (done) {
        part[field] = String(payload[field] ?? '') || part[field];
        if (type === 'output_text') markTerminalMarker(part, outputTextDoneMarker);
      } else if (typeof payload.delta === 'string') {
        part[field] = String(part[field] ?? '') + payload.delta;
      }
      return [
        ...lines,
        ...serializeOriginalResponsesEvent(eventType, {
          ...payload,
          ...(done && { [field]: part[field] }),
          content_index: contentIndex,
          output_index: index,
          item_id: asTrimmedString(item.id) || payload.item_id,
        }),
      ];
    }
    case 'response.function_call_arguments.delta':
    case 'response.function_call_arguments.done': {
      const lines: string[] = [];
      const entry = ensureToolItem(state, 'function_call', payload);
      if (entry.created) {
        lines.push(serializeOutputItemAdded(state, entry.index, entry.item));
      }
      if (eventType === 'response.function_call_arguments.done') {
        const args = stringifyToolInput(payload.arguments) ?? '';
        if (!shouldKeepFunctionArguments(entry.item.arguments, args)) entry.item.arguments = args;
        finishFunctionArguments(entry.item);
        markTerminalMarker(entry.item, functionCallArgumentsDoneMarker);
      } else if (typeof payload.delta === 'string' && payload.delta) {
        entry.item.arguments = `${entry.item.arguments}${payload.delta}`;
        if (payload.delta.trim()) delete entry.item[emptyArgumentsPlaceholder];
      }
      return [
        ...lines,
        ...serializeOriginalResponsesEvent(eventType, {
          ...payload,
          output_index: entry.index,
          item_id: asTrimmedString(entry.item.id) || payload.item_id,
          call_id: asTrimmedString(entry.item.call_id) || payload.call_id,
          ...(eventType === 'response.function_call_arguments.done' && { arguments: entry.item.arguments }),
          ...(asTrimmedString(entry.item.name) ? { name: entry.item.name } : {}),
        }),
      ];
    }
    case 'response.custom_tool_call_input.delta':
    case 'response.custom_tool_call_input.done': {
      const lines: string[] = [];
      const entry = ensureToolItem(state, 'custom_tool_call', payload);
      if (entry.created) {
        lines.push(serializeOutputItemAdded(state, entry.index, entry.item));
      }
      if (eventType === 'response.custom_tool_call_input.done') {
        entry.item.input = stringifyToolInput(payload.input) ?? '';
        markTerminalMarker(entry.item, customToolInputDoneMarker);
      } else {
        entry.item.input = `${typeof entry.item.input === 'string' ? entry.item.input : ''}${typeof payload.delta === 'string' ? payload.delta : ''}`;
      }
      return [
        ...lines,
        ...serializeOriginalResponsesEvent(eventType, {
          ...payload,
          output_index: entry.index,
          item_id: asTrimmedString(entry.item.id) || payload.item_id,
          call_id: asTrimmedString(entry.item.call_id) || payload.call_id,
          ...(asTrimmedString(entry.item.name) ? { name: entry.item.name } : {}),
        }),
      ];
    }
    case 'response.reasoning_summary_part.added':
    case 'response.reasoning_summary_part.done': {
      const lines: string[] = [];
      const summaryState = ensureReasoningSummaryPart(state, payload.item_id, payload.summary_index, payload.output_index);
      if (summaryState.itemCreated) {
        lines.push(serializeOutputItemAdded(state, summaryState.index, summaryState.item));
      }
      if (summaryState.partCreated && eventType === 'response.reasoning_summary_part.done') {
        lines.push(serializeReasoningSummaryPartAdded(
          state,
          summaryState.index,
          asTrimmedString(summaryState.item.id),
          summaryState.summaryIndex,
          summaryState.summary,
        ));
      }
      const part = cloneRecord(payload.part);
      if (part) {
        const mergedPart = { ...summaryState.summary, ...part };
        summaryState.summaryParts[summaryState.summaryIndex] = mergedPart;
        if (eventType === 'response.reasoning_summary_part.done') {
          markTerminalMarker(mergedPart, reasoningSummaryPartDoneMarker);
        }
      } else if (eventType === 'response.reasoning_summary_part.done') {
        markTerminalMarker(summaryState.summary, reasoningSummaryPartDoneMarker);
      }
      return [
        ...lines,
        ...serializeOriginalResponsesEvent(eventType, {
          ...payload,
          output_index: summaryState.index,
          item_id: asTrimmedString(summaryState.item.id) || payload.item_id,
        }),
      ];
    }
    case 'response.reasoning_summary_text.delta':
    case 'response.reasoning_summary_text.done': {
      const lines: string[] = [];
      const summaryState = ensureReasoningSummaryPart(state, payload.item_id, payload.summary_index, payload.output_index);
      if (summaryState.itemCreated) {
        lines.push(serializeOutputItemAdded(state, summaryState.index, summaryState.item));
      }
      if (summaryState.partCreated) {
        lines.push(serializeReasoningSummaryPartAdded(
          state,
          summaryState.index,
          asTrimmedString(summaryState.item.id),
          summaryState.summaryIndex,
          summaryState.summary,
        ));
      }
      if (eventType === 'response.reasoning_summary_text.done') {
        summaryState.summary.text = typeof payload.text === 'string' ? payload.text : String(payload.text ?? '');
        markTerminalMarker(summaryState.summary, reasoningSummaryTextDoneMarker);
      } else {
        summaryState.summary.text = `${typeof summaryState.summary.text === 'string' ? summaryState.summary.text : ''}${typeof payload.delta === 'string' ? payload.delta : ''}`;
      }
      return [
        ...lines,
        ...serializeOriginalResponsesEvent(eventType, {
          ...payload,
          output_index: summaryState.index,
          item_id: asTrimmedString(summaryState.item.id) || payload.item_id,
        }),
      ];
    }
    case 'response.image_generation_call.generating':
    case 'response.image_generation_call.in_progress':
    case 'response.image_generation_call.partial_image':
    case 'response.image_generation_call.completed': {
      const lines: string[] = [];
      const entry = ensureImageGenerationItem(
        state,
        payload.item_id,
        resolveCompatibleOutputIndex(state, 'image_generation_call', payload.output_index, payload.item_id),
      );
      if (entry.created) {
        lines.push(serializeOutputItemAdded(state, entry.index, entry.item));
      }
      if (eventType === 'response.image_generation_call.partial_image') {
        entry.partialImages.push({
          partial_image_index: payload.partial_image_index,
          partial_image_b64: payload.partial_image_b64,
        });
      }
      mergeImageGenerationFields(entry.item, payload);
      if (payload.result !== undefined) {
        entry.item.result = payload.result;
      }
      if (eventType === 'response.image_generation_call.completed') {
        entry.item.status = 'completed';
      }
      return [
        ...lines,
        ...serializeOriginalResponsesEvent(eventType, {
          ...payload,
          output_index: entry.index,
          item_id: asTrimmedString(entry.item.id) || payload.item_id,
        }),
      ];
    }
    case 'response.completed':
    case 'response.failed':
    case 'response.incomplete': {
      const status = eventType === 'response.completed' ? 'completed'
        : eventType === 'response.incomplete' ? 'incomplete' : 'failed';
      const responsePayload = cloneRecord(payload.response);
      mergeUsageExtras(state, responsePayload?.usage ?? payload.usage);
      hydrateStateFromTerminalResponseOutput(state, responsePayload);
      const terminalLines = buildSyntheticTerminalItemDoneEvents(state, status);
      state[status] = true;
      const response = materializeResponse(state, streamContext, usage, responsePayload, status);
      return [...terminalLines, serializeSse(eventType, { ...payload, response })];
    }
    default:
      mergeUsageExtras(state, payload.usage);
      return serializeOriginalResponsesEvent(eventType, payload);
  }
}

function buildSyntheticMessageEvents(
  state: OpenAiResponsesAggregateState,
  kind: 'output_text' | 'refusal',
  delta: string,
): string[] {
  const lines: string[] = [];
  const { item, content, index, created } = ensureMessageItem(state);
  if (created) lines.push(serializeOutputItemAdded(state, index, item));
  const field = kind === 'refusal' ? 'refusal' : 'text';
  let contentIndex = content.findIndex((part) => isRecord(part) && part.type === kind);
  if (contentIndex < 0) {
    const part = { type: kind, [field]: '' };
    contentIndex = content.push(part) - 1;
    lines.push(serializeContentPartAdded(state, index, asTrimmedString(item.id), contentIndex, part));
  }
  const part = content[contentIndex] as AggregateOutputItem;
  part[field] = String(part[field]) + delta;
  lines.push(writeEvent(state, 'response.' + kind + '.delta', {
    output_index: index, item_id: item.id, content_index: contentIndex, delta,
  }));
  return lines;
}

function buildSyntheticReasoningEvents(
  state: OpenAiResponsesAggregateState,
  delta?: string,
  reasoningSignature?: string,
): string[] {
  const lines: string[] = [];
  const signature = reasoningSignature?.trim();
  if (!signature && !delta) return lines;
  const reasoningState = ensureReasoningItem(state, '', state.outputItems.length);
  if (signature) {
    reasoningState.item.encrypted_content = signature;
  }

  if (reasoningState.created) lines.push(serializeOutputItemAdded(state, reasoningState.index, reasoningState.item));

  if (!delta) {
    return lines;
  }

  const summaryState = ensureReasoningSummaryPart(
    state,
    reasoningState.item.id,
    0,
    reasoningState.index,
  );
  const itemId = asTrimmedString(summaryState.item.id);
  const currentText = typeof summaryState.summary.text === 'string' ? summaryState.summary.text : '';
  if (summaryState.partCreated) {
    lines.push(serializeReasoningSummaryPartAdded(state, summaryState.index, itemId, 0, summaryState.summary));
  }
  summaryState.summary.text = currentText + delta;
  lines.push(writeEvent(state, 'response.reasoning_summary_text.delta', {
    item_id: itemId,
    output_index: summaryState.index,
    summary_index: 0,
    delta,
  }));
  return lines;
}

function buildSyntheticToolEvents(
  state: OpenAiResponsesAggregateState,
  event: OpenAiResponsesStreamEvent,
): string[] {
  const lines: string[] = [];
  for (const toolDelta of event.toolCallDeltas ?? []) {
    // 上游工具序号和下游 output_index 是不同的坐标，消息和推理也会占用输出项。
    const outputIndex = state.toolOutputIndices.get(toolDelta.index) ?? state.outputItems.length;
    const entry = ensureToolItem(state, 'function_call', {
      call_id: toolDelta.id, name: toolDelta.name, output_index: outputIndex,
    });
    state.toolOutputIndices.set(toolDelta.index, entry.index);
    if (entry.created) {
      // 工具后的正文需要新的消息项。已知调用的后续参数仍回到原来的输出项。
      state.messageIndex = null;
      lines.push(serializeOutputItemAdded(state, entry.index, entry.item));
    }
    if (toolDelta.argumentsDelta !== undefined && toolDelta.argumentsDelta.length > 0) {
      entry.item.arguments = `${typeof entry.item.arguments === 'string' ? entry.item.arguments : ''}${toolDelta.argumentsDelta}`;
      lines.push(writeEvent(state, 'response.function_call_arguments.delta', {
        item_id: entry.item.id,
        call_id: entry.item.call_id,
        output_index: entry.index,
        name: entry.item.name,
        delta: toolDelta.argumentsDelta,
      }));
    }
  }
  return lines;
}

function buildMissingSubordinateDoneEventsForItem(
  state: OpenAiResponsesAggregateState,
  item: AggregateOutputItem,
  index: number,
): string[] {
  const lines: string[] = [];
  const itemType = asTrimmedString(item.type).toLowerCase();
  const itemId = ensureOutputItemId(asTrimmedString(item.id), 'out', index);
  item.id = itemId;

  if (itemType === 'message') {
    const content = Array.isArray(item.content) ? item.content as AggregateOutputItem[] : [];
    for (let contentIndex = 0; contentIndex < content.length; contentIndex += 1) {
      const part = content[contentIndex];
      if (!isRecord(part)) continue;
      const partType = asTrimmedString(part.type).toLowerCase();
      const text = typeof part.text === 'string' ? part.text : String(part.text ?? '');
      if ((partType === 'output_text' || partType === 'text') && !hasTerminalMarker(part, outputTextDoneMarker)) {
        lines.push(writeEvent(state, 'response.output_text.done', {
          output_index: index,
          item_id: itemId,
          content_index: contentIndex,
          text,
        }));
        markTerminalMarker(part, outputTextDoneMarker);
      }
      if (!state.nativeResponses && partType === 'refusal' && !hasTerminalMarker(part, contentPartDoneMarker)) {
        lines.push(writeEvent(state, 'response.refusal.done', {
          output_index: index, item_id: itemId, content_index: contentIndex, refusal: part.refusal,
        }));
      }
      if (!hasTerminalMarker(part, contentPartDoneMarker)) {
        lines.push(writeEvent(state, 'response.content_part.done', {
          output_index: index,
          item_id: itemId,
          content_index: contentIndex,
          part: cloneJsonValue(part),
        }));
        markTerminalMarker(part, contentPartDoneMarker);
      }
    }
  } else if (itemType === 'reasoning') {
    const summary = Array.isArray(item.summary) ? item.summary as AggregateOutputItem[] : [];
    for (let summaryIndex = 0; summaryIndex < summary.length; summaryIndex += 1) {
      const part = summary[summaryIndex];
      if (!isRecord(part)) continue;
      const text = typeof part.text === 'string' ? part.text : String(part.text ?? '');
      if (!hasTerminalMarker(part, reasoningSummaryTextDoneMarker)) {
        lines.push(writeEvent(state, 'response.reasoning_summary_text.done', {
          item_id: itemId,
          output_index: index,
          summary_index: summaryIndex,
          text,
        }));
        markTerminalMarker(part, reasoningSummaryTextDoneMarker);
      }
      if (!hasTerminalMarker(part, reasoningSummaryPartDoneMarker)) {
        lines.push(writeEvent(state, 'response.reasoning_summary_part.done', {
          item_id: itemId,
          output_index: index,
          summary_index: summaryIndex,
          part: cloneJsonValue(part),
        }));
        markTerminalMarker(part, reasoningSummaryPartDoneMarker);
      }
    }
  } else if (itemType === 'function_call') {
    const callId = asTrimmedString(item.call_id) || itemId;
    const name = asTrimmedString(item.name);
    const argumentsText = stringifyToolInput(item.arguments) ?? '';
    if (!hasTerminalMarker(item, functionCallArgumentsDoneMarker)) {
      lines.push(writeEvent(state, 'response.function_call_arguments.done', {
        item_id: itemId,
        call_id: callId,
        output_index: index,
        ...(name ? { name } : {}),
        arguments: argumentsText,
      }));
      markTerminalMarker(item, functionCallArgumentsDoneMarker);
    }
  } else if (itemType === 'custom_tool_call') {
    const callId = asTrimmedString(item.call_id) || itemId;
    const name = asTrimmedString(item.name);
    const inputText = stringifyToolInput(item.input) ?? '';
    if (!hasTerminalMarker(item, customToolInputDoneMarker)) {
      lines.push(writeEvent(state, 'response.custom_tool_call_input.done', {
        item_id: itemId,
        call_id: callId,
        output_index: index,
        ...(name ? { name } : {}),
        input: inputText,
      }));
      markTerminalMarker(item, customToolInputDoneMarker);
    }
  }

  return lines;
}

function buildSyntheticTerminalItemDoneEvents(
  state: OpenAiResponsesAggregateState,
  status: 'completed' | 'failed' | 'incomplete',
): string[] {
  const lines: string[] = [];

  for (let index = 0; index < state.outputItems.length; index += 1) {
    const item = state.outputItems[index];
    if (!item) continue;

    if (status !== 'failed') finishFunctionArguments(item);
    const currentStatus = asTrimmedString(item.status).toLowerCase();
    const itemTerminal = isTerminalStatus(currentStatus);
    const unfinishedTool = status === 'failed' && item.type === 'function_call'
      && (!item.arguments || hasPartialToolArguments(item.arguments));
    if (!unfinishedTool) {
      lines.push(...buildMissingSubordinateDoneEventsForItem(state, item, index));
    }

    if (!hasTerminalMarker(item, outputItemDoneMarker)) {
      if (!itemTerminal) {
        item.status = status;
      }
      lines.push(writeEvent(state, 'response.output_item.done', {
        output_index: index,
        item: cloneJsonValue(item),
      }));
      markTerminalMarker(item, outputItemDoneMarker);
    }
  }

  return lines;
}

export function serializeConvertedResponsesEvents(input: {
  state: OpenAiResponsesAggregateState;
  streamContext: StreamTransformContext;
  event: OpenAiResponsesStreamEvent;
  usage: ResponsesUsageSummary;
}): string[] {
  const { state, streamContext, event, usage } = input;
  mergeUsageExtras(state, event.responsesPayload && isRecord(event.responsesPayload) ? event.responsesPayload.usage : undefined);

  if (event.responsesEventType && event.responsesPayload) {
    state.nativeResponses = true;
    const lines = flushSparseText(state, streamContext, usage, event.responsesPayload);
    if (!state.pendingText) {
      const candidate = sparseTextCandidate(state, event.responsesPayload);
      if (candidate) state.pendingText = { ...candidate, frames: [] };
    }
    if (state.pendingText) state.pendingText.frames.push(event.responsesPayload);
    else lines.push(...applyOriginalResponsesPayload(state, event.responsesEventType, event.responsesPayload, streamContext, usage));
    return lines;
  }

  // 累计快照在归一化时已补差。这里的增量即使与上一段重叠也要完整追加。
  const lines = beginResponse(state, streamContext);
  lines.push(...buildSyntheticReasoningEvents(state, event.reasoningDelta, event.reasoningSignature));
  if (event.contentDelta) lines.push(...buildSyntheticMessageEvents(state, 'output_text', event.contentDelta));
  if (event.refusalDelta) lines.push(...buildSyntheticMessageEvents(state, 'refusal', event.refusalDelta));
  lines.push(...buildSyntheticToolEvents(state, event));
  return lines;
}

export function flushPendingResponsesText(
  state: OpenAiResponsesAggregateState,
  streamContext: StreamTransformContext,
  usage: ResponsesUsageSummary,
): string[] {
  // 原生流只排出待确认的正文，不能从归一化副本再补一遍。
  if (state.nativeResponses) return flushSparseText(state, streamContext, usage);
  const event: OpenAiResponsesStreamEvent = {};
  if (!flushThinkTagDelta(streamContext.thinkTagParser, event)) return [];
  return serializeConvertedResponsesEvents({ state, streamContext, event, usage });
}

type TerminalStatus = 'completed' | 'incomplete' | 'failed';

function endResponse(
  state: OpenAiResponsesAggregateState,
  context: StreamTransformContext,
  usage: ResponsesUsageSummary,
  status: TerminalStatus,
  template?: Record<string, unknown> | null,
  error?: Record<string, unknown>,
  interrupted = false,
): string[] {
  const lines = beginResponse(state, context);
  lines.push(...flushPendingResponsesText(state, context, usage));
  lines.push(...buildSyntheticTerminalItemDoneEvents(state, status));
  state[status] = true;
  const response = materializeResponse(state, context, usage, template, status);
  if (error) response.error = error;
  lines.push(writeEvent(state, 'response.' + status, { response, ...(error && { error }) }));
  if (!interrupted) lines.push(serializeDone());
  return lines;
}

export function completeResponsesStream(
  state: OpenAiResponsesAggregateState,
  streamContext: StreamTransformContext,
  usage: ResponsesUsageSummary,
  limited = false,
): string[] {
  if (state.failed || state.completed || state.incomplete) return [serializeDone()];
  return limited
    ? endResponse(state, streamContext, usage, 'incomplete', { incomplete_details: { reason: 'max_output_tokens' } })
    : endResponse(state, streamContext, usage, 'completed');
}

// 完整响应拆流时复用相同的起始、增量和关闭事件。完整的输出项只作为最后的快照。
export function serializeFinalResponseEvents(
  context: StreamTransformContext,
  usage: ResponsesUsageSummary,
  response: Record<string, unknown>,
  status: TerminalStatus,
  error?: Record<string, unknown>,
) {
  const state = createOpenAiResponsesAggregateState(context.model);
  const createdPayload = createResponseSnapshot(state, context, response);
  const lines = beginResponse(state, context, createdPayload);
  mergeUsageExtras(state, response.usage);
  const output = Array.isArray(response.output) ? response.output : [];
  for (const raw of output) {
    if (!isRecord(raw)) continue;
    const index = state.outputItems.length;
    const id = ensureOutputItemId(asTrimmedString(raw.id), 'out', index);
    const item = setOutputItem(state, index, { ...raw, id });
    lines.push(serializeOutputItemAdded(state, index, item));
    const base = { output_index: index, item_id: id };
    if (item.type === 'message' && Array.isArray(item.content)) {
      for (const [partIndex, part] of item.content.entries()) {
        if (!isRecord(part)) continue;
        lines.push(serializeContentPartAdded(state, index, id, partIndex, part));
        const refusal = part.type === 'refusal';
        const delta = refusal ? part.refusal : part.text;
        if (typeof delta === 'string' && delta) {
          lines.push(writeEvent(state, refusal ? 'response.refusal.delta' : 'response.output_text.delta',
            { ...base, content_index: partIndex, delta }));
        }
      }
    } else if (item.type === 'reasoning' && Array.isArray(item.summary)) {
      for (const [summaryIndex, part] of item.summary.entries()) {
        if (!isRecord(part)) continue;
        lines.push(serializeReasoningSummaryPartAdded(state, index, id, summaryIndex, part));
        if (part.text) lines.push(writeEvent(state, 'response.reasoning_summary_text.delta',
          { ...base, summary_index: summaryIndex, delta: part.text }));
      }
    } else if (item.type === 'function_call' || item.type === 'custom_tool_call') {
      const custom = item.type === 'custom_tool_call';
      const delta = stringifyToolInput(custom ? item.input : item.arguments);
      if (delta) lines.push(writeEvent(state, custom ? 'response.custom_tool_call_input.delta' : 'response.function_call_arguments.delta',
        { ...base, call_id: item.call_id, name: item.name, delta }));
    }
  }
  lines.push(...endResponse(state, context, usage, status, response, error));
  return { lines, createdPayload };
}

/** 失败原因可能在顶层的 error 或 message，也可能像 response.failed 那样在 response.error 里。 */
export function getResponsesStreamFailureMessage(payload: unknown, fallback = 'upstream stream failed'): string {
  if (!isRecord(payload)) return fallback;
  const candidates = [
    isRecord(payload.error) ? payload.error.message : undefined,
    payload.message,
    isRecord(payload.response) && isRecord(payload.response.error) ? payload.response.error.message : undefined,
  ];
  for (const candidate of candidates) {
    if (typeof candidate === 'string' && candidate.trim()) return candidate.trim();
  }
  return fallback;
}

export function failResponsesStream(
  state: OpenAiResponsesAggregateState,
  streamContext: StreamTransformContext,
  usage: ResponsesUsageSummary,
  payload: unknown,
  interrupted = false,
): string[] {
  if (state.failed) return [];
  const errorPayload = cloneRecord(payload);
  // 整包失败直接返回响应对象，流式错误则可能把同一份快照放在 response 中。
  const response = cloneRecord(errorPayload?.response) ?? (
    errorPayload?.object === 'response' || errorPayload?.status === 'failed' || Array.isArray(errorPayload?.output)
      ? errorPayload : null
  );
  const failedFrame = errorPayload?.type === 'response.failed' ? errorPayload
    : response ? { type: 'response.failed', response } : undefined;
  const pendingLines = flushSparseText(state, streamContext, usage, failedFrame);
  if (state.nativeResponses && typeof failedFrame?.sequence_number === 'number') {
    return [
      ...pendingLines,
      ...applyOriginalResponsesPayload(state, 'response.failed', failedFrame, streamContext, usage),
      serializeDone(),
    ];
  }
  mergeUsageExtras(state, response?.usage ?? errorPayload?.usage);
  hydrateStateFromTerminalResponseOutput(state, response);
  const message = getResponsesStreamFailureMessage(errorPayload);
  const error = { type: 'upstream_error', ...cloneRecord(errorPayload?.error ?? response?.error), message };
  return [...pendingLines, ...endResponse(state, streamContext, usage, 'failed', response, error, interrupted)];
}
