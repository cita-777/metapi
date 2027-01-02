import { hasPartialToolArguments } from '../../shared/protocolLifecycle.js';
import { flushThinkTagDelta } from '../../shared/thinkTagParser.js';
import { serializeSse } from '../../shared/streamEvents.js';
import { asTrimmedString, isRecord, cloneJsonValue } from '../../../shared/values.js';
import { ensureResponseId } from './responseId.js';
import { buildResponsesUsage } from '../usage.js';
import {
  allocateOutputId, isEmptyArgumentsObject, shouldKeepFunctionArguments, stringifyToolInput,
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
  upstreamUsagePresent?: boolean;
  cacheReadTokens?: number;
  cacheCreationTokens?: number;
  promptTokensIncludeCache?: boolean | null;
};

const emptyArgumentsPlaceholder = Symbol('responses.function_call.empty_arguments');
const explicitItemId = Symbol('responses.output_item.explicit_id');
const explicitCallId = Symbol('responses.output_item.explicit_call_id');
type OutputIdentity = { itemId?: unknown; callId?: unknown };
type AggregateOutputItem = Record<string, unknown> & {
  [emptyArgumentsPlaceholder]?: true;
  [explicitItemId]?: string;
  [explicitCallId]?: string;
};
type AggregateOutputMetaCarrier = AggregateOutputItem & { [key: symbol]: true | string | undefined };
type SparseText = { id: string; index: number; first: number };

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
  emittedItemIds: Set<string>;
  messageIndex: number | null;
  unboundTextIndices: Set<number>;
  unindexedTextIndices: Set<number>;
  textIndexAliases?: Map<number, number>;
  outputIndexAliases?: Map<string, number>;
  outputSourceIndexBySlot?: Map<number, number>;
  pendingText?: SparseText & { frames: Record<string, unknown>[] };
  reasoningIndex?: number;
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
  filtered?: boolean;
};

export function createOpenAiResponsesAggregateState(modelName: string): OpenAiResponsesAggregateState {
  return {
    modelName,
    responseId: null,
    createdAt: null,
    outputItems: [],
    outputIndexById: Object.create(null),
    emittedItemIds: new Set(),
    messageIndex: null,
    unboundTextIndices: new Set(),
    unindexedTextIndices: new Set(),
    reasoningIndexById: Object.create(null),
    functionIndexById: Object.create(null),
    customToolIndexById: Object.create(null),
    imageGenerationIndexById: Object.create(null),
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

function outputIndicesForType(state: OpenAiResponsesAggregateState, type: string) {
  if (type === 'function_call') return state.functionIndexById;
  if (type === 'custom_tool_call') return state.customToolIndexById;
  if (type === 'reasoning') return state.reasoningIndexById;
  if (type === 'image_generation_call') return state.imageGenerationIndexById;
}

function bindOutputIdentity(
  state: OpenAiResponsesAggregateState, index: number, item: AggregateOutputItem, identity: OutputIdentity,
) {
  const itemType = asTrimmedString(item.type).toLowerCase();
  // 只索引上游实际给出的字段。已发出的 item.id 保持不变，迟到的 ID 仅用作别名。
  const indices = outputIndicesForType(state, itemType);
  const itemId = asTrimmedString(identity.itemId);
  if (itemId) {
    item[explicitItemId] ??= itemId;
    if (!asTrimmedString(item.id)) item.id = allocateOutputId(state.emittedItemIds, itemId);
    state.outputIndexById[itemId] = index;
    if (indices) indices[itemId] = index;
  }
  if (itemType === 'message') {
    state.messageIndex ??= index;
    return;
  }
  const callId = asTrimmedString(identity.callId);
  if (callId) {
    item[explicitCallId] = callId;
    item.call_id = callId;
    if (indices) indices[callId] = index;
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
  identity: OutputIdentity,
  fallbackIndex = state.outputItems.length,
): number {
  const itemId = asTrimmedString(identity.itemId);
  const callId = asTrimmedString(identity.callId);
  const indices = outputIndicesForType(state, expectedType);
  let known: number | undefined;
  for (const id of [callId, itemId]) {
    if (!id) continue;
    const slot = indices?.[id] ?? state.outputIndexById[id];
    if (slot !== undefined && asTrimmedString(state.outputItems[slot]?.type).toLowerCase() === expectedType) {
      known = slot;
      break;
    }
  }

  // 只有上游显式下标参与重排。终帧数组位置和跨协议已分配的槽位直接回填。
  const source = typeof rawIndex === 'number' && Number.isFinite(rawIndex)
    ? Math.max(0, Math.trunc(rawIndex)) : undefined;
  const key = `${expectedType}:${source}`;
  let slot = known ?? (source === undefined ? fallbackIndex : state.outputIndexAliases?.get(key) ?? source);
  const existing = state.outputItems[slot];
  if (known === undefined && existing) {
    // 稀疏正文可能把前一项挤到当前下标。即使增量没有 ID，也必须核对槽位的原始下标。
    const owner = state.outputSourceIndexBySlot?.get(slot);
    const conflict = (source !== undefined && owner !== undefined && owner !== source)
      || (itemId && existing[explicitItemId] && existing[explicitItemId] !== itemId)
      || (callId && existing[explicitCallId] && existing[explicitCallId] !== callId);
    if (asTrimmedString(existing.type).toLowerCase() !== expectedType || conflict) slot = state.outputItems.length;
  }
  if (expectedType !== 'message' && source !== undefined && !state.outputSourceIndexBySlot?.has(slot)) {
    (state.outputSourceIndexBySlot ??= new Map()).set(slot, source);
    if (slot !== source) (state.outputIndexAliases ??= new Map()).set(key, slot);
  }
  return slot;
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

function mergeParts(previous: unknown[], snapshot: unknown, textDone: symbol, partDone: symbol) {
  if (!Array.isArray(snapshot) || !snapshot.length) return previous;
  for (const [index, before] of previous.entries()) {
    const part = snapshot[index];
    if (!part) snapshot[index] = before;
    else if (isRecord(before) && isRecord(part)) {
      preservePartText(before, part);
      if (hasTerminalMarker(before, textDone)) markTerminalMarker(part, textDone);
      if (hasTerminalMarker(before, partDone)) markTerminalMarker(part, partDone);
    }
  }
  return snapshot;
}

function fillSnapshot(current: AggregateOutputItem, snapshot: AggregateOutputItem) {
  // 新快照可以只列出部分段落。保留缺省的文本和已经发过的结束标记。
  if (Array.isArray(current.content)) {
    snapshot.content = mergeParts(current.content, snapshot.content, outputTextDoneMarker, contentPartDoneMarker);
  }
  if (Array.isArray(current.summary)) {
    snapshot.summary = mergeParts(current.summary, snapshot.summary, reasoningSummaryTextDoneMarker, reasoningSummaryPartDoneMarker);
  }
  if (current.type === 'custom_tool_call' && (snapshot.input == null || snapshot.input === '') && current.input) {
    snapshot.input = current.input;
  }
  if (current.type === 'function_call' && (
    shouldKeepFunctionArguments(current.arguments, snapshot.arguments)
    || (current[emptyArgumentsPlaceholder] && isEmptyArgumentsObject(snapshot.arguments))
  )) {
    snapshot.arguments = current.arguments;
  }
  if (
    Array.isArray(current.partial_images)
    && (!Array.isArray(snapshot.partial_images) || snapshot.partial_images.length <= 0)
  ) {
    snapshot.partial_images = current.partial_images;
  }
}

function setOutputItem(
  state: OpenAiResponsesAggregateState,
  index: number,
  item: AggregateOutputItem,
  identity: OutputIdentity,
): AggregateOutputItem {
  const current = state.outputItems[index] ?? {};
  const incoming = cloneJsonValue(item);
  fillSnapshot(current, incoming);
  // 浅拷贝保留已绑定的 ID 和项目级结束标记，段落标记随下方的快照合并。
  const next = { ...current, ...incoming };
  // 上游查找别名和已发给客户端的 ID 是两个命名空间。别名可以迟到，外部 ID 必须唯一且稳定。
  if (current.id) next.id = current.id;
  else if (asTrimmedString(next.id)) next.id = allocateOutputId(state.emittedItemIds, asTrimmedString(next.id));
  if (current.call_id && !asTrimmedString(incoming.call_id)) next.call_id = current.call_id;
  if (current.type === 'message' && incoming.type === 'message' && current.id && incoming.id) {
    state.unboundTextIndices.delete(index);
    state.unindexedTextIndices.delete(index);
  }
  if (next[emptyArgumentsPlaceholder] && stringifyToolInput(next.arguments)?.trim()) delete next[emptyArgumentsPlaceholder];
  state.outputItems[index] = next;
  bindOutputIdentity(state, index, next, identity);
  return next;
}

function ensureOutputItem(
  state: OpenAiResponsesAggregateState,
  index: number,
  factory: () => AggregateOutputItem,
  identity: OutputIdentity,
): AggregateOutputItem {
  const existing = state.outputItems[index];
  if (!existing) return setOutputItem(state, index, factory(), identity);
  bindOutputIdentity(state, index, existing, identity);
  return existing;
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
  const index = resolveCompatibleOutputIndex(state, 'message', preferredIndex, { itemId });
  const created = !state.outputItems[index];
  const item = ensureOutputItem(state, index, () => ({
    id: ensureOutputItemId(itemId, 'msg', index),
    type: 'message',
    role: 'assistant',
    status: 'in_progress',
    content: [],
  }), { itemId });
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
  itemId: string,
  index = state.reasoningIndex ?? state.outputItems.length,
): { index: number; item: AggregateOutputItem; summaryParts: unknown[]; created: boolean } {
  state.reasoningIndex ??= index;
  const created = !state.outputItems[index];
  const item = ensureOutputItem(state, index, () => ({
    id: ensureOutputItemId(itemId, 'rs', index),
    type: 'reasoning',
    status: 'in_progress',
    summary: [],
  }), { itemId });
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
  const itemId = asTrimmedString(itemIdRaw);
  const index = !itemId && indexHint == null ? undefined : resolveCompatibleOutputIndex(state, 'reasoning', indexHint, { itemId });
  const reasoningState = ensureReasoningItem(state, itemId, index);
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
  fallbackIndex?: number,
): { index: number; item: AggregateOutputItem; created: boolean } {
  const itemId = asTrimmedString(payload.item_id);
  const callId = asTrimmedString(payload.call_id);
  const name = asTrimmedString(payload.name);
  const isFunction = type === 'function_call';
  const field = isFunction ? 'arguments' : 'input';
  const identity = { itemId, callId };
  const index = resolveCompatibleOutputIndex(state, type, payload.output_index, identity, fallbackIndex);
  const created = !state.outputItems[index];
  const item = ensureOutputItem(state, index, () => ({
    id: ensureOutputItemId(itemId || (isFunction ? callId : ''), isFunction ? 'fc' : 'ct', index),
    type,
    status: 'in_progress',
    call_id: ensureOutputItemId(callId || itemId, 'call', index),
    name,
    [field]: '',
  }), identity);
  if (itemId && !asTrimmedString(item.call_id)) item.call_id = itemId;
  if (name) item.name = name;
  item[field] = stringifyToolInput(item[field]) ?? '';
  return { index, item, created };
}

function ensureImageGenerationItem(
  state: OpenAiResponsesAggregateState,
  itemIdRaw: unknown,
  indexHint?: unknown,
): { index: number; item: AggregateOutputItem; partialImages: unknown[]; created: boolean } {
  const itemId = asTrimmedString(itemIdRaw);
  const index = resolveCompatibleOutputIndex(state, 'image_generation_call', indexHint, { itemId });
  const created = !state.outputItems[index];
  const item = ensureOutputItem(state, index, () => ({
    id: ensureOutputItemId(itemId, 'img', index),
    type: 'image_generation_call',
    status: 'in_progress',
    result: null,
    partial_images: [],
  }), { itemId });
  const partialImages = Array.isArray(item.partial_images) ? item.partial_images : [];
  item.partial_images = partialImages;
  return { index, item, partialImages, created };
}

function collectOutputText(items: unknown[]): string {
  const parts: string[] = [];
  for (const item of items) {
    if (!isRecord(item)) continue;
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

function terminalSlot(state: OpenAiResponsesAggregateState, item: AggregateOutputItem, index: number) {
  const itemType = asTrimmedString(item.type).toLowerCase();
  if (!itemType) return;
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
  } else if (typeof item.output_index === 'number') {
    preferredIndex = item.output_index;
  }
  const identity = { itemId: id, callId: item.call_id };
  const resolvedIndex = resolveCompatibleOutputIndex(state, itemType, preferredIndex, identity, index);
  return { index: resolvedIndex, identity };
}

function hydrateStateFromTerminalResponseOutput(
  state: OpenAiResponsesAggregateState,
  response: Record<string, unknown> | null | undefined,
): void {
  if (!Array.isArray(response?.output)) return;
  for (const [position, item] of response.output.entries()) {
    if (!isRecord(item)) continue;
    const slot = terminalSlot(state, item, position);
    if (slot) setOutputItem(state, slot.index, item, slot.identity);
  }
}

function completedOutputItems(state: OpenAiResponsesAggregateState) {
  return state.outputItems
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
  const aggregatedOutput = completedOutputItems(state);
  const output = aggregatedOutput.length > 0
    ? aggregatedOutput
    : (Array.isArray(base.output) ? cloneJsonValue(base.output) : []);
  const outputText = collectOutputText(output)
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
    usage: usage.upstreamUsagePresent === false ? null : { ...buildResponsesUsage(usage), ...state.usageExtras },
  };
}

function hasCollectedContent(item: unknown) {
  if (!isRecord(item)) return false;
  if (item.type === 'message') {
    return Array.isArray(item.content) && item.content.some(part => {
      if (!isRecord(part)) return false;
      return part.type === 'output_text' || part.type === 'text' ? Boolean(part.text) : true;
    });
  }
  if (item.type === 'reasoning') return Boolean(item.encrypted_content || (Array.isArray(item.summary) && item.summary.length));
  return Boolean(item.type);
}

function fillTerminalItem(state: OpenAiResponsesAggregateState, item: unknown, position: number) {
  if (!isRecord(item)) return item;
  const slot = terminalSlot(state, item, position);
  const current = slot && state.outputItems[slot.index];
  if (!current) return item;
  const next = cloneJsonValue(item);
  fillSnapshot(current, next);
  return next;
}

// 上游返回事件流，下游只要整包。沿用终帧的字段和用量，只补齐已有增量能够证实的内容。
export function collectResponsesSnapshot(
  state: OpenAiResponsesAggregateState, context: StreamTransformContext, usage: ResponsesUsageSummary,
  status: 'completed' | 'incomplete', terminal: Record<string, unknown>,
): Record<string, unknown> {
  flushSparseText(state, context, usage, { type: 'response.' + status, response: terminal });
  for (const item of state.outputItems) if (item) finishFunctionArguments(item);
  state[status] = true;
  state.createdAt ??= context.created;
  const compact = terminal.object === 'response.compaction';
  if (!compact && !Array.isArray(terminal.output) && !Object.hasOwn(terminal, 'output_text')) {
    mergeUsageExtras(state, terminal.usage);
    const result = materializeResponse(state, context, usage, terminal, status);
    if (usage.upstreamUsagePresent === false && terminal.usage !== null) delete result.usage;
    return structuredClone(result);
  }

  // 只有空输出才整组使用累计值。保留已有项目原本的 ID、状态与顺序。
  let output = Array.isArray(terminal.output) ? terminal.output : [];
  if (!compact && state.outputItems.some(hasCollectedContent)) {
    output = output.some(hasCollectedContent)
      ? output.map((item, index) => fillTerminalItem(state, item, index))
      : completedOutputItems(state);
  }
  const text = terminal.output_text || collectOutputText(output);
  return structuredClone({
    object: 'response', created_at: state.createdAt,
    ...(usage.upstreamUsagePresent && { usage: { ...buildResponsesUsage(usage), ...state.usageExtras } }),
    ...terminal,
    output,
    ...(text && { output_text: text }),
  });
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
      const item = state.outputItems[first];
      return { id: item?.[explicitItemId] ?? asTrimmedString(item?.id), index, first };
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

type NativePayload = Record<string, unknown>;

function serializeItemEvent(
  type: string, payload: NativePayload, { index, item }: { index: number; item: AggregateOutputItem },
  fields?: NativePayload,
) {
  return serializeSse(type, {
    ...payload,
    output_index: index,
    item_id: asTrimmedString(item.id) || payload.item_id,
    ...fields,
  });
}

function applyOutputItem(state: OpenAiResponsesAggregateState, type: string, payload: NativePayload) {
  const item = isRecord(payload.item) ? payload.item : {};
  const itemType = asTrimmedString(item.type).toLowerCase();
  const id = asTrimmedString(item.id) || asTrimmedString(payload.item_id);
  const done = type === 'response.output_item.done';
  const preferred = itemType === 'message'
    ? messageOutputIndex(state, id, payload.output_index, done ? messageText(item) : undefined)
    : payload.output_index;
  const identity = { itemId: id, callId: asTrimmedString(item.call_id) || payload.call_id };
  const index = resolveCompatibleOutputIndex(state, itemType, preferred, identity);
  let stored = state.outputItems[index];
  if (Object.keys(item).length > 0) {
    if (itemType === 'reasoning') ensureReasoningItem(state, id, index);
    stored = setOutputItem(state, index, item, identity);
    if (done) {
      if (!asTrimmedString(stored.status)) stored.status = 'completed';
      finishFunctionArguments(stored);
      markTerminalMarker(stored, outputItemDoneMarker);
    }
  }
  if (!done && stored?.type === 'function_call' && isEmptyArgumentsObject(stored.arguments)) {
    // 回退值与增量分开，空白不能消耗回退，也不能让失败帧带上完整参数。
    stored[emptyArgumentsPlaceholder] = true;
    stored.arguments = '';
  }
  const lines = done && stored ? buildMissingSubordinateDoneEventsForItem(state, stored, index) : [];
  lines.push(serializeSse(type, {
    ...payload,
    ...(stored && { output_index: index, item: stored }),
    ...(payload.item_id != null && stored?.id != null && { item_id: stored.id }),
  }));
  return lines;
}

function applyMessageEvent(state: OpenAiResponsesAggregateState, type: string, payload: NativePayload) {
  const entry = ensureMessageItem(state, payload);
  const { index, item, content, contentIndex } = entry;
  const lines = entry.created ? [serializeOutputItemAdded(state, index, item)] : [];
  const previous = content[contentIndex];
  const done = type.endsWith('.done');
  const fields: NativePayload = { content_index: contentIndex };

  if (type.startsWith('response.content_part.')) {
    const existing = isRecord(previous) ? previous : null;
    const part = isRecord(payload.part) ? { ...existing, ...payload.part } : existing;
    if (part) {
      preservePartText(previous, part);
      content[contentIndex] = part;
      fields.part = part;
      if (done && !existing) {
        lines.push(serializeContentPartAdded(state, index, asTrimmedString(item.id), contentIndex, part));
      }
      if (done) markTerminalMarker(part, contentPartDoneMarker);
    }
  } else {
    const partType = type.startsWith('response.refusal.') ? 'refusal' : 'output_text';
    const field = partType === 'refusal' ? 'refusal' : 'text';
    const part = isRecord(previous) && previous.type === partType ? previous : { type: partType, [field]: '' };
    if (part !== previous) {
      content[contentIndex] = part;
      lines.push(serializeContentPartAdded(state, index, asTrimmedString(item.id), contentIndex, part));
    }
    if (done) {
      part[field] = String(payload[field] ?? '') || part[field];
      fields[field] = part[field];
      if (partType === 'output_text') markTerminalMarker(part, outputTextDoneMarker);
    } else if (typeof payload.delta === 'string') {
      part[field] = String(part[field] ?? '') + payload.delta;
    }
  }
  lines.push(serializeItemEvent(type, payload, entry, fields));
  return lines;
}

function applyToolEvent(state: OpenAiResponsesAggregateState, type: string, payload: NativePayload) {
  const custom = type.startsWith('response.custom_tool_call_input.');
  const field = custom ? 'input' : 'arguments';
  const entry = ensureToolItem(state, custom ? 'custom_tool_call' : 'function_call', payload);
  const { index, item } = entry;
  const lines = entry.created ? [serializeOutputItemAdded(state, index, item)] : [];
  const done = type.endsWith('.done');
  if (done) {
    const value = stringifyToolInput(payload[field]) ?? '';
    if (custom) {
      // 自定义输入是原文，空格和 {} 都是有效内容。省略输入时沿用已经发出的片段。
      item.input = value || item.input;
      markTerminalMarker(item, customToolInputDoneMarker);
    } else {
      if (!shouldKeepFunctionArguments(item.arguments, value)) item.arguments = value;
      finishFunctionArguments(item);
      markTerminalMarker(item, functionCallArgumentsDoneMarker);
    }
  } else if (typeof payload.delta === 'string' && payload.delta) {
    item[field] = String(item[field]) + payload.delta;
    if (!custom && payload.delta.trim()) delete item[emptyArgumentsPlaceholder];
  }
  lines.push(serializeItemEvent(type, payload, entry, {
    call_id: asTrimmedString(item.call_id) || payload.call_id,
    ...(done && { [field]: item[field] }),
    ...(asTrimmedString(item.name) && { name: item.name }),
  }));
  return lines;
}

function applySummaryEvent(state: OpenAiResponsesAggregateState, type: string, payload: NativePayload) {
  const entry = ensureReasoningSummaryPart(state, payload.item_id, payload.summary_index, payload.output_index);
  const { index, item, summary, summaryParts, summaryIndex } = entry;
  const lines = entry.itemCreated ? [serializeOutputItemAdded(state, index, item)] : [];
  if (entry.partCreated && type !== 'response.reasoning_summary_part.added') {
    lines.push(serializeReasoningSummaryPartAdded(state, index, asTrimmedString(item.id), summaryIndex, summary));
  }

  const fields: NativePayload = {};
  if (type === 'response.reasoning_summary_text.delta') {
    if (typeof payload.delta === 'string') {
      summary.text = (typeof summary.text === 'string' ? summary.text : '') + payload.delta;
    }
  } else if (type === 'response.reasoning_summary_text.done') {
    summary.text = String(payload.text ?? '') || summary.text;
    fields.text = summary.text;
    markTerminalMarker(summary, reasoningSummaryTextDoneMarker);
  } else {
    const part = isRecord(payload.part) ? { ...summary, ...payload.part } : summary;
    preservePartText(summary, part);
    summaryParts[summaryIndex] = part;
    if (type === 'response.reasoning_summary_part.done') {
      fields.part = part;
      markTerminalMarker(part, reasoningSummaryPartDoneMarker);
    }
  }
  lines.push(serializeItemEvent(type, payload, entry, fields));
  return lines;
}

function applyImageEvent(state: OpenAiResponsesAggregateState, type: string, payload: NativePayload) {
  const entry = ensureImageGenerationItem(state, payload.item_id, payload.output_index);
  const { index, item } = entry;
  const lines = entry.created ? [serializeOutputItemAdded(state, index, item)] : [];
  if (type === 'response.image_generation_call.partial_image') {
    entry.partialImages.push({
      partial_image_index: payload.partial_image_index,
      partial_image_b64: payload.partial_image_b64,
    });
  }
  mergeImageGenerationFields(item, payload);
  if (payload.result !== undefined) item.result = payload.result;
  if (type === 'response.image_generation_call.completed') item.status = 'completed';
  lines.push(serializeItemEvent(type, payload, entry));
  return lines;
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
    case 'response.output_item.done':
      return applyOutputItem(state, eventType, payload);
    case 'response.content_part.added':
    case 'response.content_part.done':
    case 'response.refusal.delta':
    case 'response.refusal.done':
    case 'response.output_text.delta':
    case 'response.output_text.done':
      return applyMessageEvent(state, eventType, payload);
    case 'response.function_call_arguments.delta':
    case 'response.function_call_arguments.done':
    case 'response.custom_tool_call_input.delta':
    case 'response.custom_tool_call_input.done':
      return applyToolEvent(state, eventType, payload);
    case 'response.reasoning_summary_part.added':
    case 'response.reasoning_summary_part.done':
    case 'response.reasoning_summary_text.delta':
    case 'response.reasoning_summary_text.done':
      return applySummaryEvent(state, eventType, payload);
    case 'response.image_generation_call.generating':
    case 'response.image_generation_call.in_progress':
    case 'response.image_generation_call.partial_image':
    case 'response.image_generation_call.completed':
      return applyImageEvent(state, eventType, payload);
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
      return [serializeSse(eventType, payload)];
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
  const last = content.at(-1);
  let contentIndex = isRecord(last) && last.type === kind ? content.length - 1 : -1;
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
  const reasoningState = ensureReasoningItem(state, '');
  if (signature) {
    reasoningState.item.encrypted_content = signature;
  }

  if (reasoningState.created) lines.push(serializeOutputItemAdded(state, reasoningState.index, reasoningState.item));

  if (!delta) {
    return lines;
  }

  const summaryState = ensureReasoningSummaryPart(state, undefined, 0);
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
    const outputIndex = state.toolOutputIndices.get(toolDelta.index);
    const entry = ensureToolItem(state, 'function_call', {
      call_id: toolDelta.id, name: toolDelta.name,
    }, outputIndex);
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
  const itemId = asTrimmedString(item.id) || allocateOutputId(state.emittedItemIds, `out_${index}`);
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

  if (event.finishReason === 'content_filter') state.filtered = true;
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
  const reason = state.filtered ? 'content_filter' : limited ? 'max_output_tokens' : undefined;
  return reason
    ? endResponse(state, streamContext, usage, 'incomplete', { incomplete_details: { reason } })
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
    const item = setOutputItem(state, index, { ...raw, id: ensureOutputItemId(asTrimmedString(raw.id), 'out', index) },
      { itemId: raw.id, callId: raw.call_id });
    const id = asTrimmedString(item.id);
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
