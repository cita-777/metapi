import { asRecord, asTrimmedString, isRecord } from '../../../shared/values.js';
import {
  applyToolInput, beginToolInput, fillOutputSnapshot, finishFunctionArguments, preservePartText,
} from './outputItem.js';

type Item = Record<string, unknown>;
type History = Map<number, Item>;

function compatibleItem(item: Item, other: Item) {
  return item.type === other.type && (!item.id || !other.id || item.id === other.id)
    && (!item.call_id || !other.call_id || item.call_id === other.call_id);
}

function hasMatchingId(item: Item, other: Item) {
  return compatibleItem(item, other) && ((!!item.id && item.id === other.id) || (!!item.call_id && item.call_id === other.call_id));
}

function findHistoryIndex(items: History, incoming: Item, requested?: number) {
  const target = requested === undefined ? undefined : items.get(requested);
  const identified = !!(incoming.id || incoming.call_id);
  if (target && hasMatchingId(target, incoming)) return requested;
  if (identified || requested === undefined) {
    for (const [index, item] of items) {
      if (identified ? hasMatchingId(item, incoming) : compatibleItem(item, incoming)) return index;
    }
  }
  if (target && compatibleItem(target, incoming)) return requested;
}

function placeHistoryItem(items: History, incoming: Item, position: unknown) {
  const requested = typeof position === 'number' && Number.isSafeInteger(position) && position >= 0 ? position : undefined;
  const known = findHistoryIndex(items, incoming, requested);
  if (known === undefined) {
    if (requested !== undefined && !items.has(requested)) return requested;
    let free = 0;
    for (const index of items.keys()) free = Math.max(free, index + 1);
    return free;
  }
  if (requested === undefined || requested === known) return known;
  // 迟到的显式下标和先到的 ID 指向同一项时，保留原位置的另一项。
  const item = items.get(known)!;
  const target = items.get(requested);
  if (target) items.set(known, target);
  else items.delete(known);
  items.set(requested, item);
  return requested;
}

function historySnapshot(previous: Item | undefined, snapshot: Item, completed: boolean) {
  const next = structuredClone(snapshot);
  if (!previous || !compatibleItem(previous, next)) return next;
  const collected = { ...previous };
  if (completed) finishFunctionArguments(collected);
  fillOutputSnapshot(collected, next);
  for (const key of ['id', 'call_id', 'name']) {
    if (!next[key] && previous[key]) next[key] = previous[key];
  }
  return next;
}

function historyItemType(type: string, snapshot: Item | null) {
  switch (type) {
    case 'response.output_item.added':
    case 'response.output_item.done': return snapshot?.type;
    case 'response.content_part.added':
    case 'response.content_part.done':
    case 'response.refusal.delta':
    case 'response.refusal.done':
    case 'response.output_text.delta':
    case 'response.output_text.done': return 'message';
    case 'response.reasoning_summary_part.added':
    case 'response.reasoning_summary_part.done':
    case 'response.reasoning_summary_text.delta':
    case 'response.reasoning_summary_text.done': return 'reasoning';
    case 'response.function_call_arguments.delta':
    case 'response.function_call_arguments.done': return 'function_call';
    case 'response.custom_tool_call_input.delta':
    case 'response.custom_tool_call_input.done': return 'custom_tool_call';
  }
}

// 直通事件可能只有增量，终帧不再带 output。只更新续接用的副本，完整快照优先。
export function collectResponsesHistoryItem(items: History, type: string, payload: Item) {
  const snapshot = type === 'response.output_item.added' || type === 'response.output_item.done' ? asRecord(payload.item) : null;
  const itemType = historyItemType(type, snapshot);
  if (!itemType) return;
  const id = asTrimmedString(snapshot?.id) || asTrimmedString(payload.item_id);
  const callId = asTrimmedString(snapshot?.call_id) || asTrimmedString(payload.call_id);
  const identity = { type: itemType, ...(id && { id }), ...(callId && { call_id: callId }) };
  const index = placeHistoryItem(items, identity, payload.output_index);
  const previous = items.get(index);
  const done = type.endsWith('.done');
  if (snapshot) {
    const next = historySnapshot(previous, { ...snapshot, ...identity }, done);
    if (!done) beginToolInput(next);
    items.set(index, next);
    return;
  }

  const item: Item = previous ?? { type: itemType, ...(itemType === 'message' && { role: 'assistant' }) };
  if (id) item.id = id;
  if (callId) item.call_id = callId;
  if (itemType === 'function_call' || itemType === 'custom_tool_call') {
    if (asTrimmedString(payload.name)) item.name = payload.name;
    applyToolInput(item, payload, done);
    items.set(index, item);
    return;
  }

  if (collectHistoryPart(item, type, payload)) items.set(index, item);
}

function collectHistoryPart(item: Item, type: string, payload: Item) {
  const summary = item.type === 'reasoning';
  const key = summary ? 'summary' : 'content';
  const existing = item[key];
  const parts: unknown[] = Array.isArray(existing) ? existing : [];
  const position = summary ? payload.summary_index : payload.content_index;
  const partIndex = typeof position === 'number' && Number.isInteger(position) && position >= 0 ? position : 0;
  // 不允许异常下标把下一轮请求扩展成稀疏大数组。
  if (partIndex > parts.length) return;
  const previous = asRecord(parts[partIndex]);
  if (isRecord(payload.part)) {
    const part = structuredClone(payload.part);
    preservePartText(previous, part);
    parts[partIndex] = part;
  } else {
    const refusal = type.startsWith('response.refusal.');
    const field = refusal ? 'refusal' : 'text';
    const done = type.endsWith('.done');
    const text = done ? payload[field] : payload.delta;
    if (typeof text !== 'string' || !text) return;
    const partType = summary ? 'summary_text' : refusal ? 'refusal' : 'output_text';
    const part: Item = previous?.type === partType ? previous : { type: partType };
    part[field] = done || typeof part[field] !== 'string' ? text : part[field] + text;
    parts[partIndex] = part;
  }
  item[key] = parts;
  return true;
}

export function responsesHistoryOutput(items: History, output: unknown[] | null, completed: boolean) {
  if (output?.length) {
    // 终帧可能只包含部分项目。按已有 ID 找回同一项，不能让位置相同的另一条消息串进来。
    return output.map((item, index) => {
      if (!isRecord(item)) return item;
      const source = findHistoryIndex(items, item, index);
      return historySnapshot(source === undefined ? undefined : items.get(source), item, completed);
    });
  }
  return [...items.entries()].sort(([a], [b]) => a - b).map(([, item]) => {
    const next = { ...item };
    if (completed) {
      finishFunctionArguments(next);
      if (next.status === 'in_progress') next.status = 'completed';
    }
    return next;
  });
}
