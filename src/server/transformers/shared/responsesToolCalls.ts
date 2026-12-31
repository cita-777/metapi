import { isDeepStrictEqual } from 'node:util';
import { asTrimmedString, isNonEmptyString, isNonNullObject, isRecord, parseJsonSafe } from '../../shared/values.js';
import { allocateOutputId, computeNovelResponsesDelta, extractResponsesOutputIndex, matchResponsesSnapshot } from './responsesSnapshot.js';
import { isEmptyFunctionArguments, responsesToolArguments, shouldKeepFunctionArguments, stringifyToolArguments, stringifyToolInput } from './toolArguments.js';

type ResponsesToolBinding = {
  index: number;
  outputIndex?: number;
  itemId?: string;
  callId?: string;
  done?: boolean;
};

type AnonymousToolSnapshot = { responseId: string; custom: boolean; name: string; arguments: string };

type ToolArgumentKind = 'delta' | 'snapshot' | 'done';

type ToolArgumentParts = {
  name?: string;
  fragments: Array<{ seq: number; value: string | Record<string, unknown>; kind: ToolArgumentKind }>;
};

// 归位后的下标小于 firstNewIndex 时，工具在待定分片之前已有声明，Messages 应保留原排队位置。
export type PendingToolPosition = { index: number | undefined; firstNewIndex: number };

type UnpairedToolArguments = ToolArgumentParts & {
  positions: PendingToolPosition[];
  candidate?: ResponsesToolBinding;
  emptyArguments?: boolean;
  custom: boolean;
} & (
  | { field: 'itemId' | 'callId'; id: string; outputIndex?: number }
  | { field: 'outputIndex'; outputIndex: number; id?: undefined }
);

type PendingToolArguments = {
  byKey: Map<string | number, UnpairedToolArguments>;
  byOutput: Map<number, UnpairedToolArguments>;
  byIndex: Map<number, ToolArgumentParts>;
  names: Map<string, Map<string, number>>;
  latest?: PendingToolPosition;
  seq: number;
};

export type ResponsesToolState = {
  toolCalls: Record<number, { id?: string; name?: string; arguments?: string }>;
  responsesToolBindings: Map<number | string, ResponsesToolBinding>;
  responsesToolsWithId: { itemId: number; callId: number; outputIndex: number };
  onlyResponsesTool?: ResponsesToolBinding;
  anonymousToolSnapshots?: Map<number, AnonymousToolSnapshot>;
  pendingToolArguments?: PendingToolArguments;
  // 自定义工具的完成帧可能没有新参数，仍须通知需要等待完整原文的下游。
  responsesCustomTools?: Record<number, 'open' | 'done'>;
  nextResponsesToolCallIndex: number;
  pendingEmptyArguments?: Set<number>;
};

export function createResponsesToolState(): ResponsesToolState {
  return {
    toolCalls: {},
    responsesToolBindings: new Map(),
    responsesToolsWithId: { itemId: 0, callId: 0, outputIndex: 0 },
    nextResponsesToolCallIndex: 0,
  };
}

export type ToolCallDelta = {
  index: number;
  source?: Record<string, unknown>;
  id?: string;
  name?: string;
  argumentsDelta?: string;
};

type ToolEvent = { toolCallDeltas?: ToolCallDelta[]; finishReason?: string | null };

type IndexedResponsesToolCall = {
  id: string;
  anonymous: boolean;
  name: string;
  outputIndex: number;
  item: Record<string, unknown>;
};

export function isResponsesToolCallType(type: unknown) {
  return type === 'function_call' || type === 'custom_tool_call';
}

export function collectResponsesToolCalls(
  payload: Record<string, unknown>, known?: ResponsesToolState['toolCalls'],
): IndexedResponsesToolCall[] {
  const output = Array.isArray(payload.output) ? payload.output : [];
  const toolCalls: IndexedResponsesToolCall[] = [];

  for (let index = 0; index < output.length; index += 1) {
    const item = output[index];
    if (!isNonNullObject(item)) continue;
    if (!isResponsesToolCallType(item.type)) continue;

    const id = asTrimmedString(item.call_id) || asTrimmedString(item.id);
    toolCalls.push({
      id,
      anonymous: !id,
      name: asTrimmedString(item.name),
      outputIndex: index,
      item,
    });
  }

  if (toolCalls.some((tool) => tool.anonymous)) {
    const used = new Set(toolCalls.map((tool) => tool.id));
    if (known) for (const { id } of Object.values(known)) if (id) used.add(id);
    for (const tool of toolCalls) {
      if (tool.anonymous) tool.id = allocateOutputId(used, `call_${tool.outputIndex}`);
    }
  }
  return toolCalls;
}

// 只检查缺少的那类 ID，按名称排除不相关的调用，避免每个增量都遍历未配对的工具。
function countWaitingTool(pending: PendingToolArguments, entry: UnpairedToolArguments, change: 1 | -1) {
  const key = `${entry.custom}:${entry.field}`;
  const names = pending.names.get(key) ?? new Map<string, number>();
  const name = entry.name ?? '';
  const count = (names.get(name) ?? 0) + change;
  if (count) names.set(name, count);
  else names.delete(name);
  pending.names.set(key, names);
}

function matchesToolDeclaration(
  context: ResponsesToolState, tool: ResponsesToolBinding, custom: boolean, name?: string, primaryArguments?: string,
  requireEvidence = false,
) {
  const known = context.toolCalls[tool.index];
  const declared = known?.name ?? context.pendingToolArguments?.byIndex.get(tool.index)?.name;
  if (custom !== !!context.responsesCustomTools?.[tool.index] || (name && declared && name !== declared)) return false;
  const prior = known?.arguments;
  if (!primaryArguments || !prior || (!custom && !prior.trim())) return !requireEvidence;
  return matchResponsesSnapshot(prior, primaryArguments, !custom, requireEvidence) !== undefined;
}

// 仅在新位置尚无已知 ID 时检查。名称和类型用于排除冲突，不能凭它们选定某个调用。
function hasUnpositionedTool(
  context: ResponsesToolState, field: UnpairedToolArguments['field'], custom: boolean, name?: string,
) {
  if (context.responsesToolsWithId.outputIndex === context.nextResponsesToolCallIndex) return false;
  for (const tool of context.responsesToolBindings.values()) {
    if (tool.outputIndex !== undefined || tool[field] !== undefined) continue;
    if (field === 'outputIndex' && tool.done) continue;
    if (matchesToolDeclaration(context, tool, custom, name)) return true;
  }
  return false;
}

// 只有条目 ID 的声明和只有调用 ID 的增量可能分属两个工具，等两种 ID 真正配对。
function unpairedToolArguments(
  context: ResponsesToolState,
  input: { outputIndex: number; itemId: string; callId: string; name?: string; custom: boolean },
  source: 'arguments' | 'added' | 'done' = 'arguments',
): UnpairedToolArguments | undefined {
  const { outputIndex, itemId, callId, name, custom } = input;
  if (itemId && callId) return;
  const pending = context.pendingToolArguments;
  const id = callId || itemId;
  const key = callId ? `call:${callId}` : itemId ? `item:${itemId}` : outputIndex;
  const atOutput = pending?.byOutput.get(outputIndex);
  let entry = id ? pending?.byKey.get(key) : atOutput;
  // 新声明本身就是一次调用，只有迟到且已关联到待定分片的声明才需等待配对。
  if (source === 'added' && !entry && atOutput?.field !== 'outputIndex') return;
  if (pending && entry && name && !entry.name) {
    countWaitingTool(pending, entry, -1);
    entry.name = name;
    countWaitingTool(pending, entry, 1);
  }
  const candidate = context.onlyResponsesTool;
  if (!id && (entry || outputIndex < 0 || candidate?.done || (candidate && outputIndex === 0))) return entry;
  if (outputIndex >= 0 && (candidate?.outputIndex !== undefined || context.responsesToolBindings.has(outputIndex)
    || (!entry && atOutput && atOutput.field !== 'outputIndex'))) return;
  const field = callId ? 'callId' : itemId ? 'itemId' : 'outputIndex';
  // 已经全部具备这一种 ID 时，新 ID 必然属于新调用。按调用计数，别名不重复计入。
  if (context.responsesToolsWithId[field] === context.nextResponsesToolCallIndex) return;
  if (id && (context.responsesToolBindings.has(`item:${id}`) || context.responsesToolBindings.has(`call:${id}`))) return;
  if (candidate) {
    if (!candidate.itemId && !candidate.callId) return;
    if (!matchesToolDeclaration(context, candidate, custom, name)) return;
  } else if (outputIndex >= 0 && !entry && !hasUnpositionedTool(context, field, custom, name)) {
    return;
  }

  const waiting: PendingToolArguments = context.pendingToolArguments ??= {
    byKey: new Map(), byOutput: new Map(), byIndex: new Map(), names: new Map(), seq: 0,
  };
  // 后续只有一种陌生 ID 时，已知它与同位置的匿名片段属于同一项，仍需等待与声明配对。
  if (field !== 'outputIndex' && atOutput?.field === 'outputIndex') {
    countWaitingTool(waiting, atOutput, -1);
    waiting.byKey.delete(outputIndex);
    if (entry) countWaitingTool(waiting, entry, -1);
    entry = {
      ...atOutput, field, id, name: name ?? entry?.name ?? atOutput.name,
      positions: entry ? entry.positions.concat(atOutput.positions) : atOutput.positions,
      fragments: entry ? entry.fragments.concat(atOutput.fragments) : atOutput.fragments,
      emptyArguments: entry?.emptyArguments || atOutput.emptyArguments,
    };
    waiting.byKey.set(key, entry);
    countWaitingTool(waiting, entry, 1);
  } else if (!entry) {
    // 未配对的完成快照也可能是独立调用。只有先到的参数片段可沿用唯一声明兜底。
    const position: PendingToolPosition = { index: undefined, firstNewIndex: context.nextResponsesToolCallIndex };
    waiting.latest = position;
    entry = {
      positions: [position], candidate: id && source === 'arguments' && !candidate?.done ? candidate : undefined,
      custom, name, fragments: [], ...(field === 'outputIndex' ? { field, outputIndex } : { field, id }),
    };
    waiting.byKey.set(key, entry);
    countWaitingTool(waiting, entry, 1);
  }
  if (outputIndex >= 0) entry.outputIndex ??= outputIndex;
  if (entry.outputIndex !== undefined) waiting.byOutput.set(entry.outputIndex, entry);
  return entry;
}

function deferToolArguments(
  context: ResponsesToolState, parts: ToolArgumentParts | undefined, value?: string | Record<string, unknown>,
  kind: ToolArgumentKind = 'done',
) {
  if (!parts || !context.pendingToolArguments) return false;
  if (value) parts.fragments.push({ seq: context.pendingToolArguments.seq++, value, kind });
  return true;
}

function inferredSnapshotDelta(existing: string, incoming: string, custom: boolean) {
  if (!custom && !existing.trim()) return computeNovelResponsesDelta(existing, incoming, true);
  if (!custom && shouldKeepFunctionArguments(existing, incoming)) return '';
  return matchResponsesSnapshot(existing, incoming, !custom, !!existing.trim() && !!incoming.trim());
}

// 两种 ID 和已知位置的分片可能交替到达，累计快照只在归位后按实际进度补差。
function joinToolArguments(previous: string, custom: boolean, parts: (ToolArgumentParts | undefined)[]): string;
function joinToolArguments(previous: string, custom: boolean, parts: (ToolArgumentParts | undefined)[], infer: true): string | undefined;
function joinToolArguments(previous: string, custom: boolean, parts: (ToolArgumentParts | undefined)[], infer = false) {
  const fragments = parts.flatMap((part) => part?.fragments ?? []).sort((a, b) => a.seq - b.seq);
  let deltas: string | undefined;
  let completion: string | Record<string, unknown> | undefined;
  let consumed = 0;
  let text = '';
  for (const { value, kind } of fragments) {
    const existing = previous + text;
    const incoming = typeof value === 'string' ? value : responsesToolArguments(value, existing);
    if (kind === 'delta') {
      text += incoming;
      consumed += incoming.length;
      if (completion && consumed === deltas?.length) {
        // 实际增量可能只覆盖完成帧的一部分，在后续快照到来前补齐余下字符。
        const current = previous + text;
        const final = typeof completion === 'string' ? completion : responsesToolArguments(completion, current);
        const tail = infer ? inferredSnapshotDelta(current, final, custom) : matchResponsesSnapshot(current, final, !custom);
        if (infer && tail === undefined) return;
        text += tail ?? '';
      }
      continue;
    }
    const extra = infer ? inferredSnapshotDelta(existing, incoming, custom) : computeNovelResponsesDelta(existing, incoming, !custom);
    if (extra === undefined) return;
    // 完成帧可能早于最后的显式增量。中途快照之后重复的字符仍是新内容。
    if (kind === 'done' && extra) {
      deltas ??= fragments.filter((part) => part.kind === 'delta').map((part) => part.value).join('');
      const remaining = deltas.slice(consumed);
      if (remaining && (extra.startsWith(remaining) || remaining.startsWith(extra))) {
        completion = value;
        continue;
      }
      if (infer && remaining) return;
    }
    text += extra;
  }
  return text;
}

function tryJoinUnpairedArguments(previous: string, entry: UnpairedToolArguments, held?: ToolArgumentParts, final?: string) {
  const { custom } = entry;
  if (!previous && !held?.fragments.length) return joinToolArguments('', custom, [entry]);
  if (custom && held) {
    // 两边都已给出完整原文时，共同前缀不足以证明是同一调用。
    const completed = (parts: ToolArgumentParts) => {
      const value = parts.fragments.find((part) => part.kind === 'done'
        && (typeof part.value === 'string' || part.value.input != null))?.value;
      return typeof value === 'string' ? value : stringifyToolArguments(value?.input);
    };
    const a = completed(held);
    const b = final || completed(entry);
    if (a && b && a !== b) return;
  }
  const text = joinToolArguments(previous, custom, [entry, held], true);
  if (text === undefined) return;
  if (final && inferredSnapshotDelta(previous + text, final, custom) === undefined) return;
  // 嵌套对象也可能正好是完整的一段，只有合起来无效而两边各自完整时才拆开。
  if (!custom && !isRecord(parseJsonSafe(previous + text))
    && isRecord(parseJsonSafe(joinToolArguments('', custom, [entry])))
    && isRecord(parseJsonSafe(previous + joinToolArguments(previous, custom, [held])))) return;
  return text;
}

function findResponsesToolById(
  bindings: ResponsesToolState['responsesToolBindings'], callId: string, itemId: string, allowAlias: boolean,
) {
  let tool = callId ? bindings.get(`call:${callId}`) : undefined;
  if (itemId) tool ??= bindings.get(`item:${itemId}`);
  // 兼容上游可能交替使用两种 ID 字段，但两个不同的调用 ID 不能互为别名。
  if (allowAlias) tool ??= bindings.get(callId ? `item:${callId}` : `call:${itemId}`);
  return callId && tool?.callId && tool.callId !== callId ? undefined : tool;
}

// 压缩终帧不能按位置抢占同帧已由 ID 认领的调用，即使该调用排在后面。
function reserveNamedTools(context: ResponsesToolState, tools: IndexedResponsesToolCall[]) {
  if (!context.nextResponsesToolCallIndex || tools.length < 2) return;
  const reserved = new Set<ResponsesToolBinding>();
  for (const { item, anonymous } of tools) {
    if (anonymous) continue;
    const tool = findResponsesToolById(context.responsesToolBindings, asTrimmedString(item.call_id), asTrimmedString(item.id), true);
    if (tool) reserved.add(tool);
  }
  return reserved;
}

// 尚有可能属于同一调用的分片时，已定位的后续增量和快照也要等，避免后到的内容抢先交付。
function mayShareArguments(
  waiting: PendingToolArguments, tool: ResponsesToolBinding, custom: boolean, declared?: string,
) {
  if (!waiting.byKey.size) return false;
  // 已知位置的同一项刚刚归位。剩下的项若都有位置，即使同名也不属于这个调用。
  if (tool.outputIndex !== undefined && waiting.byOutput.size >= waiting.byKey.size) return false;
  const matches = (field: UnpairedToolArguments['field']) => {
    const names = waiting.names.get(`${custom}:${field}`);
    return !!names?.size && (!declared || names.has('') || names.has(declared));
  };
  if (tool.outputIndex === undefined && matches('outputIndex')) return true;
  if (!!tool.itemId === !!tool.callId) return false;
  return matches(tool.itemId ? 'callId' : 'itemId');
}

function resolveResponsesToolCall(
  context: ResponsesToolState,
  input: {
    outputIndex: number;
    custom: boolean;
    itemId?: unknown;
    callId?: unknown;
    name?: unknown;
    done?: boolean;
    completedIds?: Map<string, ResponsesToolBinding>;
    reserved?: Set<ResponsesToolBinding>;
    primaryArguments?: string;
  },
) {
  const bindings = context.responsesToolBindings;
  const { completedIds, custom } = input;
  const name = isNonEmptyString(input.name) ? input.name : undefined;
  const waiting = context.pendingToolArguments;
  const atOutput = completedIds ? undefined : waiting?.byOutput.get(input.outputIndex);
  const itemId = asTrimmedString(input.itemId) || (atOutput?.field === 'itemId' ? atOutput.id : '');
  const callId = asTrimmedString(input.callId) || (atOutput?.field === 'callId' ? atOutput.id : '');
  const anonymous = !itemId && !callId;
  const itemKey = `item:${itemId}`;
  const callKey = `call:${callId}`;
  const call = waiting?.byKey.get(callKey);
  const item = waiting?.byKey.get(itemKey);
  // 终帧数组可能已经压缩，按 ID 记下的流式下标比数组位置可靠。
  const streamIndex = !completedIds && input.outputIndex >= 0 ? input.outputIndex : call?.outputIndex ?? item?.outputIndex;
  const byPosition = streamIndex === undefined ? undefined : waiting?.byKey.get(streamIndex);
  const outputIndex = streamIndex ?? input.outputIndex;
  const positioned = bindings.get(outputIndex);
  let tool = completedIds ? undefined : positioned;
  if (!tool && !anonymous) {
    tool = findResponsesToolById(bindings, callId, itemId, !!completedIds || outputIndex < 0);
  }
  // 终帧可能省略其他调用。仅在 ID、名称和工具类型相容时参考位置。
  const only = context.onlyResponsesTool;
  const pending = call ?? item;
  let inferredPrefix: string | undefined;
  if (!tool && completedIds && positioned && !input.reserved?.has(positioned)
    && !(callId && positioned.callId) && !(itemId && positioned.itemId)
    && (!positioned.done || !pending || pending.candidate === positioned)
    && matchesToolDeclaration(context, positioned, custom, name, input.primaryArguments)) {
    if (pending) inferredPrefix = tryJoinUnpairedArguments(
      context.toolCalls[positioned.index]?.arguments ?? '', pending, waiting?.byIndex.get(positioned.index), input.primaryArguments,
    );
    if (!pending || inferredPrefix !== undefined) tool = positioned;
  }
  if (outputIndex < 0 && anonymous) tool ??= bindings.get(0);
  if (!tool && only && !input.reserved?.has(only) && (outputIndex < 0 || only.outputIndex === undefined)) {
    const unidentified = !only.itemId && !only.callId;
    if (completedIds) {
      // 前置正文占据下标 0 时，匿名首项不能仅凭工具顺序认领已有 ID 的调用。
      const requireEvidence = outputIndex > 0 && !unidentified;
      if ((anonymous || unidentified)
        && matchesToolDeclaration(context, only, custom, name, input.primaryArguments, requireEvidence)) tool = only;
    } else if (anonymous ? outputIndex <= 0 : unidentified) tool = only;
  }
  tool ??= { index: context.nextResponsesToolCallIndex++ };
  if (input.done) tool.done = true;
  // 终帧只记真实 ID，不能写回数组位置，也不能让多个工具认领同一份匿名参数。
  context.onlyResponsesTool = !completedIds && context.nextResponsesToolCallIndex === 1 ? tool : undefined;
  if (!completedIds && outputIndex >= 0 && tool.outputIndex !== outputIndex) {
    if (tool.outputIndex === undefined) context.responsesToolsWithId.outputIndex++;
    tool.outputIndex = outputIndex;
    bindings.set(outputIndex, tool);
  }
  const ids = completedIds ?? bindings;
  if (itemId && tool.itemId !== itemId) {
    if (!tool.itemId) context.responsesToolsWithId.itemId++;
    tool.itemId = itemId;
    ids.set(itemKey, tool);
  }
  if (callId && tool.callId !== callId) {
    if (!tool.callId) context.responsesToolsWithId.callId++;
    tool.callId = callId;
    ids.set(callKey, tool);
  }
  const { index } = tool;
  if (!waiting) return { index, name, prefix: '' };
  const held = waiting.byIndex.get(index);
  const parts = [call, item, byPosition].filter((part): part is UnpairedToolArguments => !!part);
  const toolName = name ?? call?.name ?? item?.name ?? byPosition?.name ?? held?.name;
  for (const part of parts) {
    for (const position of part.positions) position.index = index;
    if (part.emptyArguments) (context.pendingEmptyArguments ??= new Set()).add(index);
    countWaitingTool(waiting, part, -1);
    if (part.outputIndex !== undefined) waiting.byOutput.delete(part.outputIndex);
  }
  if (call) waiting.byKey.delete(callKey);
  if (item) waiting.byKey.delete(itemKey);
  if (byPosition && streamIndex !== undefined) waiting.byKey.delete(streamIndex);
  if (mayShareArguments(waiting, tool, custom, toolName ?? context.toolCalls[index]?.name)) {
    const deferred: ToolArgumentParts = held ?? { fragments: [] };
    deferred.name ??= toolName;
    for (const part of parts) deferred.fragments = deferred.fragments.concat(part.fragments);
    waiting.byIndex.set(index, deferred);
    return { index, name: toolName, prefix: '', deferred };
  }
  if (!parts.length && !held) return { index, name, prefix: '' };
  waiting.byIndex.delete(index);
  const prefix = inferredPrefix ?? joinToolArguments(context.toolCalls[index]?.arguments ?? '', custom, [...parts, held]);
  if (!waiting.byKey.size && !waiting.byIndex.size) context.pendingToolArguments = undefined;
  return { index, name: toolName, prefix };
}

// 上游可能没有提供配对帧。仅在仍然唯一且无冲突时沿用声明，否则保留独立调用。
function flushUnpairedToolArguments(context: ResponsesToolState, event: ToolEvent) {
  const waiting = context.pendingToolArguments;
  if (!waiting) return;
  context.pendingToolArguments = undefined;
  for (const [key, entry] of waiting.byKey) {
    const { custom, field, id } = entry;
    const candidate = waiting.byKey.size === 1 && context.nextResponsesToolCallIndex === 1 ? entry.candidate : undefined;
    const prior = candidate && event.toolCallDeltas?.find((delta) => delta.index === candidate.index);
    const declared = candidate && (prior?.name ?? context.toolCalls[candidate.index]?.name ?? waiting.byIndex.get(candidate.index)?.name);
    const distinct = entry.outputIndex !== undefined && candidate?.outputIndex !== undefined && entry.outputIndex !== candidate.outputIndex;
    const merged = candidate && !distinct && !candidate[field] && !(entry.name && declared && entry.name !== declared)
      ? tryJoinUnpairedArguments(context.toolCalls[candidate.index]?.arguments ?? '', entry, waiting.byIndex.get(candidate.index))
      : undefined;
    const tool: ResponsesToolBinding = candidate && merged !== undefined ? candidate : { index: context.nextResponsesToolCallIndex++ };
    for (const position of entry.positions) position.index = tool.index;
    context.responsesToolsWithId[field]++;
    if (field === 'outputIndex') tool.outputIndex = entry.outputIndex;
    else tool[field] = id;
    context.responsesToolBindings.set(key, tool);
    if (entry.emptyArguments) (context.pendingEmptyArguments ??= new Set()).add(tool.index);
    if (custom) (context.responsesCustomTools ??= {})[tool.index] = event.finishReason === 'tool_calls' ? 'done' : 'open';
    const known = context.toolCalls[tool.index];
    const held = waiting.byIndex.get(tool.index);
    waiting.byIndex.delete(tool.index);
    const text = merged ?? joinToolArguments(known?.arguments ?? '', custom, [entry, held]);
    const name = entry.name ?? held?.name;
    if (tool === candidate && prior) {
      if (name && !known?.name) prior.name ??= name;
      prior.argumentsDelta = text + computeNovelResponsesDelta(text, prior.argumentsDelta ?? '', !custom);
    } else {
      (event.toolCallDeltas ??= []).push({
        index: tool.index, ...(id && !known?.id && { id }), ...(name && !known?.name && { name }), argumentsDelta: text,
      });
    }
  }
  for (const [index, held] of waiting.byIndex) {
    const known = context.toolCalls[index];
    const argumentsDelta = joinToolArguments(known?.arguments ?? '', !!context.responsesCustomTools?.[index], [held]);
    if (!argumentsDelta && (!held.name || known?.name)) continue;
    (event.toolCallDeltas ??= []).push({ index, ...(held.name && !known?.name && { name: held.name }), argumentsDelta });
  }
}

function streamToolId(callId: unknown, itemId: unknown) {
  if (isNonEmptyString(callId)) return callId;
  if (isNonEmptyString(itemId)) return itemId;
}

// 缺失的参数表示本帧无更新，显式传入的空字符串仍是一次增量。
function toolDelta(
  context: ResponsesToolState,
  { index, id, name, ...args }: ToolCallDelta,
): ToolCallDelta | undefined {
  const known = context.toolCalls[index];
  const addId = id && !known?.id;
  const addName = name && !known?.name;
  if (!addId && !addName && args.argumentsDelta === undefined) return;
  return { index, ...(addId && { id }), ...(addName && { name }), ...args };
}

export function responsesToolItemEvent(
  item: Record<string, unknown>,
  outputIndex: number,
  context: ResponsesToolState,
  done: boolean,
): ToolEvent | null {
  const itemType = asTrimmedString(item.type).toLowerCase();
  if (!isResponsesToolCallType(itemType)) return null;

  const input = {
    outputIndex, done, custom: itemType === 'custom_tool_call',
    itemId: asTrimmedString(item.id), callId: asTrimmedString(item.call_id),
    name: isNonEmptyString(item.name) ? item.name : undefined,
  };
  // added 只读主字段，空对象是占位。完成快照等待 ID 配对后再按已交付的参数补差。
  const initial = done ? '' : stringifyToolArguments(input.custom ? item.input : item.arguments);
  const placeholder = !done && !input.custom && isEmptyFunctionArguments(initial);
  const snapshot = done ? item : placeholder ? '' : initial;
  const waiting = unpairedToolArguments(context, input, done ? 'done' : 'added');
  if (waiting && placeholder && initial.trim()) waiting.emptyArguments = true;
  const kind = done ? 'done' : 'snapshot';
  if (deferToolArguments(context, waiting, snapshot, kind)) return {};
  const toolCallId = streamToolId(item.call_id, item.id) ?? context.pendingToolArguments?.byOutput.get(outputIndex)?.id;
  const { index, prefix, name, deferred } = resolveResponsesToolCall(context, input);
  if (itemType === 'custom_tool_call') {
    (context.responsesCustomTools ??= {})[index] = done && !deferred ? 'done' : 'open';
  }
  const existingArguments = (context.toolCalls[index]?.arguments ?? '') + prefix;
  const rawArguments = done ? responsesToolArguments(item, existingArguments) : initial;
  if (placeholder && initial.trim() && !existingArguments.trim()) {
    (context.pendingEmptyArguments ??= new Set()).add(index);
  }
  const held = !placeholder && deferToolArguments(context, deferred, snapshot, kind);
  const argumentsDelta = prefix + (placeholder || held ? '' : computeNovelResponsesDelta(
    existingArguments, rawArguments, itemType === 'function_call',
  ));
  if (argumentsDelta.trim()) context.pendingEmptyArguments?.delete(index);
  const delta = toolDelta(context, {
    index, id: toolCallId, name, argumentsDelta: argumentsDelta || undefined,
  });
  return delta ? { toolCallDeltas: [delta] } : null;
}

export function responsesToolArgumentEvent(
  type: string, payload: Record<string, unknown>, context: ResponsesToolState,
): ToolEvent | undefined {
  if (type !== 'response.function_call_arguments.delta' && type !== 'response.function_call_arguments.done'
    && type !== 'response.custom_tool_call_input.delta' && type !== 'response.custom_tool_call_input.done') return;
  const custom = type.startsWith('response.custom_tool_call_input.');
  const input = {
    custom, done: type.endsWith('.done'),
    outputIndex: extractResponsesOutputIndex(payload, -1),
    itemId: asTrimmedString(payload.item_id),
    callId: asTrimmedString(payload.call_id),
    name: isNonEmptyString(payload.name) ? payload.name : undefined,
  };
  // 显式 delta 逐片追加。部分兼容上游在 .delta 事件中仅发送累计快照，按完成快照补差。
  const explicit = type.endsWith('.delta') && payload.delta != null;
  const text = explicit
    ? stringifyToolInput(payload.delta)
    : stringifyToolArguments(custom ? payload.input : payload.arguments);
  const kind = explicit ? 'delta' : input.done ? 'done' : 'snapshot';
  if (deferToolArguments(context, unpairedToolArguments(context, input), text, kind)) return {};
  const { index, prefix, name, deferred } = resolveResponsesToolCall(context, input);
  const toolCallId = streamToolId(payload.call_id, payload.item_id);
  if (custom) {
    (context.responsesCustomTools ??= {})[index] = input.done && !deferred ? 'done' : 'open';
  }
  // 已定位的工具只需等待参数顺序，ID、名称和自定义类型可以立即交付。
  let argumentsDelta: string | undefined;
  if (!deferToolArguments(context, deferred, text, kind)) {
    const next = explicit ? text : computeNovelResponsesDelta((context.toolCalls[index]?.arguments ?? '') + prefix, text ?? '', !custom) || undefined;
    argumentsDelta = prefix ? prefix + (next ?? '') : next;
  }
  if (argumentsDelta?.trim()) context.pendingEmptyArguments?.delete(index);
  const delta = toolDelta(context, {
    index, id: toolCallId, name,
    ...(argumentsDelta !== undefined && { argumentsDelta }),
  });
  return delta ? { toolCallDeltas: [delta] } : {};
}

export function responsesToolSnapshot(
  responsePayload: Record<string, unknown>, context: ResponsesToolState & { id: string },
) {
  const toolCalls = collectResponsesToolCalls(responsePayload, context.toolCalls);
  const reserved = reserveNamedTools(context, toolCalls);
  const previous = context.anonymousToolSnapshots;
  context.anonymousToolSnapshots = undefined;
  const changedTools = new Set<number>();
  const completedIds = new Map<string, ResponsesToolBinding>();
  const toolCallDeltas: ToolCallDelta[] = [];
  for (const [position, toolCall] of toolCalls.entries()) {
    const custom = toolCall.item.type === 'custom_tool_call';
    const primaryArguments = (custom ? toolCall.item.input : toolCall.item.arguments) != null
      ? responsesToolArguments(toolCall.item) : undefined;
    let snapshot: AnonymousToolSnapshot | undefined;
    if (toolCall.anonymous) {
      // 仅比较上一终帧原位置的匿名快照，不能把生成的 ID 或压缩数组位置登记为上游标识。
      snapshot = {
        responseId: context.id, custom, name: toolCall.name,
        arguments: primaryArguments ?? responsesToolArguments(toolCall.item),
      };
      (context.anonymousToolSnapshots ??= new Map()).set(toolCall.outputIndex, snapshot);
      if (isDeepStrictEqual(previous?.get(toolCall.outputIndex), snapshot)) continue;
    }
    const { index, prefix, name, deferred } = resolveResponsesToolCall(context, {
      custom, primaryArguments, reserved,
      outputIndex: toolCall.outputIndex, itemId: toolCall.item.id, callId: toolCall.item.call_id,
      name: toolCall.name, completedIds,
    });
    if (custom) {
      (context.responsesCustomTools ??= {})[index] = 'done';
    }
    const pending = context.pendingEmptyArguments;
    const existingArguments = (context.toolCalls[index]?.arguments ?? '') + prefix;
    const args = primaryArguments ?? (snapshot && !existingArguments
      ? snapshot.arguments : responsesToolArguments(toolCall.item, existingArguments));
    if (args.trim() || prefix.trim()) pending?.delete(index);
    const held = deferToolArguments(context, deferred, toolCall.item);
    const argumentsDelta = prefix + (pending?.has(index) || held ? '' : computeNovelResponsesDelta(
      existingArguments, args, toolCall.item.type === 'function_call',
    ));
    const delta = toolDelta(context, {
      index, id: toolCall.id, name, ...(argumentsDelta && { argumentsDelta }),
    });
    if (!delta) continue;
    // 内容块引用工具列表中的位置，独立于原始输出下标和下游调用下标。
    changedTools.add(position);
    toolCallDeltas.push(delta);
  }
  // 同帧中不同工具的 ID 可能跨字段重名，等本帧全部定位后再登记，供重复终帧使用。
  for (const [id, tool] of completedIds) context.responsesToolBindings.set(id, tool);
  const hasKnownToolCalls = toolCalls.length > 0 || context.nextResponsesToolCallIndex > 0;
  return { toolCallDeltas, changedTools, hasKnownToolCalls };
}

export function flushPendingToolArguments(
  context: ResponsesToolState, event: ToolEvent, payload: unknown,
) {
  flushUnpairedToolArguments(context, event);
  // 归位后仍没有实际参数的函数，才需要把声明中的空对象补给下游。
  const pending = context.pendingEmptyArguments;
  if (!pending?.size || !isNonNullObject(payload) || payload.type !== 'response.completed'
    || !isNonNullObject(payload.response)) return;

  const status = payload.response.status ?? payload.status;
  if (payload.error || payload.response.error || (status !== undefined && status !== 'completed')) return;
  for (const delta of event.toolCallDeltas ?? []) {
    if (delta.argumentsDelta?.trim()) pending.delete(delta.index);
  }
  for (const index of pending) {
    if (!context.toolCalls[index]?.arguments?.trim()) (event.toolCallDeltas ??= []).push({ index, argumentsDelta: '{}' });
  }
  pending.clear();
}
