import { asTrimmedString, isNonEmptyString, isNonNullObject, isRecord } from '../../shared/values.js';
import type { NormalizedStreamEvent, StreamTransformContext } from './chatFormatsCore.js';
import { readRawMessageText } from './messageText.js';
import { computeNovelResponsesDelta, extractResponsesOutputIndex } from './responsesSnapshot.js';
import { isResponsesToolCallType } from './responsesToolCalls.js';
import { consumeThinkTaggedText, extractInlineThinkTags, flushThinkTaggedText } from './thinkTagParser.js';

export type ContentBlock = { type: 'text' | 'refusal'; text: string; thought?: true; textItem?: ResponsesItemState } | { type: 'tool'; index: number };

export type ResponsesItemState = {
  id?: string;
  index?: number;
  refusals?: Map<number, ResponsesTextPart>;
  reasoning?: ResponsesTextPart;
  signature?: string;
};

type ResponsesTextPart = {
  text: string;
  index?: number;
  fragments?: Array<{ seq: number; text: string }>;
};

type FlatResponseText = {
  responseId: string;
  text: string;
  // 收到扁平快照时若只有一条已声明的消息，即使正文为空也要保留其归属。
  owner?: ResponsesTextPart;
  // 扁平帧后又收到实时增量时，下一帧既可能重放全文，也可能按消息列出这些增量。
  live?: Array<{ part: ResponsesTextPart; text: string }>;
};

export type ResponsesContentState = {
  // 尚未同时取得 ID 和下标时，保留正文分片的先后顺序，确认别名后即可释放。
  responsesText: Map<string | number, ResponsesTextPart>;
  nextResponsesTextSeq: number;
  unboundTextIndices?: Set<number>;
  pendingTextSnapshots?: Map<number, string>;
  lastFlatText?: FlatResponseText;
  responsesItems?: Map<string | number, ResponsesItemState>;
};

export function createResponsesContentState(): ResponsesContentState {
  return { responsesText: new Map(), nextResponsesTextSeq: 0 };
}

function flatResponseText(payload: Record<string, unknown>) {
  return typeof payload.output_text === 'string' ? payload.output_text : '';
}

function responsesOutputTextParts(payload: Record<string, unknown>): string[] {
  const output = Array.isArray(payload.output) ? payload.output : [];
  const parts: string[] = [];
  for (const item of output) {
    if (!isNonNullObject(item)) continue;
    const text = readRawMessageText(item.content ?? item).content;
    if (text) parts.push(text);
  }

  return parts;
}

export function parseResponsesReasoning(payload: Record<string, unknown>, context?: StreamTransformContext): {
  reasoningContent: string;
  reasoningSignature?: string;
} {
  const output = Array.isArray(payload.output) ? payload.output : [];
  const reasoningParts: string[] = [];
  let reasoningSignature = '';

  for (const [index, item] of output.entries()) {
    if (!isNonNullObject(item)) continue;
    if (asTrimmedString(item.type).toLowerCase() !== 'reasoning') continue;

    const state = context ? responsesItemState(context, item.id, item, index) : undefined;
    const delta = responsesReasoningItemDelta(item, state, context);
    if (delta.reasoningDelta) reasoningParts.push(delta.reasoningDelta);
    reasoningSignature ||= asTrimmedString(delta.reasoningSignature);
  }

  return {
    reasoningContent: reasoningParts.join('\n\n'),
    ...(reasoningSignature ? { reasoningSignature } : {}),
  };
}

// 紧凑终帧可能省略先前的消息。正文沿用已确认的下标，拒答按内容块核对已发送的前缀。
function snapshotMessageIndex(context: StreamTransformContext, id: string, item: Record<string, unknown>, position: number) {
  const prior = context.responsesItems?.get(position);
  if (prior?.refusals && !prior.id) {
    if (!Array.isArray(item.content)) return -1;
    const named = context.responsesItems?.get(id);
    for (const [i, part] of prior.refusals) {
      const other = named?.refusals?.get(i);
      const prefix = other ? joinResponsesFragments([part, other]) : part.text;
      const refusal = item.content[i]?.refusal;
      if (typeof refusal !== 'string' || !refusal.startsWith(prefix)) return -1;
    }
    return position;
  }
  const text = context.responsesText.get(id);
  return text || context.responsesText.has(position) ? text?.index ?? -1 : position;
}

// 拒答、推理和签名快照按输出项定位。下标与 ID 可以分帧到达，相同文本的不同项不能相互去重。
export function responsesItemState(
  context: StreamTransformContext, itemId: unknown, source: Record<string, unknown>, position?: number,
): ResponsesItemState {
  const items = context.responsesItems ??= new Map<string | number, ResponsesItemState>();
  const id = asTrimmedString(itemId);
  const named = items.get(id);
  let index = extractResponsesOutputIndex(source, named?.index ?? (id ? -1 : position ?? 0));
  if (index < 0 && position !== undefined) {
    index = source.type === 'message' ? snapshotMessageIndex(context, id, source, position) : position;
  }
  const indexed = items.get(index);
  const state = named ?? (id && indexed?.id && indexed.id !== id ? undefined : indexed) ?? {};
  if (id && index >= 0 && (!state.id || state.index === undefined)) {
    // ID 和下标分别出现过。配对后按到达顺序还原每个内容块，不能丢掉其中一侧。
    if (indexed && indexed !== state && !indexed.id) {
      if (indexed.reasoning) {
        state.reasoning = state.reasoning
          ? { text: joinResponsesFragments([state.reasoning, indexed.reasoning]) }
          : indexed.reasoning;
      }
      state.signature ??= indexed.signature;
      for (const [contentIndex, part] of indexed.refusals ?? []) {
        const parts = state.refusals ??= new Map<number, ResponsesTextPart>();
        const previous = parts.get(contentIndex);
        parts.set(contentIndex, previous ? { text: joinResponsesFragments([previous, part]) } : part);
      }
    }
    if (state.reasoning) delete state.reasoning.fragments;
    for (const part of state.refusals?.values() ?? []) delete part.fragments;
  }
  if (id) {
    state.id = id;
    items.set(id, state);
  }
  if (index >= 0) {
    state.index = index;
    items.set(index, state);
  }
  return state;
}

function responsesItemTextDelta(
  context: StreamTransformContext | undefined, state: ResponsesItemState,
  contentIndex: number | 'reasoning', raw: unknown, incremental = false,
): string {
  if (typeof raw !== 'string' || !raw) return '';
  let part: ResponsesTextPart;
  if (contentIndex === 'reasoning') {
    part = state.reasoning ??= { text: '' };
  } else {
    const parts = state.refusals ??= new Map<number, ResponsesTextPart>();
    part = parts.get(contentIndex) ?? { text: '' };
    parts.set(contentIndex, part);
  }
  const delta = incremental ? raw : computeNovelResponsesDelta(part.text, raw);
  appendResponsesFragment(context, part, delta, !state.id || state.index === undefined);
  return delta;
}

export function responsesReasoningItemDelta(
  item: Record<string, unknown>, state: ResponsesItemState = {}, context?: StreamTransformContext,
): NormalizedStreamEvent {
  const delta = responsesItemTextDelta(context, state, 'reasoning', extractResponsesItemText(item));
  const signature = item.encrypted_content;
  const changed = isNonEmptyString(signature) && state.signature !== signature;
  if (changed) state.signature = signature;
  return {
    reasoningSignature: changed ? signature : undefined,
    reasoningDelta: delta || undefined,
  };
}

// 保留同一快照内拒答、正文与工具的相对位置。流式只交付尚未发送的快照后缀。
function responsesContentBlocks(
  output: unknown, context?: StreamTransformContext, singleItem?: ResponsesItemState, sentText?: ReadonlyMap<number, number>,
): ContentBlock[] {
  const blocks: ContentBlock[] = [];
  if (!Array.isArray(output)) return blocks;
  let toolIndex = 0;
  for (const [position, item] of output.entries()) {
    if (!isRecord(item)) continue;
    if (isResponsesToolCallType(item.type)) {
      blocks.push({ type: 'tool', index: toolIndex++ });
    } else if (item.type === 'message') {
      const textItem = context ? singleItem ?? responsesItemState(context, item.id, item, position) : undefined;
      if (!Array.isArray(item.content)) continue;
      let sent = sentText?.get(position) ?? 0;
      for (const [index, part] of item.content.entries()) {
        if (!isRecord(part)) continue;
        if (part.type === 'refusal' && typeof part.refusal === 'string') {
          const text = textItem ? responsesItemTextDelta(context, textItem, index, part.refusal) : part.refusal;
          if (text) blocks.push({ type: 'refusal', text, ...(textItem && { textItem }) });
        } else if (typeof part.text === 'string' && part.text) {
          const text = part.text.slice(sent);
          sent = Math.max(0, sent - part.text.length);
          if (text) blocks.push({ type: 'text', text, ...(textItem && { textItem }) });
        }
      }
    }
  }
  return blocks;
}

function blockText(blocks: ContentBlock[]) {
  return blocks.map((block) => block.type === 'text' ? block.text : '').join('');
}

function matchesResponseText(blocks: string, raw: string, parts: string[]) {
  return blocks === raw || (blocks === parts.join('')
    && (raw === parts.join('\n') || raw === parts.join('\n\n')));
}

function refusalText(blocks: ContentBlock[]) {
  return blocks.map((block) => block.type === 'refusal' ? block.text : '').join('');
}

function snapshotContent(
  context: StreamTransformContext, output: unknown, text: string,
  { singleItem, changedTools, sentText }: {
    singleItem?: ResponsesItemState; changedTools?: Set<number>; sentText?: ReadonlyMap<number, number>;
  } = {},
) {
  const blocks = responsesContentBlocks(output, context, singleItem, sentText);
  const refusalDelta = refusalText(blocks);
  if (!refusalDelta && !(text && context.nextResponsesToolCallIndex)) return {};
  const fullText = blockText(blocks);
  if (!fullText.endsWith(text)) return refusalDelta ? { refusalDelta } : {};
  // 正文可能只补一个后缀，工具也可能只剩部分槽位有新增参数。按快照位置裁掉已发出的部分。
  let skip = fullText.length - text.length;
  let toolIndex = 0;
  const contentBlocks: ContentBlock[] = [];
  for (const block of blocks) {
    if (block.type === 'tool') {
      if (changedTools?.has(block.index)) contentBlocks.push({ type: 'tool', index: toolIndex++ });
    } else if (block.type === 'text' && skip) {
      const remaining = block.text.slice(skip);
      skip = Math.max(0, skip - block.text.length);
      if (remaining) contentBlocks.push({ ...block, text: remaining });
    } else contentBlocks.push(block);
  }
  if (!refusalDelta && !changedTools?.size && contentBlocks.length < 2) return {};
  return { ...(refusalDelta && { refusalDelta }), contentBlocks };
}

function extractResponsesItemText(item: Record<string, unknown>): string {
  const itemType = asTrimmedString(item.type).toLowerCase();
  if (itemType === 'message') {
    return readRawMessageText(item.content ?? item).content;
  }
  if (itemType === 'reasoning') {
    // 快照要和已发送的增量逐字比较，裁掉首尾空白会让摘要重复输出。
    const parsed = readRawMessageText(item.summary ?? item.content ?? item);
    return [parsed.content, parsed.reasoning].filter(Boolean).join('\n\n');
  }
  return '';
}

// 只有一个待绑定的下标时才允许省略 output_index，避免把并行消息拼在一起。
export function unboundResponsesTextIndex(indices?: Set<number>, index = -1): number | undefined {
  if (!indices?.size) return undefined;
  if (index >= 0) return indices.has(index) ? index : undefined;
  return indices.size === 1 ? indices.values().next().value : undefined;
}

function appendResponsesFragment(
  context: StreamTransformContext | undefined, part: ResponsesTextPart, delta: string, unbound: boolean,
) {
  part.text += delta;
  if (delta && unbound && context) (part.fragments ??= []).push({ seq: context.nextResponsesTextSeq++, text: delta });
}

function joinResponsesFragments(parts: ResponsesTextPart[]): string {
  return parts.flatMap((part) => part.fragments ?? [])
    .sort((a, b) => a.seq - b.seq).map((fragment) => fragment.text).join('');
}

function responsesTextDelta(
  context: StreamTransformContext, text: string, itemId: unknown, index: number,
  source: 'delta' | 'done' | 'snapshot' | 'terminal' = 'terminal',
): string {
  let id = asTrimmedString(itemId);
  const key = index >= 0 ? index : id || 0;
  const parts = context.responsesText;
  const flat = context.lastFlatText;
  const unbound = context.unboundTextIndices;
  let part = (id ? parts.get(id) : undefined) ?? parts.get(key);
  // 前缀相同不能证明是同一条消息。只暂存尚未交付的下标快照，等配对或终帧确认。
  if (source === 'done' && !id && index >= 0 && (!part || (!part.text && unbound?.has(index)))
    && [...parts.values()].some((entry) => entry.index === undefined && entry.text && text.startsWith(entry.text))) {
    (context.pendingTextSnapshots ??= new Map()).set(index, text);
    return '';
  }
  // 只有下标的增量与只有 ID 的增量也可能属于不同消息。等两者同时出现，
  // 或完整快照证实唯一未绑定的前缀后，再把两段已交付的正文合在一起补差。
  const paired = !!id && index >= 0;
  if (unbound?.size && (paired || source !== 'delta')) {
    const candidate = unboundResponsesTextIndex(unbound, index);
    const prefix = candidate !== undefined ? parts.get(candidate) : undefined;
    let alias = id;
    if (!alias && index >= 0 && prefix) {
      const byId = [...parts].filter(([, entry]) => entry.index === undefined);
      if (byId.length === 1) alias = String(byId[0][0]);
    }
    const named = parts.get(alias);
    if (prefix && alias && named?.index === undefined) {
      const combined = named ? joinResponsesFragments([prefix, named]) : prefix.text;
      if (paired || (prefix.text && text.startsWith(combined))) {
        if (flat && named) {
          if (flat.owner === named) flat.owner = prefix;
          for (const chunk of flat.live ?? []) if (chunk.part === named) chunk.part = prefix;
        }
        id = alias;
        prefix.text = combined;
        part = prefix;
      }
    }
  }
  if (!part) {
    part = { text: '' };
    if (typeof key === 'number' && !id) (context.unboundTextIndices ??= new Set()).add(key);
  }
  if (typeof key === 'number') part.index = key;
  if (id) {
    parts.set(id, part);
    if (part.index !== undefined) {
      unbound?.delete(part.index);
      delete part.fragments;
    }
  }
  parts.set(key, part);
  let delta = source === 'delta' ? text : computeNovelResponsesDelta(part.text, text);
  const snapshot = paired && context.pendingTextSnapshots?.get(index);
  if (snapshot) {
    context.pendingTextSnapshots?.delete(index);
    const missing = computeNovelResponsesDelta(part.text, snapshot);
    if (missing.startsWith(delta)) delta = missing;
    else if (!delta.startsWith(missing)) delta = missing + delta;
  }
  appendResponsesFragment(context, part, delta, part.index === undefined || !!context.unboundTextIndices?.has(part.index));
  // 只有扁平快照实际补过未定位的正文时，才需要在下一份快照中扣除这段文字。
  if (flat?.responseId === context.id && source !== 'terminal' && delta) {
    if (source !== 'delta' && text.startsWith(flat.text) && text.endsWith(delta)
      && (flat.owner ? flat.owner === part : [...parts.values()].every((entry) => entry === part))) {
      context.lastFlatText = undefined;
      return afterLiveText(flat, text.slice(Math.max(flat.text.length, text.length - delta.length)), part);
    }
    recordLiveText(flat, part, delta);
  }
  return delta;
}

function recordLiveText(flat: FlatResponseText, part: ResponsesTextPart | undefined, delta: string) {
  if (!part || !delta) return;
  const last = flat.live?.at(-1);
  if (last?.part === part) last.text += delta;
  else (flat.live ??= []).push({ part, text: delta });
}

function afterLiveText(flat: FlatResponseText, suffix: string, part?: ResponsesTextPart) {
  if (!flat.live?.length) return suffix;
  const delivered = flat.live.map((chunk) => !part || chunk.part === part ? chunk.text : '').join('');
  return suffix.startsWith(delivered) ? suffix.slice(delivered.length) : suffix;
}

type FlatMessage = { position: number; text: string; part?: ResponsesTextPart; deltaIndex: number };

function terminalResponsesTextDelta(
  response: Record<string, unknown>, context: StreamTransformContext, sentText: Map<number, number>,
): string {
  const deltas: string[] = [];
  const pending = context.pendingTextSnapshots;
  const previous = context.lastFlatText;
  const responseId = isNonEmptyString(response.id) ? response.id : context.id;
  const flat = previous?.responseId === responseId ? previous : undefined;
  const messages: FlatMessage[] = [];
  // 压缩的消息列表可能只有新消息。必须先确认扁平快照前已经交付的各条消息也在本帧。
  const unconfirmed = flat && !flat.owner
    ? new Set([...context.responsesText.values()].filter((part) => part.text)) : undefined;
  if (Array.isArray(response.output)) {
    for (const [position, item] of response.output.entries()) {
      if (!isRecord(item) || item.type !== 'message') continue;
      const text = extractResponsesItemText(item);
      // 终帧的位置可以确认暂存快照，但不能覆盖此前已绑定的下标。
      const id = asTrimmedString(item.id);
      const named = context.responsesText.get(id);
      const indexed = context.responsesText.get(position);
      const matches = !id || (pending?.has(position) && named?.index === undefined)
        || (!named && (!indexed || text.startsWith(indexed.text)));
      const index = extractResponsesOutputIndex(item, matches ? position : -1);
      if (!text && !pending?.has(index)) continue;
      const delta = responsesTextDelta(context, text, item.id, index);
      if (flat && text) {
        const part = context.responsesText.get(id) ?? context.responsesText.get(index);
        messages.push({ position, text, part, deltaIndex: deltas.length });
        if (part) unconfirmed?.delete(part);
      }
      // 各条消息可能分别发过一部分。合成单段正文以后无法区分工具两侧内容相同的消息。
      if (delta.length < text.length && text.endsWith(delta)) sentText.set(position, text.length - delta.length);
      deltas.push(delta);
    }
  }
  const text = deltas.length ? '' : flatResponseText(response) || responsesOutputTextParts(response).join('\n\n');
  // 终帧未列出该项，且扁平正文也没有确认快照时，保留这条独立消息。
  for (const [index, snapshot] of pending ?? []) {
    if (!text.startsWith(snapshot)) deltas.push(responsesTextDelta(context, snapshot, undefined, index));
  }
  pending?.clear();
  if (text) {
    if (text === flat?.text) return deltas.join('');
    const replay = flat && text.startsWith(flat.text);
    const parts = [...new Set(context.responsesText.values())];
    const novel = replay ? afterLiveText(flat, text.slice(flat.text.length)) : flatResponseDelta(parts, text);
    const owner = parts.length === 1 ? parts[0] : undefined;
    context.lastFlatText = novel || replay ? { responseId, text, owner } : undefined;
    return deltas.join('') + novel;
  }
  // 压缩列表可能只含其他消息。等原消息出现，再从它开始扣除扁平正文。
  if (flat?.owner) {
    const start = messages.findIndex(({ part }) => part === flat.owner);
    if (start < 0) {
      for (const { part, deltaIndex } of messages) recordLiveText(flat, part, deltas[deltaIndex]);
      return deltas.join('');
    }
    messages.splice(0, start);
  }
  // 空帧或仅补用量时，保留当前响应中尚未定位的正文。
  if (messages.length || !flat) context.lastFlatText = undefined;
  if (flat && messages.length && !unconfirmed?.size) {
    skipFlatPrefix(flat, messages, deltas, sentText);
  }
  return deltas.join('');
}

// 扁平快照可能在消息之间加换行。只扣除各条消息的已发前缀，不把分隔符计入正文长度。
function skipFlatPrefix(
  flat: FlatResponseText, messages: FlatMessage[], deltas: string[], sentText: Map<number, number>,
) {
  const parts = messages.map((message) => message.text);
  const separator = ['', '\n', '\n\n'].find((joiner) => parts.join(joiner).startsWith(flat.text));
  if (separator === undefined) return;
  let remaining = flat.text.length;
  for (const { position, text, part, deltaIndex } of messages) {
    const delta = deltas[deltaIndex];
    const suffix = text.slice(remaining);
    const novel = part && suffix ? afterLiveText(flat, suffix, part) : suffix;
    if (novel.length < delta.length && text.endsWith(delta)) {
      sentText.set(position, text.length - novel.length);
      deltas[deltaIndex] = novel;
    }
    remaining -= text.length + separator.length;
    if (remaining <= 0) break;
  }
}

function flatResponseDelta(parts: ResponsesTextPart[], text: string) {
  if (parts.every((part) => part.index !== undefined)) {
    parts.sort((a, b) => a.index! - b.index!);
  } else if (parts.every((part) => part.fragments)) {
    // 扁平终帧没有标识可供绑定，只在它确认到达顺序时才按该顺序补差。
    const combined = joinResponsesFragments(parts);
    if (text.startsWith(combined)) return text.slice(combined.length);
  }
  const messages = parts.map((part) => part.text).filter(Boolean);
  if (messages.length > 1) {
    // 扁平快照可能在消息之间插入换行。只在整段前缀匹配时跳过这些分隔符。
    for (const separator of ['\n\n', '\n']) {
      const prefix = messages.join(separator);
      if (text.startsWith(prefix)) return text.slice(prefix.length);
    }
  }
  return computeNovelResponsesDelta(messages.join(''), text);
}

export function terminalResponsesContent(
  context: StreamTransformContext, response: Record<string, unknown>, changedTools?: Set<number>, reasoning?: string,
) {
  const sent = new Map<number, number>();
  const delta = terminalResponsesTextDelta(response, context, sent);
  const parsed = consumeThinkTaggedText(context.thinkTagParser, delta);
  // 拆分内容前先取出解析器暂存的空白和残缺标签。此前暂存的字符还没有发给下游。
  const tail = flushThinkTaggedText(context.thinkTagParser);
  const contentDelta = parsed.content + tail.content;
  const reasoningDelta = (reasoning || parsed.reasoning) + tail.reasoning;
  const sentText = delta.endsWith(contentDelta) ? sent : undefined;
  return {
    ...snapshotContent(context, response.output, contentDelta, { changedTools, sentText }),
    ...(contentDelta && { contentDelta }),
    ...(reasoningDelta && { reasoningDelta }),
  };
}

export function responsesFinalContent(payload: Record<string, unknown>, hasTools: boolean) {
  const responsesReasoning = parseResponsesReasoning(payload);
  const blocks = responsesContentBlocks(payload.output);
  const refusal = refusalText(blocks);
  const textParts = responsesOutputTextParts(payload);
  const rawText = flatResponseText(payload) || textParts.join('\n\n');
  const parsed = extractInlineThinkTags(rawText);
  // Chat 的消息分隔符不属于原始块。扁平正文与块不一致或剥离过思考标签时，以解析后的正文为准。
  const textAfterFirst = hasTools && blocks.some((block, i) => i > 0 && block.type === 'text');
  const ordered = (refusal || textAfterFirst) && parsed.content === rawText
    && matchesResponseText(blockText(blocks), rawText, textParts);
  return {
    content: parsed.content,
    ...(refusal && { refusal }),
    ...(ordered && { contentBlocks: blocks }),
    reasoningContent: responsesReasoning.reasoningContent || parsed.reasoning,
    ...(responsesReasoning.reasoningSignature ? { reasoningSignature: responsesReasoning.reasoningSignature } : {}),
  };
}

export function responsesContentEvent(
  type: string, payload: Record<string, unknown>, context: StreamTransformContext,
): NormalizedStreamEvent | undefined {
  if (type === 'response.refusal.delta' || type === 'response.refusal.done'
    || (type.startsWith('response.content_part.') && isRecord(payload.part) && payload.part.type === 'refusal')) {
    const incremental = type === 'response.refusal.delta';
    const raw = incremental ? payload.delta : isRecord(payload.part) ? payload.part.refusal : payload.refusal;
    const state = responsesItemState(context, payload.item_id, payload);
    const contentIndex = typeof payload.content_index === 'number' ? payload.content_index : 0;
    const refusalDelta = responsesItemTextDelta(context, state, contentIndex, raw, incremental);
    return refusalDelta ? { refusalDelta } : {};
  }

  if (type.startsWith('response.output_text') || (type.startsWith('response.content_part.')
    && payload.item_id && context.pendingTextSnapshots?.has(extractResponsesOutputIndex(payload, -1)))) {
    const outputIndex = extractResponsesOutputIndex(payload, -1);
    const rawText = typeof payload.delta === 'string'
      ? payload.delta
      : (typeof payload.text === 'string' ? payload.text : '');
    // .done 和 .completed 会重新携带标签。先在原文上补差，只把新增的字符交给解析器。
    const delta = responsesTextDelta(context, rawText, payload.item_id, outputIndex,
      type === 'response.output_text.done' ? 'done' : 'delta');
    const parsed = consumeThinkTaggedText(context.thinkTagParser, delta);
    return {
      contentDelta: parsed.content || undefined,
      reasoningDelta: parsed.reasoning || undefined,
    };
  }

  if (type === 'response.reasoning_summary_text.delta' || type === 'response.reasoning_summary_text.done') {
    const state = responsesItemState(context, payload.item_id, payload);
    const done = type === 'response.reasoning_summary_text.done';
    const raw = done ? payload.text : payload.delta;
    const text = typeof raw === 'string' ? raw : readRawMessageText(raw).content;
    const delta = responsesItemTextDelta(context, state, 'reasoning', text, !done);
    return { reasoningDelta: delta || undefined };
  }

  if ((type === 'response.output_item.added' || type === 'response.output_item.done') && isNonNullObject(payload.item)) {
    const item = payload.item;
    if (item.type === 'reasoning') {
      const state = responsesItemState(context, item.id ?? payload.item_id, payload);
      return responsesReasoningItemDelta(item, state, context);
    }
    if (item.type === 'message') {
      const state = responsesItemState(context, item.id ?? payload.item_id, payload);
      const outputIndex = extractResponsesOutputIndex(payload, -1);
      const fullText = extractResponsesItemText(item);
      const novelDelta = responsesTextDelta(context, fullText, item.id ?? payload.item_id, outputIndex,
        type === 'response.output_item.done' ? 'done' : 'snapshot');
      const parsed = consumeThinkTaggedText(context.thinkTagParser, novelDelta);
      return {
        role: item.role === 'assistant' ? 'assistant' : undefined,
        ...snapshotContent(context, [item], parsed.content, { singleItem: state }),
        contentDelta: parsed.content || undefined,
        reasoningDelta: parsed.reasoning || undefined,
      };
    }
  }
}
