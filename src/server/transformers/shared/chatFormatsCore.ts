import assert from 'node:assert/strict';
import { toChatToolResult } from '../canonical/toolResults.js';
import type { ProtocolParseResult } from '../contracts.js';
import { extractTextAndReasoning, joinNonEmpty, readChatReasoning, readChatStreamContent, readRawMessageText } from './messageText.js';
import {
  asRecord, asTrimmedString, isNonEmptyString, isNonNullObject, isRecord, parseJsonOrValue, parseJsonSafe,
} from '../../shared/values.js';
import { asFiniteNumber } from '../../shared/numbers.js';
import { buildClaudeMessageId, ensureClaudeStartEvents, serializeSse } from './streamEvents.js';
import { responsesToolArguments, stringifyToolArguments, stringifyToolInput } from './toolArguments.js';
import { allocateOutputId, computeNovelResponsesDelta, extractResponsesOutputIndex } from './responsesSnapshot.js';
import {
  collectResponsesToolCalls, responsesToolSnapshot, createResponsesToolState, flushPendingToolArguments,
  isResponsesToolCallType, responsesToolArgumentEvent, responsesToolItemEvent, type ResponsesToolState, type ToolCallDelta,
} from './responsesToolCalls.js';
import {
  decodeAnthropicReasoningSignature,
} from './reasoningTransport.js';
import { toOpenAiChatFileBlock } from './inputFile.js';
import type { MessageTextFormat } from './messageText.js';
import {
  consumeThinkTaggedText,
  createThinkTagParserState,
  extractInlineThinkTags,
  flushThinkTagDelta,
  flushThinkTaggedText,
  type ThinkTagParserState,
} from './thinkTagParser.js';

export type DownstreamFormat = 'openai' | 'claude';

export { pullSseEventsWithDone, type ParsedSseEvent } from './streamEvents.js';

type ResponsesItemState = {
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

export type StreamTransformContext = ResponsesToolState & {
  id: string;
  model: string;
  created: number;
  roleSent: boolean;
  doneSent: boolean;
  // Messages 的块编号还包含正文和思考，不能直接作为 Chat 的工具下标。
  messageToolInputs?: Map<number, { index: number; initial?: string }>;
  readMessageToolArguments?: (index: number) => unknown;
  nextMessageToolIndex: number;
  // 尚未同时取得 ID 和下标时，保留正文分片的先后顺序，确认别名后即可释放。
  responsesText: Map<string | number, ResponsesTextPart>;
  nextResponsesTextSeq: number;
  unboundTextIndices?: Set<number>;
  pendingTextSnapshots?: Map<number, string>;
  lastFlatText?: FlatResponseText;
  responsesItems?: Map<string | number, ResponsesItemState>;
  thinkTagParser: ThinkTagParserState;
  chatChoiceIndex?: number;
};

export type ClaudeDownstreamContext = {
  usage?: Record<string, unknown>;
  messageStarted: boolean;
  contentBlockStarted: boolean;
  doneSent: boolean;
  textBlockIndex: number | null;
  nextContentBlockIndex: number;
  toolBlocks: Record<number, {
    contentIndex: number;
    id: string;
    name: string;
    open: boolean;
  }>;
};

export type NormalizedStreamEvent = {
  role?: 'assistant';
  openedToolIndex?: number;
  textItem?: ResponsesItemState;
  contentDelta?: string;
  refusalDelta?: string;
  contentBlocks?: ContentBlock[];
  reasoningDelta?: string;
  reasoningSignature?: string;
  redactedReasoningContent?: string;
  toolCallDeltas?: ToolCallDelta[];
  finishReason?: string | null;
  done?: boolean;
};

type ContentBlock = { type: 'text' | 'refusal'; text: string; thought?: true; textItem?: ResponsesItemState } | { type: 'tool'; index: number };

export type NormalizedFinalResponse = {
  // 支持有序块的协议按此顺序读取。Chat 仍使用合并的 content 和独立的 toolCalls。
  contentBlocks?: ContentBlock[];
  refusal?: string;
  id: string;
  model: string;
  created: number;
  content: string;
  reasoningContent: string;
  reasoningSignature?: string;
  redactedReasoningContent?: string;
  finishReason: string;
  toolCalls: Array<{
    id: string;
    name: string;
    arguments: string;
  }>;
};

export type ParsedDownstreamChatRequest = {
  requestedModel: string;
  isStream: boolean;
  upstreamBody: Record<string, unknown>;
  claudeOriginalBody?: Record<string, unknown>;
};

function ensureIntegerTimestamp(value: unknown, fallback: number): number {
  const n = Number(value);
  if (!Number.isFinite(n) || n <= 0) return fallback;
  return Math.trunc(n);
}

// 推理字段单独读取，不能把整条消息交给正文的跨块标签解析器。
function getChatMessageContent(message: unknown): unknown {
  if (!isNonNullObject(message)) return '';
  return message.content ?? message.text ?? message.output_text ?? (Array.isArray(message.parts) ? message.parts : '');
}

export function normalizeStopReason(raw: unknown): string | null {
  const value = typeof raw === 'string' ? raw.trim().toLowerCase() : '';
  if (!value) return null;

  if (value === 'failed' || value === 'error') {
    return 'error';
  }

  if (
    value === 'end_turn'
    || value === 'stop'
    || value === 'end'
    || value === 'eos'
    || value === 'finished'
    || value === 'completed'
    || value === 'stop_sequence'
  ) {
    return 'stop';
  }

  if (
    value === 'incomplete'
    || value === 'max_tokens'
    || value === 'length'
    || value === 'max_output_tokens'
    || value === 'max_tokens_exceeded'
    || value.includes('max')
  ) {
    return 'length';
  }

  if (value === 'tool_use' || value === 'tool_calls' || value.includes('tool')) {
    return 'tool_calls';
  }

  if (value === 'content_filter' || value === 'safety' || value === 'recitation' || value === 'refusal') {
    return 'content_filter';
  }

  return null;
}

export function toClaudeStopReason(finishReason: string | null | undefined): string {
  const value = normalizeStopReason(finishReason);
  if (value === 'content_filter') return 'refusal';
  if (value === 'length') return 'max_tokens';
  if (value === 'tool_calls') return 'tool_use';
  return 'end_turn';
}

export function createStreamTransformContext(modelName: string): StreamTransformContext {
  return {
    id: `chatcmpl-meta-${Date.now()}`,
    model: modelName,
    created: Math.floor(Date.now() / 1000),
    roleSent: false,
    doneSent: false,
    ...createResponsesToolState(),
    nextMessageToolIndex: 0,
    responsesText: new Map(),
    nextResponsesTextSeq: 0,
    thinkTagParser: createThinkTagParserState(),
  };
}

export function createClaudeDownstreamContext(): ClaudeDownstreamContext {
  return {
    messageStarted: false,
    contentBlockStarted: false,
    doneSent: false,
    textBlockIndex: null,
    nextContentBlockIndex: 0,
    toolBlocks: {},
  };
}

export function extractChatChoiceText(
  choice: Record<string, unknown>,
  format: MessageTextFormat = 'mixed',
  stream?: ThinkTagParserState,
) {
  const primary = stream ? choice.delta : choice.message;
  const secondary = stream ? choice.message : choice.delta;
  const direct = readChatReasoning(primary) || readChatReasoning(secondary) || readChatReasoning(choice);
  const text = getChatMessageContent(primary) || getChatMessageContent(secondary)
    || choice.content || choice.text || choice.completion || choice.output_text;
  // 在解析标签前过滤同一增量里的推理回显，避免回显的标签前缀影响下一片。整包回答仍保留原文。
  const content = stream && direct ? readChatStreamContent(text, format) : text;
  if (stream && direct && content === direct) return { content: '', reasoning: direct, hasText: true };
  const parsed = extractTextAndReasoning(content, format, stream);
  return { content: parsed.content, reasoning: direct || parsed.reasoning, hasText: !!text };
}

function parseClaudeMessageContent(content: unknown): string {
  return extractTextAndReasoning(content).content;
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

function parseResponsesReasoning(payload: Record<string, unknown>, context?: StreamTransformContext): {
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

function responsesStatusToChatFinishReason(
  status: unknown,
  incompleteDetails: unknown,
  hasToolCalls: boolean,
): string {
  const normalizedStatus = asTrimmedString(status).toLowerCase();
  if (normalizedStatus === 'completed') {
    return hasToolCalls ? 'tool_calls' : 'stop';
  }
  if (normalizedStatus === 'incomplete') {
    const reason = (
      isNonNullObject(incompleteDetails)
        ? asTrimmedString(incompleteDetails.reason).toLowerCase()
        : ''
    );
    if (reason === 'content_filter') return 'content_filter';
    return reason === 'max_output_tokens' ? 'length' : 'stop';
  }
  if (normalizedStatus === 'failed') {
    return 'stop';
  }
  return hasToolCalls ? 'tool_calls' : 'stop';
}

function unwrapTerminalResponsesEnvelope(
  payload: Record<string, unknown>,
): Record<string, unknown> | null {
  const type = asTrimmedString(payload.type).toLowerCase();
  if (
    type !== 'response.completed'
    && type !== 'response.failed'
    && type !== 'response.incomplete'
  ) {
    return null;
  }
  if (!isNonNullObject(payload.response)) return null;

  const responsePayload = payload.response;
  if (isNonEmptyString(responsePayload.status)) {
    return responsePayload;
  }

  return {
    ...responsePayload,
    status: type.slice('response.'.length),
  };
}

function collectToolCallsFromOpenAiChoice(choice: unknown): Array<{ id: string; name: string; arguments: string }> {
  if (!isRecord(choice)) return [];
  const message = asRecord(choice.message);
  const rawToolCalls = Array.isArray(message?.tool_calls)
    ? message.tool_calls
    : (Array.isArray(choice.tool_calls) ? choice.tool_calls : []);

  const toolCalls: Array<{ id: string; name: string; arguments: string }> = [];
  for (let index = 0; index < rawToolCalls.length; index += 1) {
    const rawToolCall = rawToolCalls[index];
    if (!isNonNullObject(rawToolCall)) continue;
    const fn = isNonNullObject(rawToolCall.function) ? rawToolCall.function : {};
    const id = (
      typeof rawToolCall.id === 'string' && rawToolCall.id.trim().length > 0
        ? rawToolCall.id.trim()
        : `call_${index}`
    );
    const name = (
      typeof fn.name === 'string' && fn.name.trim().length > 0
        ? fn.name.trim()
        : (typeof rawToolCall.name === 'string' ? rawToolCall.name.trim() : '')
    );
    toolCalls.push({
      id,
      name,
      arguments: stringifyToolArguments(fn.arguments ?? rawToolCall.arguments),
    });
  }

  return toolCalls;
}

export function orderedContentBlocks(normalized: {
  contentBlocks?: ContentBlock[]; content: string; refusal?: string; toolCalls: readonly unknown[];
}): ContentBlock[] {
  if (normalized.contentBlocks) return normalized.contentBlocks;
  const blocks: ContentBlock[] = [];
  if (normalized.content) blocks.push({ type: 'text', text: normalized.content });
  if (normalized.refusal) blocks.push({ type: 'refusal', text: normalized.refusal });
  for (const index of normalized.toolCalls.keys()) blocks.push({ type: 'tool', index });
  return blocks;
}

// 只有快照与本次增量一一对应时才按块拆开。已经交付的工具不能随终帧再次发出。
export function orderedStreamEvents(
  event: NormalizedStreamEvent, previousTools?: StreamTransformContext['toolCalls'],
): NormalizedStreamEvent[] {
  if (!event.contentBlocks || event.contentBlocks.length < 2) return [event];
  const { contentBlocks, contentDelta, refusalDelta, toolCallDeltas = [], finishReason, done, ...start } = event;
  if (contentBlocks.filter((part) => part.type === 'tool').length !== toolCallDeltas.length) return [event];
  const events: NormalizedStreamEvent[] = [];
  const updates: ToolCallDelta[] = [];
  for (const part of contentBlocks) {
    if (part.type === 'tool') {
      const delta = toolCallDeltas[part.index];
      if (previousTools?.[delta.index]) updates.push(delta);
      else events.push({ toolCallDeltas: [delta] });
    } else {
      const value = part.type === 'refusal' ? { refusalDelta: part.text } : { contentDelta: part.text };
      events.push(part.textItem ? { ...value, textItem: part.textItem } : value);
    }
  }
  // Messages 收到下一块就可能连续关闭多个工具。一次补全已有调用，同时交付首段正文，
  // 让仍在续写的消息先发完后缀，避免工具插在同一条消息中间。
  if (updates.length) {
    if (events[0] && !events[0].toolCallDeltas) events[0].toolCallDeltas = updates;
    else events.unshift({ toolCallDeltas: updates });
  }
  Object.assign(events[0], start);
  Object.assign(events[events.length - 1], { finishReason, done });
  return events;
}

export { allocateOutputId };

function normalizeContentParts(parts: unknown, source: 'messages' | 'gemini', mode: 'chunk' | 'final') {
  const toolCalls: NormalizedFinalResponse['toolCalls'] = [];
  const contentBlocks: ContentBlock[] = [];
  const parser = mode === 'final' ? createThinkTagParserState() : undefined;
  let content = '';
  let reasoning = '';
  const appendText = (value: unknown) => {
    const parsed = parser ? extractTextAndReasoning(value, 'mixed', parser) : readRawMessageText(value);
    if (parser) {
      const tail = flushThinkTaggedText(parser);
      parsed.content += tail.content;
      parsed.reasoning += tail.reasoning;
    }
    if (parsed.content) contentBlocks.push({ type: 'text', text: parsed.content });
    content += parsed.content;
    reasoning += parsed.reasoning;
  };

  if (Array.isArray(parts)) {
    const geminiIds = source === 'gemini' && mode === 'final' ? new Set<string>() : undefined;
    if (geminiIds) {
      for (const part of parts) {
        const id = asTrimmedString(part?.functionCall?.id);
        if (id) geminiIds.add(id);
      }
    }
    let start = 0;
    for (const [index, part] of parts.entries()) {
      if (!isRecord(part)) continue;
      const call = source === 'gemini' ? part.functionCall : part.type === 'tool_use' ? part : undefined;
      if (!isRecord(call)) continue;
      if (start < index) appendText(parts.slice(start, index));
      start = index + 1;
      contentBlocks.push({ type: 'tool', index: toolCalls.length });
      // 流式帧的局部下标会重置，缺失的 ID 留给持有整条流状态的调用方分配。
      let id = asTrimmedString(call.id);
      if (!id && source === 'messages') id = `toolu_${index}`;
      if (!id && geminiIds) id = allocateOutputId(geminiIds, `call_${index}`);
      toolCalls.push({
        id,
        name: asTrimmedString(call.name),
        arguments: stringifyToolArguments(source === 'gemini' ? call.args : call.input),
      });
    }
    if (start < parts.length) appendText(start ? parts.slice(start) : parts);
  } else {
    appendText(parts);
  }

  return { content, reasoningContent: reasoning, toolCalls, ...(toolCalls.length > 0 && { contentBlocks }) };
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

function terminalResponsesContent(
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

function formatAnthropicBase64DataUrl(mimeType: string, data: string): string {
  return `data:${mimeType};base64,${data}`;
}

function parseAnthropicBase64Source(
  source: unknown,
): { mimeType: string; data: string } | null {
  if (!isNonNullObject(source)) return null;
  const sourceType = asTrimmedString(source.type).toLowerCase();
  if (sourceType !== 'base64') return null;
  const mimeType = (
    asTrimmedString(source.media_type)
    || asTrimmedString(source.mime_type)
    || asTrimmedString(source.mediaType)
    || asTrimmedString(source.mimeType)
    || 'application/octet-stream'
  );
  const data = asTrimmedString(source.data);
  if (!data) return null;
  return { mimeType, data };
}

function parseAnthropicUrlSource(
  source: unknown,
): { url: string; mimeType: string | null } | null {
  if (!isNonNullObject(source)) return null;
  const sourceType = asTrimmedString(source.type).toLowerCase();
  if (sourceType !== 'url') return null;
  const url = asTrimmedString(source.url);
  if (!url) return null;
  const mimeType = (
    asTrimmedString(source.media_type)
    || asTrimmedString(source.mime_type)
    || asTrimmedString(source.mediaType)
    || asTrimmedString(source.mimeType)
    || null
  );
  return { url, mimeType };
}

function toOpenAiContentBlockFromClaudeBlock(
  block: Record<string, unknown>,
): Record<string, unknown> | null {
  const blockType = asTrimmedString(block.type).toLowerCase();

  if (blockType === 'text') {
    return isNonEmptyString(block.text) ? { type: 'text', text: block.text } : null;
  }

  if (blockType !== 'image' && blockType !== 'document') {
    return null;
  }

  const title = asTrimmedString(block.title);
  const base64Source = parseAnthropicBase64Source(block.source);
  const urlSource = parseAnthropicUrlSource(block.source);
  const mimeType = (base64Source?.mimeType || urlSource?.mimeType || '').toLowerCase();
  const treatAsImage = blockType === 'image' || mimeType.startsWith('image/');

  if (treatAsImage) {
    const imageUrl = base64Source
      ? formatAnthropicBase64DataUrl(base64Source.mimeType, base64Source.data)
      : (urlSource?.url || '');
    return imageUrl
      ? {
        type: 'image_url',
        image_url: { url: imageUrl },
      }
      : null;
  }

  if (base64Source) {
    return toOpenAiChatFileBlock({
      fileData: base64Source.data,
      filename: title || undefined,
      mimeType: base64Source.mimeType,
    });
  }

  if (urlSource) {
    return toOpenAiChatFileBlock({
      fileUrl: urlSource.url,
      filename: title || undefined,
      mimeType: urlSource.mimeType,
    });
  }

  return null;
}

function collapseOpenAiContentBlocks(
  blocks: Array<Record<string, unknown>>,
): string | Array<Record<string, unknown>> | null {
  if (blocks.length <= 0) return null;
  const textOnly = blocks.every((block) => block.type === 'text' && typeof block.text === 'string');
  if (!textOnly) return blocks;

  const text = blocks.map((block) => block.text).join('');
  return text.trim() ? text : null;
}

function pickPositiveInteger(value: unknown): number | undefined {
  if (typeof value === 'number' && Number.isFinite(value) && value > 0) {
    return Math.trunc(value);
  }
  if (typeof value === 'string') {
    const parsed = Number.parseInt(value, 10);
    if (Number.isFinite(parsed) && parsed > 0) return parsed;
  }
  return undefined;
}

function convertClaudeToolsToOpenAiChat(rawTools: unknown): unknown {
  if (!Array.isArray(rawTools)) return rawTools;

  return rawTools.map((item) => {
    if (!isNonNullObject(item)) return item;

    const type = asTrimmedString(item.type).toLowerCase();
    const name = asTrimmedString(item.name);
    if (
      type === 'web_search'
      || type === 'web_search_20250305'
      || type === 'google_search'
      || name === 'web_search'
      || name === 'google_search'
    ) {
      return {
        ...item,
        type: 'web_search',
        name: 'web_search',
      };
    }

    if (type === 'function' || type === 'custom' || type === 'image_generation') {
      return item;
    }

    if (!name) return item;

    return {
      type: 'function',
      function: {
        name,
        ...(asTrimmedString(item.description)
          ? { description: asTrimmedString(item.description) }
          : {}),
        parameters: isNonNullObject(item.input_schema)
          ? item.input_schema
          : (isNonNullObject(item.parameters) ? item.parameters : { type: 'object' }),
      },
    };
  });
}

function convertClaudeToolChoiceToOpenAiChat(rawToolChoice: unknown): unknown {
  if (rawToolChoice === undefined) return undefined;
  if (typeof rawToolChoice === 'string') {
    const normalized = rawToolChoice.trim().toLowerCase();
    if (normalized === 'any') return 'required';
    return normalized || rawToolChoice;
  }
  if (!isNonNullObject(rawToolChoice)) return rawToolChoice;

  const type = asTrimmedString(rawToolChoice.type).toLowerCase();
  if (type === 'auto' || type === 'none') return type;
  if (type === 'any' || type === 'required') return 'required';
  if (type === 'function' && isNonNullObject(rawToolChoice.function)) {
    const name = asTrimmedString(rawToolChoice.function.name);
    return name
      ? {
        type: 'function',
        function: { name },
      }
      : 'required';
  }
  if (type !== 'tool') return rawToolChoice;

  const name = asTrimmedString(
    rawToolChoice.name
    ?? (isNonNullObject(rawToolChoice.tool) ? rawToolChoice.tool.name : undefined),
  );
  return name
    ? {
      type: 'function',
      function: { name },
    }
    : 'required';
}

function extractClaudeReasoningRequest(
  body: Record<string, unknown>,
): { reasoningEffort?: string; reasoningBudget?: number } {
  const thinking = isNonNullObject(body.thinking) ? body.thinking : null;
  const outputConfig = isNonNullObject(body.output_config) ? body.output_config : null;
  const reasoningEffort = asTrimmedString(outputConfig?.effort).toLowerCase();
  const reasoningBudget = pickPositiveInteger(
    thinking?.budget_tokens
    ?? thinking?.budgetTokens,
  );

  return {
    ...(reasoningEffort ? { reasoningEffort } : {}),
    ...(reasoningBudget !== undefined ? { reasoningBudget } : {}),
  };
}

export function convertClaudeRequestToOpenAiBody(body: Record<string, unknown>): {
  model: string;
  stream: boolean;
  messages: Array<Record<string, unknown>>;
  payload: Record<string, unknown>;
} {
  const model = typeof body.model === 'string' ? body.model.trim() : '';
  const stream = body.stream === true;

  const messages: Array<Record<string, unknown>> = [];

  const convertToolResultContent = (content: unknown): string | Array<Record<string, unknown>> | null => {
    const blocks: Array<Record<string, unknown>> = [];

    const appendContentBlock = (item: unknown) => {
      if (isNonNullObject(item)) {
        const block = toOpenAiContentBlockFromClaudeBlock(item);
        if (block) {
          blocks.push(block);
          return;
        }
      }
      const text = parseClaudeMessageContent(item);
      if (text) {
        blocks.push({ type: 'text', text });
      }
    };

    const valueToProcess = (isNonNullObject(content) && Array.isArray(content.content))
      ? (content.content as unknown[])
      : content;

    if (Array.isArray(valueToProcess)) {
      for (const item of valueToProcess) {
        appendContentBlock(item);
      }
    } else {
      appendContentBlock(valueToProcess);
    }

    return collapseOpenAiContentBlocks(blocks);
  };

  const appendMessage = (role: string, content: unknown) => {
    const text = parseClaudeMessageContent(content);
    if (!text) return;
    messages.push({ role, content: text });
  };

  const appendToolResultMessage = (block: Record<string, unknown>) => {
    const toolCallId = asTrimmedString(block.tool_use_id);
    if (!toolCallId) return;

    const resultContent = convertToolResultContent(block.content);
    if (!resultContent && block.is_error !== true) return;

    messages.push({
      role: 'tool',
      tool_call_id: toolCallId,
      content: toChatToolResult({
        type: 'tool_result', toolCallId, resultContent: resultContent ?? [], isError: block.is_error === true,
      }),
    });
  };

  const system = body.system;
  if (typeof system === 'string') {
    appendMessage('system', system);
  } else if (Array.isArray(system)) {
    const merged = system.map((item) => parseClaudeMessageContent(item)).filter((item) => item.length > 0).join('\n\n');
    if (merged) appendMessage('system', merged);
  }

  const rawMessages = Array.isArray(body.messages) ? body.messages : [];
  for (const message of rawMessages) {
    if (!isNonNullObject(message)) continue;
    const role = typeof message.role === 'string' ? message.role : 'user';
    const mappedRole = role === 'assistant' || role === 'system' ? role : 'user';
    const content = message.content;

    if (!Array.isArray(content)) {
      appendMessage(mappedRole, content);
      continue;
    }

    // Claude tool blocks need explicit OpenAI mapping:
    // - assistant.tool_use  -> assistant.tool_calls
    // - user.tool_result    -> tool messages with tool_call_id
    const contentBlocks: Array<Record<string, unknown>> = [];
    const toolCalls: Array<Record<string, unknown>> = [];
    const reasoningParts: string[] = [];

    for (const block of content) {
      if (!isNonNullObject(block)) continue;
      const blockType = typeof block.type === 'string' ? block.type : '';

      if (blockType === 'tool_result') {
        appendToolResultMessage(block);
        continue;
      }

      if (mappedRole === 'assistant' && blockType === 'tool_use') {
        const id = typeof block.id === 'string' && block.id.trim().length > 0
          ? block.id.trim()
          : `call_${toolCalls.length}`;
        const name = typeof block.name === 'string' ? block.name.trim() : '';
        const rawInput = block.input;
        const args = (
          typeof rawInput === 'string'
            ? rawInput
            : stringifyToolArguments(rawInput) || '{}'
        );

        const fn: Record<string, unknown> = { arguments: args };
        if (name) fn.name = name;

        toolCalls.push({
          id,
          type: 'function',
          function: fn,
        });
        continue;
      }

      const extracted = extractTextAndReasoning(block);
      if (mappedRole === 'assistant' && extracted.reasoning) {
        reasoningParts.push(extracted.reasoning);
      }

      const contentBlock = toOpenAiContentBlockFromClaudeBlock(block);
      if (contentBlock) {
        contentBlocks.push(contentBlock);
        continue;
      }

      const text = extracted.content || parseClaudeMessageContent(block);
      if (text) {
        contentBlocks.push({
          type: 'text',
          text,
        });
      }
    }

    const merged = collapseOpenAiContentBlocks(contentBlocks);
    if (toolCalls.length > 0) {
      const assistantMessage: Record<string, unknown> = {
        role: 'assistant',
        tool_calls: toolCalls,
      };
      assistantMessage.content = merged || '';
      const reasoningContent = joinNonEmpty(reasoningParts);
      if (reasoningContent) assistantMessage.reasoning_content = reasoningContent;
      messages.push(assistantMessage);
    } else if (merged !== null || (mappedRole === 'assistant' && reasoningParts.length > 0)) {
      const nextMessage: Record<string, unknown> = {
        role: mappedRole,
        content: merged ?? '',
      };
      if (mappedRole === 'assistant') {
        const reasoningContent = joinNonEmpty(reasoningParts);
        if (reasoningContent) nextMessage.reasoning_content = reasoningContent;
      }
      messages.push({
        ...nextMessage,
      });
    }
  }

  const payload: Record<string, unknown> = {
    model,
    stream,
    messages,
  };

  const temperature = asFiniteNumber(body.temperature);
  if (temperature !== undefined) payload.temperature = temperature;

  const topP = asFiniteNumber(body.top_p);
  if (topP !== undefined) payload.top_p = topP;

  if (isNonNullObject(body.metadata)) payload.metadata = body.metadata;

  const maxTokens = asFiniteNumber(body.max_tokens);
  if (maxTokens !== undefined) {
    payload.max_tokens = maxTokens;
  } else {
    payload.max_tokens = 4096;
  }

  if (Array.isArray(body.stop_sequences) && body.stop_sequences.length > 0) {
    payload.stop = body.stop_sequences;
  }

  const reasoningRequest = extractClaudeReasoningRequest(body);
  if (reasoningRequest.reasoningEffort) payload.reasoning_effort = reasoningRequest.reasoningEffort;
  if (reasoningRequest.reasoningBudget !== undefined) payload.reasoning_budget = reasoningRequest.reasoningBudget;

  if (body.tools !== undefined) payload.tools = convertClaudeToolsToOpenAiChat(body.tools);
  if (body.tool_choice !== undefined) payload.tool_choice = convertClaudeToolChoiceToOpenAiChat(body.tool_choice);

  const promptCacheKey = asTrimmedString(body.prompt_cache_key);
  if (promptCacheKey) payload.prompt_cache_key = promptCacheKey;

  const previousResponseId = asTrimmedString(body.previous_response_id);
  if (previousResponseId) payload.previous_response_id = previousResponseId;

  return { model, stream, messages, payload };
}

export function parseDownstreamChatRequest(
  body: unknown,
  format: DownstreamFormat,
): ProtocolParseResult<ParsedDownstreamChatRequest> {
  const raw = isNonNullObject(body) ? body : {};

  if (format === 'claude') {
    const converted = convertClaudeRequestToOpenAiBody(raw);
    if (!converted.model) {
      return {
        error: {
          statusCode: 400,
          payload: { error: { message: 'model is required', type: 'invalid_request_error' } },
        },
      };
    }

    if (converted.messages.length <= 0) {
      return {
        error: {
          statusCode: 400,
          payload: { error: { message: 'messages is required', type: 'invalid_request_error' } },
        },
      };
    }

    return {
      value: {
        requestedModel: converted.model,
        isStream: converted.stream,
        upstreamBody: converted.payload,
        claudeOriginalBody: raw,
      },
    };
  }

  const model = typeof raw.model === 'string' ? raw.model.trim() : '';
  if (!model) {
    return {
      error: {
        statusCode: 400,
        payload: { error: { message: 'model is required', type: 'invalid_request_error' } },
      },
    };
  }

  const hasMessages = Array.isArray(raw.messages) && raw.messages.length > 0;
  if (!hasMessages) {
    const hint = raw.input !== undefined
      ? 'messages is required for /v1/chat/completions. For Responses payload, use /v1/responses.'
      : 'messages is required';
    return {
      error: {
        statusCode: 400,
        payload: { error: { message: hint, type: 'invalid_request_error' } },
      },
    };
  }

  return {
    value: {
      requestedModel: model,
      isStream: raw.stream === true,
      upstreamBody: raw,
    },
  };
}

export function hasBlockingFeedback(feedback: unknown): boolean {
  if (!isRecord(feedback)) return false;
  if (isNonEmptyString(feedback.blockReason) || isNonEmptyString(feedback.blockReasonMessage)) return true;
  return Array.isArray(feedback.safetyRatings)
    && feedback.safetyRatings.some((rating) => isRecord(rating) && rating.blocked === true);
}

export function normalizeGeminiCandidate(
  payload: Record<string, unknown>,
  fallbackModel: string,
  mode: 'chunk' | 'final',
): NormalizedFinalResponse {
  const candidate = Array.isArray(payload.candidates) ? payload.candidates[0] : undefined;
  const parts = candidate?.content?.parts ?? candidate?.content;
  // 原生帧共用跨帧的解析状态，单帧不能提前吃掉开始标签。
  const parsed = normalizeContentParts(parts, 'gemini', mode);
  return {
    id: isNonEmptyString(payload.responseId) ? payload.responseId : `chatcmpl-meta-${Date.now()}`,
    model: isNonEmptyString(payload.modelVersion) ? payload.modelVersion : fallbackModel,
    created: Math.floor(Date.now() / 1000),
    ...parsed,
    finishReason: parsed.toolCalls.length > 0
      ? 'tool_calls'
      : !candidate && hasBlockingFeedback(payload.promptFeedback) ? 'content_filter'
        : (normalizeStopReason(candidate?.finishReason || payload.finishReason) || 'stop'),
  };
}

export function normalizeUpstreamFinalResponse(
  payload: unknown,
  fallbackModel: string,
  fallbackText = '',
): NormalizedFinalResponse {
  const now = Math.floor(Date.now() / 1000);
  const fallbackId = `chatcmpl-meta-${Date.now()}`;

  if (isNonNullObject(payload)) {
    const terminalResponsesPayload = unwrapTerminalResponsesEnvelope(payload);
    if (terminalResponsesPayload) {
      return normalizeUpstreamFinalResponse({ object: 'response', ...terminalResponsesPayload }, fallbackModel);
    }
  }

  if (isNonNullObject(payload) && Array.isArray(payload.choices)) {
    const choice = payload.choices[0] ?? {};
    const parsed = extractChatChoiceText(choice);
    const fallback = extractChatChoiceText(payload);
    const content = parsed.content || fallback.content;
    const reasoning = parsed.reasoning || fallback.reasoning;
    const toolCalls = collectToolCallsFromOpenAiChoice(choice);
    return {
      id: isNonEmptyString(payload.id) ? payload.id : fallbackId,
      model: isNonEmptyString(payload.model) ? payload.model : fallbackModel,
      created: ensureIntegerTimestamp(payload.created, now),
      content,
      ...(typeof choice.message?.refusal === 'string' && choice.message.refusal && { refusal: choice.message.refusal }),
      reasoningContent: reasoning,
      finishReason: toolCalls.length > 0
        ? 'tool_calls'
        : (normalizeStopReason(choice?.finish_reason ?? payload.stop_reason) || 'stop'),
      toolCalls,
    };
  }

  if (isNonNullObject(payload) && typeof payload.type === 'string' && payload.type === 'message') {
    const parsed = normalizeContentParts(payload.content, 'messages', 'final');
    return {
      id: isNonEmptyString(payload.id) ? payload.id : fallbackId,
      model: isNonEmptyString(payload.model) ? payload.model : fallbackModel,
      created: now,
      ...parsed,
      finishReason: parsed.toolCalls.length > 0 ? 'tool_calls' : (normalizeStopReason(payload.stop_reason) || 'stop'),
    };
  }

  if (isNonNullObject(payload) && (payload.object === 'response' || Array.isArray(payload.output)
    || (payload.status === 'incomplete' && isRecord(payload.incomplete_details)))) {
    const toolCalls = collectResponsesToolCalls(payload)
      .map(({ id, name, item }) => ({ id, name, arguments: responsesToolArguments(item) }));
    const responsesReasoning = parseResponsesReasoning(payload);
    const blocks = responsesContentBlocks(payload.output);
    const refusal = refusalText(blocks);
    const textParts = responsesOutputTextParts(payload);
    const rawText = flatResponseText(payload) || textParts.join('\n\n');
    const parsed = extractInlineThinkTags(rawText);
    // Chat 的消息分隔符不属于原始块。扁平正文与块不一致或剥离过思考标签时，以解析后的正文为准。
    const textAfterFirst = toolCalls.length > 0 && blocks.some((block, i) => i > 0 && block.type === 'text');
    const ordered = (refusal || textAfterFirst) && parsed.content === rawText
      && matchesResponseText(blockText(blocks), rawText, textParts);
    return {
      id: isNonEmptyString(payload.id) ? payload.id : fallbackId,
      model: isNonEmptyString(payload.model) ? payload.model : fallbackModel,
      created: ensureIntegerTimestamp(payload.created_at ?? payload.created, now),
      content: parsed.content,
      ...(refusal && { refusal }),
      ...(ordered && { contentBlocks: blocks }),
      reasoningContent: responsesReasoning.reasoningContent || parsed.reasoning,
      ...(responsesReasoning.reasoningSignature ? { reasoningSignature: responsesReasoning.reasoningSignature } : {}),
      finishReason: responsesStatusToChatFinishReason(
        payload.status ?? payload.finish_reason,
        payload.incomplete_details,
        toolCalls.length > 0,
      ),
      toolCalls,
    };
  }

  if (isNonNullObject(payload) && (Array.isArray(payload.candidates) || isRecord(payload.promptFeedback))) {
    return normalizeGeminiCandidate(payload, fallbackModel, 'final');
  }

  if (typeof payload === 'string' && payload.trim()) {
    return {
      id: fallbackId,
      model: fallbackModel,
      created: now,
      content: payload,
      reasoningContent: '',
      finishReason: 'stop',
      toolCalls: [],
    };
  }

  return {
    id: fallbackId,
    model: fallbackModel,
    created: now,
    content: isNonNullObject(payload) ? '' : fallbackText,
    reasoningContent: '',
    finishReason: 'stop',
    toolCalls: [],
  };
}

export function updateChatStreamIdentity(payload: Record<string, unknown>, context: StreamTransformContext) {
  if (isNonEmptyString(payload.id)) context.id = payload.id;
  if (isNonEmptyString(payload.model)) context.model = payload.model;
  context.created = ensureIntegerTimestamp(payload.created, context.created);
}

export function normalizeChatStreamChoice(
  choice: unknown,
  context: StreamTransformContext,
  chatFormat: MessageTextFormat,
): NormalizedStreamEvent {
  if (isNonNullObject(choice)) {
    const delta = isNonNullObject(choice.delta) ? choice.delta : {};
    const nativeChat = chatFormat === 'openai-chat';
    const parsed = extractChatChoiceText(choice, chatFormat, context.thinkTagParser);
    const reasoningSignature = isNonEmptyString(delta.reasoning_signature) ? delta.reasoning_signature : undefined;
    const rawToolCalls: unknown[] = Array.isArray(delta.tool_calls) ? delta.tool_calls : [];
    const toolCallDeltas = rawToolCalls
      .map((item, itemIndex) => {
        if (!isNonNullObject(item)) return null;
        const functionPart = isNonNullObject(item.function) ? item.function : {};
        const index = (
          typeof item.index === 'number' && Number.isFinite(item.index)
            ? Math.max(0, Math.trunc(item.index))
            : itemIndex
        );
        const id = typeof item.id === 'string' && item.id.trim().length > 0
          ? item.id
          : undefined;
        const name = typeof functionPart.name === 'string' && functionPart.name.trim().length > 0
          ? functionPart.name
          : undefined;
        const argumentsDelta = stringifyToolInput(functionPart.arguments);

        if (!id && !name && argumentsDelta === undefined) return null;
        return {
          index,
          id,
          name,
          argumentsDelta,
          ...(nativeChat ? { source: item } : {}),
        };
      })
      .filter((item): item is NonNullable<typeof item> => !!item);

    const refusalDelta = typeof delta.refusal === 'string' ? delta.refusal : '';
    return {
      role: delta.role === 'assistant' ? 'assistant' : undefined,
      contentDelta: parsed.content || undefined,
      reasoningDelta: parsed.reasoning || undefined,
      reasoningSignature,
      ...(refusalDelta && { refusalDelta }),
      ...(!nativeChat && refusalDelta && toolCallDeltas.length > 0 && {
        contentBlocks: orderedContentBlocks({ content: parsed.content, refusal: refusalDelta, toolCalls: toolCallDeltas }),
      }),
      toolCallDeltas: toolCallDeltas.length > 0 ? toolCallDeltas : undefined,
      finishReason: normalizeStopReason(choice.finish_reason),
    };
  }
  return {};
}

export function normalizeUpstreamStreamEvent(
  payload: unknown,
  context: StreamTransformContext,
  fallbackModel: string,
  chatFormat: MessageTextFormat = 'mixed',
): NormalizedStreamEvent {
  const event = parseUpstreamStreamEvent(payload, context, fallbackModel, chatFormat);
  if (event.finishReason || event.done) {
    flushThinkTagDelta(context.thinkTagParser, event);
    const snapshotTools = event.toolCallDeltas?.length ?? 0;
    flushPendingToolArguments(context, event, payload);
    // 未配对参数和声明中的空对象都是前面工具的补充，不能让它们破坏当前快照的块顺序。
    if (event.contentBlocks && event.toolCallDeltas && event.toolCallDeltas.length > snapshotTools) {
      const prior: ContentBlock[] = [];
      for (let index = snapshotTools; index < event.toolCallDeltas.length; index++) prior.push({ type: 'tool', index });
      event.contentBlocks = prior.concat(event.contentBlocks);
    }
  }
  return event;
}

function parseUpstreamStreamEvent(
  payload: unknown,
  context: StreamTransformContext,
  fallbackModel: string,
  chatFormat: MessageTextFormat,
): NormalizedStreamEvent {
  if (!isNonNullObject(payload)) return {};

  if (Array.isArray(payload.choices)) {
    updateChatStreamIdentity(payload, context);
    const choices = payload.choices;
    // 单候选下游持续读取最先出现的 choice，不能把后续其他下标的内容拼进来。
    if (choices.length === 0) return {};
    context.chatChoiceIndex ??= choices[0]?.index ?? 0;
    const choice = choices.find((item, index) => (item?.index ?? index) === context.chatChoiceIndex);
    return normalizeChatStreamChoice(choice, context, chatFormat);
  }

  const type = typeof payload.type === 'string' ? payload.type : '';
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

  if (type === 'response.created' && isNonNullObject(payload.response)) {
    const responsePayload = payload.response;
    if (isNonEmptyString(responsePayload.id)) context.id = responsePayload.id;
    if (isNonEmptyString(responsePayload.model)) context.model = responsePayload.model;
    context.created = ensureIntegerTimestamp(responsePayload.created_at ?? responsePayload.created, context.created);
    return { role: 'assistant' };
  }

  if (type === 'response.failed' || type === 'error') {
    return { finishReason: 'error', done: true };
  }

  if (type === 'response.incomplete') {
    const responsePayload = isNonNullObject(payload.response) ? payload.response : null;
    return {
      ...terminalResponsesContent(context, responsePayload ?? {}),
      finishReason: responsesStatusToChatFinishReason(
        'incomplete',
        responsePayload?.incomplete_details ?? payload.incomplete_details,
        false,
      ),
      done: true,
    };
  }

  if ((type === 'response.output_item.added' || type === 'response.output_item.done') && isNonNullObject(payload.item)) {
    const outputIndex = extractResponsesOutputIndex(payload, -1);
    const item = payload.item;
    if (item.type === 'reasoning') {
      const state = responsesItemState(context, item.id ?? payload.item_id, payload);
      return responsesReasoningItemDelta(item, state, context);
    }
    const toolCallEvent = responsesToolItemEvent(item, outputIndex, context, type === 'response.output_item.done');
    if (toolCallEvent) {
      return toolCallEvent;
    }
    if (item.type === 'message') {
      const state = responsesItemState(context, item.id ?? payload.item_id, payload);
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

  const toolArguments = responsesToolArgumentEvent(type, payload, context);
  if (toolArguments) return toolArguments;

  if (type === 'response.completed' && isNonNullObject(payload.response)) {
    const responsePayload = payload.response;
    if (isNonEmptyString(responsePayload.id)) context.id = responsePayload.id;
    if (isNonEmptyString(responsePayload.model)) context.model = responsePayload.model;
    const { reasoningContent, reasoningSignature: signature } = parseResponsesReasoning(responsePayload, context);
    const { toolCallDeltas, changedTools, hasKnownToolCalls } = responsesToolSnapshot(responsePayload, context);
    const content = terminalResponsesContent(context, responsePayload, changedTools, reasoningContent);
    return {
      ...content,
      ...(content.contentDelta || content.reasoningDelta ? { role: 'assistant' as const } : {}),
      ...(signature ? { reasoningSignature: signature } : {}),
      ...(toolCallDeltas.length > 0 ? { toolCallDeltas } : {}),
      finishReason: hasKnownToolCalls
        ? 'tool_calls'
        : (normalizeStopReason(responsePayload.status) || 'stop'),
      done: true,
    };
  }

  const message = isNonNullObject(payload.message) ? payload.message : null;

  if (message) {
    if (isNonEmptyString(message.id)) context.id = message.id;
    if (isNonEmptyString(message.model)) context.model = message.model;
  }
  if (!context.model) context.model = fallbackModel;

  if (type === 'message_start') {
    return { role: 'assistant' };
  }

  if (type === 'content_block_start') {
    const contentBlock = isNonNullObject(payload.content_block) ? payload.content_block : {};
    if (contentBlock.type === 'tool_use') {
      const id = isNonEmptyString(contentBlock.id) ? contentBlock.id : undefined;
      const name = isNonEmptyString(contentBlock.name) ? contentBlock.name : undefined;
      const index = context.nextMessageToolIndex++;
      const initial = stringifyToolInput(contentBlock.input);
      (context.messageToolInputs ??= new Map()).set(normalizeToolContentIndex(payload.index), { index, initial });
      return { openedToolIndex: index, toolCallDeltas: [{ index, id, name }] };
    }

    const parsed = extractTextAndReasoning(payload.content_block, 'mixed', context.thinkTagParser);
    return {
      contentDelta: parsed.content || undefined,
      reasoningDelta: parsed.reasoning || undefined,
    };
  }

  if (type === 'content_block_delta') {
    const delta = isNonNullObject(payload.delta) ? payload.delta : {};
    const deltaType = typeof delta.type === 'string' ? delta.type : '';

    if (deltaType === 'input_json_delta') {
      const blockIndex = normalizeToolContentIndex(payload.index);
      const tool = context.messageToolInputs?.get(blockIndex);
      if (tool) tool.initial = undefined;
      const partialJson = typeof delta.partial_json === 'string' ? delta.partial_json : undefined;
      return { toolCallDeltas: [{ index: tool?.index ?? blockIndex, argumentsDelta: partialJson }] };
    }

    if (deltaType === 'thinking_delta') {
      return {
        reasoningDelta: typeof delta.thinking === 'string' ? delta.thinking
          : typeof delta.text === 'string' ? delta.text : undefined,
      };
    }

    const parsed = extractTextAndReasoning(delta, 'mixed', context.thinkTagParser);
    return {
      contentDelta: parsed.content || undefined,
      reasoningDelta: parsed.reasoning || undefined,
    };
  }

  if (type === 'content_block_stop') {
    const blockIndex = normalizeToolContentIndex(payload.index);
    const tool = context.messageToolInputs?.get(blockIndex);
    if (!tool) return {};
    context.messageToolInputs?.delete(blockIndex);
    const { index, initial } = tool;
    return initial ? { toolCallDeltas: [{ index, argumentsDelta: initial }] } : {};
  }

  if (type === 'message_delta') {
    const delta = isNonNullObject(payload.delta) ? payload.delta : {};
    return {
      finishReason: normalizeStopReason(delta.stop_reason ?? payload.stop_reason),
    };
  }

  if (type === 'message_stop') {
    // 部分上游省略 content_block_stop。只有实际收到的参数增量组成完整对象，才能随消息结束。
    const open = context.messageToolInputs;
    if (open?.size) {
      for (const [block, { index, initial }] of open) {
        if (initial !== undefined) continue;
        const args = context.readMessageToolArguments?.(index) ?? context.toolCalls[index]?.arguments;
        if (typeof args === 'string' && isRecord(parseJsonSafe(args))) open.delete(block);
      }
    }
    return { done: true };
  }

  if (Array.isArray(payload.candidates)) {
    const candidate = asRecord(payload.candidates[0]);
    const content = candidate?.content;
    const parsed = extractTextAndReasoning(
      asRecord(content)?.parts || content,
      'mixed', context.thinkTagParser,
    );

    if (isNonEmptyString(payload.modelVersion)) {
      context.model = payload.modelVersion;
    } else if (!context.model) {
      context.model = fallbackModel;
    }

    return {
      contentDelta: parsed.content || undefined,
      reasoningDelta: parsed.reasoning || undefined,
      finishReason: normalizeStopReason(candidate?.finishReason || payload.finishReason),
    };
  }

  const fallback = extractTextAndReasoning(payload, 'mixed', context.thinkTagParser);
  return {
    contentDelta: fallback.content || undefined,
    reasoningDelta: fallback.reasoning || undefined,
  };
}

// 各下游只在接受增量时累计一次，归一化完成快照时只读取这里的进度。
export function accumulateToolCallDelta(
  context: StreamTransformContext,
  delta: ToolCallDelta,
): number {
  const index = normalizeToolContentIndex(delta.index);
  const call = context.toolCalls[index] ??= {};
  // 生成的占位 ID 仅用于序列化，给上游后续补充真实 ID 留出空间。
  if (delta.id) call.id = delta.id;
  if (delta.name) call.name = delta.name;
  call.arguments = (call.arguments ?? '') + (delta.argumentsDelta ?? '');
  return index;
}

function buildOpenAiStreamChunk(
  context: StreamTransformContext,
  event: NormalizedStreamEvent,
) {
  const normalizedContentDelta = event.contentDelta || '';
  const normalizedReasoningDelta = event.reasoningDelta || '';
  const delta: Record<string, unknown> = {};
  const isInitialAssistantRoleOnlyEvent = (
    !context.roleSent
    && event.role === 'assistant'
    && !normalizedContentDelta
    && !normalizedReasoningDelta && !event.refusalDelta
  );

  if (!context.roleSent && (event.role === 'assistant' || normalizedContentDelta || normalizedReasoningDelta || event.refusalDelta)) {
    delta.role = 'assistant';
    context.roleSent = true;
  } else if (event.role === 'assistant') {
    delta.role = 'assistant';
    context.roleSent = true;
  }

  if (event.refusalDelta) delta.refusal = event.refusalDelta;
  if (normalizedContentDelta) {
    delta.content = normalizedContentDelta;
  }

  if (normalizedReasoningDelta) {
    delta.reasoning_content = normalizedReasoningDelta;
  }

  if (event.toolCallDeltas?.length) {
    const toolCalls = event.toolCallDeltas.map((toolDelta) => {
      const index = accumulateToolCallDelta(context, toolDelta);
      const fn: Record<string, unknown> = {};
      if (toolDelta.name) fn.name = toolDelta.name;
      if (toolDelta.argumentsDelta !== undefined) fn.arguments = toolDelta.argumentsDelta;
      const serializedToolCall: Record<string, unknown> = {
        index,
      };
      if (toolDelta.id) serializedToolCall.id = toolDelta.id;
      if (toolDelta.id || toolDelta.name) serializedToolCall.type = 'function';
      if (Object.keys(fn).length > 0) serializedToolCall.function = fn;
      return mergeOpenAiToolCall(toolDelta.source, serializedToolCall);
    });

    if (toolCalls.length > 0) {
      delta.tool_calls = toolCalls;
    }
  }

  // Some OpenAI-compatible clients (e.g. OpenWebUI) expect starter chunk to include empty content.
  if (isInitialAssistantRoleOnlyEvent) {
    delta.content = '';
  }

  const finishReason = event.finishReason || null;
  const hasDelta = Object.keys(delta).length > 0;
  if (!hasDelta && !finishReason) return null;

  return {
    id: context.id,
    object: 'chat.completion.chunk',
    created: context.created,
    model: context.model,
    choices: [{
      index: 0,
      delta,
      finish_reason: finishReason,
    }],
  };
}

export { buildOpenAiStreamChunk };

// 工具下标可能缺省或重复，扩展只能来自归一化时保留的同一项。
export function mergeOpenAiToolCall(source: Record<string, unknown> | undefined, call: Record<string, unknown>) {
  if (!source) return call;
  return {
    ...source,
    ...call,
    ...(isNonNullObject(source.function) && isNonNullObject(call.function)
      ? { function: { ...source.function, ...call.function } }
      : {}),
  };
}

function ensureClaudeTextBlockStart(
  claudeContext: ClaudeDownstreamContext,
): string[] {
  if (claudeContext.contentBlockStarted && claudeContext.textBlockIndex !== null) return [];
  const contentIndex = claudeContext.nextContentBlockIndex;
  claudeContext.nextContentBlockIndex += 1;
  claudeContext.contentBlockStarted = true;
  claudeContext.textBlockIndex = contentIndex;

  return [serializeSse('content_block_start', {
    type: 'content_block_start',
    index: contentIndex,
    content_block: {
      type: 'text',
      text: '',
    },
  })];
}

function closeClaudeTextBlock(
  claudeContext: ClaudeDownstreamContext,
): string[] {
  if (!claudeContext.contentBlockStarted || claudeContext.textBlockIndex === null) return [];

  const contentIndex = claudeContext.textBlockIndex;
  claudeContext.contentBlockStarted = false;
  claudeContext.textBlockIndex = null;
  return [serializeSse('content_block_stop', {
    type: 'content_block_stop',
    index: contentIndex,
  })];
}

function normalizeToolContentIndex(raw: unknown): number {
  if (typeof raw === 'number' && Number.isFinite(raw)) {
    return Math.max(0, Math.trunc(raw));
  }
  return 0;
}

function ensureClaudeToolBlockStart(
  claudeContext: ClaudeDownstreamContext,
  toolDelta: ToolCallDelta,
): { events: string[]; contentIndex: number } {
  const toolSlot = normalizeToolContentIndex(toolDelta.index);
  let state = claudeContext.toolBlocks[toolSlot];
  if (!state) {
    const fallbackId = `toolu_meta_${toolSlot}`;
    const fallbackName = `tool_${toolSlot}`;
    state = {
      contentIndex: claudeContext.nextContentBlockIndex,
      id: toolDelta.id || fallbackId,
      name: toolDelta.name || fallbackName,
      open: false,
    };
    claudeContext.nextContentBlockIndex += 1;
    claudeContext.toolBlocks[toolSlot] = state;
  } else {
    if (toolDelta.id) state.id = toolDelta.id;
    if (toolDelta.name) state.name = toolDelta.name;
  }

  const events: string[] = [];
  if (!state.open) {
    state.open = true;
    events.push(serializeSse('content_block_start', {
      type: 'content_block_start',
      index: state.contentIndex,
      content_block: {
        type: 'tool_use',
        id: state.id,
        name: state.name,
        input: {},
      },
    }));
  }

  return {
    events,
    contentIndex: state.contentIndex,
  };
}

function closeClaudeToolBlocks(
  claudeContext: ClaudeDownstreamContext,
): string[] {
  const openBlocks = Object.values(claudeContext.toolBlocks)
    .filter((item) => item.open)
    .sort((a, b) => a.contentIndex - b.contentIndex);
  if (openBlocks.length <= 0) return [];

  const events: string[] = [];
  for (const block of openBlocks) {
    block.open = false;
    events.push(serializeSse('content_block_stop', {
      type: 'content_block_stop',
      index: block.contentIndex,
    }));
  }
  return events;
}

function buildClaudeDoneEvents(
  context: StreamTransformContext,
  claudeContext: ClaudeDownstreamContext,
  finishReason?: string | null,
): string[] {
  if (claudeContext.doneSent) return [];

  const events: string[] = [];
  events.push(...ensureClaudeStartEvents(context, claudeContext));

  events.push(...closeClaudeTextBlock(claudeContext));
  events.push(...closeClaudeToolBlocks(claudeContext));

  events.push(serializeSse('message_delta', {
    type: 'message_delta',
    delta: {
      stop_reason: toClaudeStopReason(finishReason),
      stop_sequence: null,
    },
    usage: {
      output_tokens: 0,
    },
  }));
  events.push(serializeSse('message_stop', { type: 'message_stop' }));

  claudeContext.doneSent = true;
  return events;
}

export function serializeNormalizedStreamEvent(
  downstreamFormat: DownstreamFormat,
  event: NormalizedStreamEvent,
  context: StreamTransformContext,
  claudeContext: ClaudeDownstreamContext,
): string[] {
  if (downstreamFormat === 'openai') {
    const chunk = buildOpenAiStreamChunk(context, event);
    return chunk ? [serializeSse('', chunk)] : [];
  }

  const events: string[] = [];
  if (event.role === 'assistant' || event.contentDelta || event.reasoningDelta) {
    events.push(...ensureClaudeStartEvents(context, claudeContext));
  }

  const mergedText = joinNonEmpty([
    event.reasoningDelta || '',
    event.contentDelta || '',
  ]);

  if (event.toolCallDeltas?.length) {
    events.push(...closeClaudeTextBlock(claudeContext));
    for (const toolDelta of event.toolCallDeltas) {
      const toolBlock = ensureClaudeToolBlockStart(claudeContext, toolDelta);
      events.push(...toolBlock.events);

      if (toolDelta.argumentsDelta !== undefined && toolDelta.argumentsDelta.length > 0) {
        events.push(serializeSse('content_block_delta', {
          type: 'content_block_delta',
          index: toolBlock.contentIndex,
          delta: {
            type: 'input_json_delta',
            partial_json: toolDelta.argumentsDelta,
          },
        }));
      }
    }
  }

  if (mergedText) {
    events.push(...closeClaudeToolBlocks(claudeContext));
    events.push(...ensureClaudeTextBlockStart(claudeContext));
    assert(claudeContext.textBlockIndex !== null);
    events.push(serializeSse('content_block_delta', {
      type: 'content_block_delta',
      index: claudeContext.textBlockIndex,
      delta: {
        type: 'text_delta',
        text: mergedText,
      },
    }));
  }

  if (event.done || event.finishReason) {
    events.push(...buildClaudeDoneEvents(context, claudeContext, event.finishReason));
  }

  return events;
}

export function serializeStreamDone(
  downstreamFormat: DownstreamFormat,
  context: StreamTransformContext,
  claudeContext: ClaudeDownstreamContext,
): string[] {
  if (context.doneSent) return [];
  context.doneSent = true;

  if (downstreamFormat === 'openai') {
    return [serializeSse('', '[DONE]')];
  }

  return buildClaudeDoneEvents(context, claudeContext, 'stop');
}

function toOpenAiToolCalls(
  toolCalls: Array<{ id: string; name: string; arguments: string }>,
): Array<Record<string, unknown>> {
  return toolCalls.map((toolCall, index) => ({
    index,
    id: toolCall.id || `call_${index}`,
    type: 'function',
    function: {
      name: toolCall.name,
      arguments: toolCall.arguments,
    },
  }));
}

export function toClaudeTextAndToolBlocks(normalized: NormalizedFinalResponse): Record<string, unknown>[] {
  return orderedContentBlocks(normalized).map((block) => {
    if (block.type !== 'tool') return { type: 'text', text: block.text };
    const { index } = block;
    const tool = normalized.toolCalls[index];
    return {
      type: 'tool_use',
      id: tool.id || `toolu_${index}`,
      name: tool.name || `tool_${index}`,
      input: parseJsonOrValue(tool.arguments),
    };
  });
}

export function serializeFinalResponse(
  downstreamFormat: DownstreamFormat,
  normalized: NormalizedFinalResponse,
  usage: { promptTokens: number; completionTokens: number; totalTokens: number },
): Record<string, unknown> {
  const { toolCalls } = normalized;
  const rawReasoningSignature = normalized.reasoningSignature?.trim() ?? '';
  const taggedReasoningSignature = rawReasoningSignature.startsWith('metapi:');
  const claudeReasoningSignature = decodeAnthropicReasoningSignature(rawReasoningSignature)
    ?? (rawReasoningSignature && !taggedReasoningSignature ? rawReasoningSignature : null);

  if (downstreamFormat === 'claude') {
    const contentBlocks: Array<Record<string, unknown>> = [];
    if (normalized.reasoningContent) {
      const thinkingBlock: Record<string, unknown> = {
        type: 'thinking',
        thinking: normalized.reasoningContent,
      };
      if (claudeReasoningSignature) {
        thinkingBlock.signature = claudeReasoningSignature;
      }
      contentBlocks.push(thinkingBlock);
    }
    if (normalized.redactedReasoningContent) {
      contentBlocks.push({
        type: 'redacted_thinking',
        data: normalized.redactedReasoningContent,
      });
    }
    contentBlocks.push(...toClaudeTextAndToolBlocks(normalized));

    const content = contentBlocks.length > 0
      ? contentBlocks
      : [{ type: 'text', text: '' }];

    return {
      id: buildClaudeMessageId(normalized.id),
      type: 'message',
      role: 'assistant',
      model: normalized.model,
      content,
      stop_reason: toClaudeStopReason(normalized.finishReason),
      stop_sequence: null,
      usage: {
        input_tokens: usage.promptTokens,
        output_tokens: usage.completionTokens,
      },
    };
  }

  const message: Record<string, unknown> = {
    role: 'assistant',
    content: normalized.content,
  };
  if (normalized.refusal) message.refusal = normalized.refusal;
  if (normalized.reasoningContent) {
    message.reasoning_content = normalized.reasoningContent;
  }
  if (rawReasoningSignature) {
    message.reasoning_signature = rawReasoningSignature;
  }
  if (toolCalls.length > 0) {
    message.tool_calls = toOpenAiToolCalls(toolCalls);
  }

  const finishReason = (
    toolCalls.length > 0
      ? 'tool_calls'
      : (normalizeStopReason(normalized.finishReason) || 'stop')
  );

  return {
    id: normalized.id,
    object: 'chat.completion',
    created: normalized.created,
    model: normalized.model,
    choices: [{
      index: 0,
      message,
      finish_reason: finishReason,
    }],
    usage: {
      prompt_tokens: usage.promptTokens,
      completion_tokens: usage.completionTokens,
      total_tokens: usage.totalTokens,
    },
  };
}

export function buildSyntheticOpenAiChunks(normalized: NormalizedFinalResponse): Array<Record<string, unknown>> {
  const { toolCalls } = normalized;
  const finishReason = (
    toolCalls.length > 0
      ? 'tool_calls'
      : (normalizeStopReason(normalized.finishReason) || 'stop')
  );

  const base = {
    id: normalized.id, object: 'chat.completion.chunk', created: normalized.created, model: normalized.model,
  };
  const start = {
    role: 'assistant',
    ...(normalized.reasoningContent && { reasoning_content: normalized.reasoningContent }),
    ...(normalized.reasoningSignature?.trim() && { reasoning_signature: normalized.reasoningSignature.trim() }),
  };
  const calls = toOpenAiToolCalls(toolCalls);
  const chunk = (delta: Record<string, unknown>, finish_reason: string | null = null) => ({
    ...base, choices: [{ index: 0, delta, finish_reason }],
  });
  const blocks = normalized.contentBlocks;
  const chunks = normalized.refusal && blocks && blocks.length > 1
    ? blocks.map((part, index) => chunk({
      ...(index === 0 && start),
      ...(part.type === 'tool' ? { tool_calls: [calls[part.index]] }
        : part.type === 'refusal' ? { refusal: part.text } : { content: part.text }),
    }))
    : [chunk({
      ...start, content: normalized.content,
      ...(normalized.refusal && { refusal: normalized.refusal }),
      ...(calls.length > 0 && { tool_calls: calls }),
    })];
  return [...chunks, chunk({}, finishReason)];
}
