import assert from 'node:assert/strict';
import { isDeepStrictEqual } from 'node:util';
import { toChatToolResult } from '../canonical/toolResults.js';
import type { ProtocolParseResult } from '../contracts.js';
import { extractTextAndReasoning, joinNonEmpty, readChatReasoning, readChatStreamContent, readRawMessageText } from './messageText.js';
import {
  asRecord, asTrimmedString, isNonEmptyString, isNonNullObject, isRecord, parseJsonOrValue, parseJsonSafe,
} from '../../shared/values.js';
import { asFiniteNumber } from '../../shared/numbers.js';
import { buildClaudeMessageId, ensureClaudeStartEvents, serializeSse } from './streamEvents.js';
import { responsesToolArguments, stringifyToolArguments, stringifyToolInput } from './toolArguments.js';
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
type PendingToolPosition = { index: number | undefined; firstNewIndex: number };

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

export type StreamTransformContext = {
  id: string;
  model: string;
  created: number;
  roleSent: boolean;
  doneSent: boolean;
  toolCalls: Record<number, { id?: string; name?: string; arguments?: string }>;
  // Messages 的块编号还包含正文和思考，不能直接作为 Chat 的工具下标。
  messageToolInputs?: Map<number, { index: number; initial?: string }>;
  readMessageToolArguments?: (index: number) => unknown;
  nextMessageToolIndex: number;
  responsesToolBindings: Map<number | string, ResponsesToolBinding>;
  responsesToolsWithId: { itemId: number; callId: number; outputIndex: number };
  onlyResponsesTool?: ResponsesToolBinding;
  anonymousToolSnapshots?: Map<number, AnonymousToolSnapshot>;
  pendingToolArguments?: PendingToolArguments;
  // 自定义工具的完成帧可能没有新参数，仍须通知需要等待完整原文的下游。
  responsesCustomTools?: Record<number, 'open' | 'done'>;
  nextResponsesToolCallIndex: number;
  pendingEmptyArguments?: Set<number>;
  // 尚未同时取得 ID 和下标时，保留正文分片的先后顺序，确认别名后即可释放。
  responsesText: Map<string | number, ResponsesTextPart>;
  nextResponsesTextSeq: number;
  unboundTextIndices?: Set<number>;
  pendingTextSnapshots?: Map<number, string>;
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
  contentDelta?: string;
  refusalDelta?: string;
  contentBlocks?: ContentBlock[];
  reasoningDelta?: string;
  reasoningSignature?: string;
  redactedReasoningContent?: string;
  toolCallDeltas?: Array<{
    index: number;
    source?: Record<string, unknown>;
    id?: string;
    name?: string;
    argumentsDelta?: string;
  }>;
  finishReason?: string | null;
  done?: boolean;
};

type ContentBlock = { type: 'text' | 'refusal'; text: string; thought?: true } | { type: 'tool'; index: number };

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
    toolCalls: {},
    nextMessageToolIndex: 0,
    responsesToolBindings: new Map(),
    responsesToolsWithId: { itemId: 0, callId: 0, outputIndex: 0 },
    nextResponsesToolCallIndex: 0,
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

function parseResponsesOutputText(payload: Record<string, unknown>): string {
  const direct = typeof payload.output_text === 'string' ? payload.output_text : '';
  if (direct) return direct;

  const output = Array.isArray(payload.output) ? payload.output : [];
  const parts: string[] = [];
  for (const item of output) {
    if (!isNonNullObject(item)) continue;
    const text = readRawMessageText(item.content ?? item).content;
    if (text) parts.push(text);
  }

  return parts.join('\n\n');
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
export function orderedStreamEvents(event: NormalizedStreamEvent): NormalizedStreamEvent[] {
  if (!event.contentBlocks || event.contentBlocks.length < 2) return [event];
  const { contentBlocks, contentDelta, refusalDelta, toolCallDeltas = [], finishReason, done, ...start } = event;
  if (contentBlocks.filter((part) => part.type === 'tool').length !== toolCallDeltas.length) return [event];
  return contentBlocks.map((part, index) => ({
    ...(index === 0 && start),
    ...(part.type === 'tool' ? { toolCallDeltas: [toolCallDeltas[part.index]] }
      : part.type === 'refusal' ? { refusalDelta: part.text } : { contentDelta: part.text }),
    ...(index === contentBlocks.length - 1 && { finishReason, done }),
  }));
}

export function allocateOutputId(used: Set<string>, fallback: string): string {
  let id = fallback;
  for (let suffix = 1; used.has(id); suffix++) id = `${fallback}_${suffix}`;
  used.add(id);
  return id;
}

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

type IndexedResponsesToolCall = {
  id: string;
  anonymous: boolean;
  name: string;
  outputIndex: number;
  item: Record<string, unknown>;
};

function collectIndexedToolCallsFromResponsesPayload(
  payload: Record<string, unknown>, known?: StreamTransformContext['toolCalls'],
): IndexedResponsesToolCall[] {
  const output = Array.isArray(payload.output) ? payload.output : [];
  const toolCalls: IndexedResponsesToolCall[] = [];

  for (let index = 0; index < output.length; index += 1) {
    const item = output[index];
    if (!isNonNullObject(item)) continue;
    if (item.type !== 'function_call' && item.type !== 'custom_tool_call') continue;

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

export function isEmptyArgumentsObject(value: unknown): boolean {
  if (isRecord(value)) return !Object.keys(value).length;
  return typeof value === 'string' && /^\{\s*\}$/.test(value.trim());
}

function isEmptyFunctionArguments(value: unknown): boolean {
  return (typeof value === 'string' && !value.trim()) || isEmptyArgumentsObject(value);
}

// 仅有空白时仍需要完成快照中的 {}。实际收到的参数则不能被空快照清掉。
export function shouldKeepFunctionArguments(current: unknown, snapshot: unknown): boolean {
  return (snapshot == null || isEmptyFunctionArguments(snapshot)) && (isNonEmptyString(current) || isRecord(current));
}

// 只有完整前缀或等价的 JSON 对象能独立证明归属。后缀和占位只用于已有位置的补差。
function matchResponsesSnapshot(
  existingText: string, incomingText: string, compareObjects: boolean, requireEvidence = false,
): string | undefined {
  if (requireEvidence && (!existingText.trim() || !incomingText.trim())) return;
  if (!incomingText) return '';
  if (!existingText) return incomingText;
  if (incomingText.startsWith(existingText)) {
    const suffix = incomingText.slice(existingText.length);
    if (compareObjects && suffix && !suffix.trim() && existingText.trimEnd().endsWith('}')) return '';
    return suffix;
  }
  if (!requireEvidence && existingText.endsWith(incomingText)) return '';

  // 函数参数快照可能重新序列化过。仅在文本匹配失败时比较对象，自定义工具仍按原文处理。
  if (compareObjects) {
    if (!requireEvidence && shouldKeepFunctionArguments(existingText, incomingText)) return '';
    const existing = parseJsonSafe(existingText);
    if (isRecord(existing) && isDeepStrictEqual(existing, parseJsonSafe(incomingText))) return '';
  }
}

function computeNovelResponsesDelta(existingText: string, incomingText: string, compareObjects = false): string {
  const matched = matchResponsesSnapshot(existingText, incomingText, compareObjects);
  if (matched !== undefined) return matched;
  const maxOverlap = Math.min(existingText.length, incomingText.length);
  for (let overlap = maxOverlap; overlap > 0; overlap -= 1) {
    if (existingText.endsWith(incomingText.slice(0, overlap))) {
      return incomingText.slice(overlap);
    }
  }

  return incomingText;
}

function extractResponsesOutputIndex(payload: Record<string, unknown>, fallback = 0): number {
  return (
    typeof payload.output_index === 'number' && Number.isFinite(payload.output_index)
      ? Math.max(0, Math.trunc(payload.output_index))
      : fallback
  );
}

// 拒答、推理和签名快照按输出项定位。下标与 ID 可以分帧到达，相同文本的不同项不能相互去重。
export function responsesItemState(
  context: StreamTransformContext, itemId: unknown, source: Record<string, unknown>, position?: number,
): ResponsesItemState {
  const items = context.responsesItems ??= new Map<string | number, ResponsesItemState>();
  const id = asTrimmedString(itemId);
  const named = items.get(id);
  const index = extractResponsesOutputIndex(source, named?.index ?? position ?? (id ? -1 : 0));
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
  output: unknown, context?: StreamTransformContext, singleItem?: ResponsesItemState,
): ContentBlock[] {
  const blocks: ContentBlock[] = [];
  if (!Array.isArray(output)) return blocks;
  let toolIndex = 0;
  for (const [position, item] of output.entries()) {
    if (!isRecord(item)) continue;
    if (item.type === 'function_call' || item.type === 'custom_tool_call') {
      blocks.push({ type: 'tool', index: toolIndex++ });
    } else if (item.type === 'message' && Array.isArray(item.content)) {
      for (const [index, part] of item.content.entries()) {
        if (!isRecord(part)) continue;
        if (part.type === 'refusal' && typeof part.refusal === 'string') {
          const text = context ? responsesItemTextDelta(
            context, singleItem ?? responsesItemState(context, item.id, item, position), index, part.refusal,
          ) : part.refusal;
          if (text) blocks.push({ type: 'refusal', text });
        } else if (typeof part.text === 'string' && part.text) {
          blocks.push({ type: 'text', text: part.text });
        }
      }
    }
  }
  return blocks;
}

function refusalText(blocks: ContentBlock[]) {
  return blocks.map((block) => block.type === 'refusal' ? block.text : '').join('');
}

function snapshotRefusal(
  context: StreamTransformContext, output: unknown, text: string, singleItem?: ResponsesItemState, changedTools?: Set<number>,
) {
  const blocks = responsesContentBlocks(output, context, singleItem);
  const refusalDelta = refusalText(blocks);
  if (!refusalDelta) return {};
  const fullText = blocks.map((block) => block.type === 'text' ? block.text : '').join('');
  if (!fullText.endsWith(text)) return { refusalDelta };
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
      if (remaining) contentBlocks.push({ type: 'text', text: remaining });
    } else contentBlocks.push(block);
  }
  return { refusalDelta, contentBlocks };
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
  source: 'delta' | 'done' | 'snapshot' = 'snapshot',
): string {
  let id = asTrimmedString(itemId);
  const key = index >= 0 ? index : id || 0;
  const parts = context.responsesText;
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
  return delta;
}

function terminalResponsesTextDelta(response: Record<string, unknown>, context: StreamTransformContext): string {
  const deltas: string[] = [];
  const pending = context.pendingTextSnapshots;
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
      deltas.push(responsesTextDelta(context, text, item.id, index));
    }
  }
  const text = deltas.length ? '' : parseResponsesOutputText(response);
  // 终帧未列出该项，且扁平正文也没有确认快照时，保留这条独立消息。
  for (const [index, snapshot] of pending ?? []) {
    if (!text.startsWith(snapshot)) deltas.push(responsesTextDelta(context, snapshot, undefined, index));
  }
  pending?.clear();
  if (!text) return deltas.join('');
  const parts = [...new Set(context.responsesText.values())];
  if (parts.every((part) => part.index !== undefined)) {
    parts.sort((a, b) => a.index! - b.index!);
  } else if (parts.every((part) => part.fragments)) {
    // 扁平终帧没有标识可供绑定，只在它确认到达顺序时才按该顺序补差。
    const combined = joinResponsesFragments(parts);
    if (text.startsWith(combined)) return deltas.join('') + text.slice(combined.length);
  }
  const messages = parts.map((part) => part.text).filter(Boolean);
  if (messages.length > 1) {
    // 扁平快照可能在消息之间插入换行。只在整段前缀匹配时跳过这些分隔符。
    for (const separator of ['\n\n', '\n']) {
      const prefix = messages.join(separator);
      if (text.startsWith(prefix)) return deltas.join('') + text.slice(prefix.length);
    }
  }
  return deltas.join('') + computeNovelResponsesDelta(messages.join(''), text);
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
  context: StreamTransformContext, tool: ResponsesToolBinding, custom: boolean, name?: string, primaryArguments?: string,
  requireEvidence = false,
) {
  const known = context.toolCalls[tool.index];
  const declared = known?.name ?? context.pendingToolArguments?.byIndex.get(tool.index)?.name;
  if (custom !== !!context.responsesCustomTools?.[tool.index] || (name && declared && name !== declared)) return false;
  const prior = known?.arguments;
  if (!primaryArguments || !prior || (!custom && !prior.trim())) return !requireEvidence;
  return matchResponsesSnapshot(prior, primaryArguments, !custom, requireEvidence) !== undefined;
}

// 仅为新位置的陌生 ID 检查一次。名称和类型用于排除冲突，不能凭它们选定某个调用。
function hasUnpositionedTool(
  context: StreamTransformContext, field: UnpairedToolArguments['field'], custom: boolean, name?: string,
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
  context: StreamTransformContext,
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
  context: StreamTransformContext, parts: ToolArgumentParts | undefined, value?: string | Record<string, unknown>,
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
  bindings: StreamTransformContext['responsesToolBindings'], callId: string, itemId: string, allowAlias: boolean,
) {
  let tool = callId ? bindings.get(`call:${callId}`) : undefined;
  if (itemId) tool ??= bindings.get(`item:${itemId}`);
  // 兼容上游可能交替使用两种 ID 字段，但两个不同的调用 ID 不能互为别名。
  if (allowAlias) tool ??= bindings.get(callId ? `item:${callId}` : `call:${itemId}`);
  return callId && tool?.callId && tool.callId !== callId ? undefined : tool;
}

// 压缩终帧不能按位置抢占同帧已由 ID 认领的调用，即使该调用排在后面。
function reserveNamedTools(context: StreamTransformContext, tools: IndexedResponsesToolCall[]) {
  if (!context.nextResponsesToolCallIndex || tools.length < 2) return;
  const reserved = new Set<ResponsesToolBinding>();
  for (const { item, anonymous } of tools) {
    if (anonymous) continue;
    const tool = findResponsesToolById(context.responsesToolBindings, asTrimmedString(item.call_id), asTrimmedString(item.id), true);
    if (tool) reserved.add(tool);
  }
  return reserved;
}

function resolveResponsesToolCall(
  context: StreamTransformContext,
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
  // 未配对的片段可能属于该工具。后续已知位置的增量和快照都不能抢先交付。
  const maySharePosition = tool.outputIndex === undefined || waiting.byOutput.size < waiting.byKey.size;
  if (waiting.byKey.size && maySharePosition) {
    const declared = toolName ?? context.toolCalls[index]?.name;
    const matches = (field: UnpairedToolArguments['field']) => {
      const names = waiting.names.get(`${custom}:${field}`);
      return names?.size && (!declared || names.has('') || names.has(declared));
    };
    if ((tool.outputIndex === undefined && matches('outputIndex'))
      || (!!tool.itemId !== !!tool.callId && matches(tool.itemId ? 'callId' : 'itemId'))) {
      const deferred: ToolArgumentParts = held ?? { fragments: [] };
      deferred.name ??= toolName;
      for (const part of parts) deferred.fragments = deferred.fragments.concat(part.fragments);
      waiting.byIndex.set(index, deferred);
      return { index, name: toolName, prefix: '', deferred };
    }
  }
  if (!parts.length && !held) return { index, name, prefix: '' };
  waiting.byIndex.delete(index);
  const prefix = inferredPrefix ?? joinToolArguments(context.toolCalls[index]?.arguments ?? '', custom, [...parts, held]);
  if (!waiting.byKey.size && !waiting.byIndex.size) context.pendingToolArguments = undefined;
  return { index, name: toolName, prefix };
}

// 上游可能没有提供配对帧。仅在仍然唯一且无冲突时沿用声明，否则保留独立调用。
function flushUnpairedToolArguments(context: StreamTransformContext, event: NormalizedStreamEvent) {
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

function buildResponsesToolCallDeltaFromItem(
  item: Record<string, unknown>,
  outputIndex: number,
  context: StreamTransformContext,
  done: boolean,
): NormalizedStreamEvent | null {
  const itemType = asTrimmedString(item.type).toLowerCase();
  if (itemType !== 'function_call' && itemType !== 'custom_tool_call') return null;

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
  const toolCallId = isNonEmptyString(item.call_id) ? item.call_id
    : isNonEmptyString(item.id) ? item.id : context.pendingToolArguments?.byOutput.get(outputIndex)?.id;
  const { index: canonicalIndex, prefix, name: toolName, deferred } = resolveResponsesToolCall(context, input);
  if (itemType === 'custom_tool_call') {
    (context.responsesCustomTools ??= {})[canonicalIndex] = done && !deferred ? 'done' : 'open';
  }
  const existingArguments = (context.toolCalls[canonicalIndex]?.arguments ?? '') + prefix;
  const rawArguments = done ? responsesToolArguments(item, existingArguments) : initial;
  if (placeholder && initial.trim() && !existingArguments.trim()) {
    (context.pendingEmptyArguments ??= new Set()).add(canonicalIndex);
  }
  const held = !placeholder && deferToolArguments(context, deferred, snapshot, kind);
  const argumentsDelta = prefix + (placeholder || held ? '' : computeNovelResponsesDelta(
    existingArguments, rawArguments, itemType === 'function_call',
  ));
  if (argumentsDelta.trim()) context.pendingEmptyArguments?.delete(canonicalIndex);
  const knownTool = context.toolCalls[canonicalIndex] || {};
  const shouldBackfillId = !!toolCallId && !knownTool.id;
  const shouldBackfillName = !!toolName && !knownTool.name;

  if (!argumentsDelta && !shouldBackfillId && !shouldBackfillName) {
    return null;
  }

  return {
    toolCallDeltas: [{
      index: canonicalIndex,
      ...(shouldBackfillId && toolCallId ? { id: toolCallId } : {}),
      ...(shouldBackfillName && toolName ? { name: toolName } : {}),
      argumentsDelta: argumentsDelta || undefined,
    }],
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
    const toolCalls = collectIndexedToolCallsFromResponsesPayload(payload)
      .map(({ id, name, item }) => ({ id, name, arguments: responsesToolArguments(item) }));
    const responsesReasoning = parseResponsesReasoning(payload);
    const blocks = responsesContentBlocks(payload.output);
    const refusal = refusalText(blocks);
    const rawText = parseResponsesOutputText(payload);
    const parsed = extractInlineThinkTags(rawText);
    return {
      id: isNonEmptyString(payload.id) ? payload.id : fallbackId,
      model: isNonEmptyString(payload.model) ? payload.model : fallbackModel,
      created: ensureIntegerTimestamp(payload.created_at ?? payload.created, now),
      content: parsed.content,
      ...(refusal && { refusal, ...(!parsed.reasoning && { contentBlocks: blocks }) }),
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
    flushUnpairedToolArguments(context, event);
    // 归位后仍没有实际参数的函数，才需要把声明中的空对象补给下游。
    const pending = context.pendingEmptyArguments;
    if (pending?.size && isNonNullObject(payload) && payload.type === 'response.completed' && isNonNullObject(payload.response)) {
      const status = payload.response.status ?? payload.status;
      if (!payload.error && !payload.response.error && (status === undefined || status === 'completed')) {
        for (const delta of event.toolCallDeltas ?? []) {
          if (delta.argumentsDelta?.trim()) pending.delete(delta.index);
        }
        for (const index of pending) {
          if (!context.toolCalls[index]?.arguments?.trim()) (event.toolCallDeltas ??= []).push({ index, argumentsDelta: '{}' });
        }
        pending.clear();
      }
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
    const delta = terminalResponsesTextDelta(responsePayload ?? {}, context);
    const parsed = consumeThinkTaggedText(context.thinkTagParser, delta);
    return {
      ...snapshotRefusal(context, responsePayload?.output, parsed.content),
      ...(parsed.content ? { contentDelta: parsed.content } : {}),
      ...(parsed.reasoning ? { reasoningDelta: parsed.reasoning } : {}),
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
    const toolCallEvent = buildResponsesToolCallDeltaFromItem(item, outputIndex, context, type === 'response.output_item.done');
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
        ...snapshotRefusal(context, [item], parsed.content, state),
        contentDelta: parsed.content || undefined,
        reasoningDelta: parsed.reasoning || undefined,
      };
    }
  }

  if (
    type === 'response.function_call_arguments.delta' || type === 'response.function_call_arguments.done'
    || type === 'response.custom_tool_call_input.delta' || type === 'response.custom_tool_call_input.done'
  ) {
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
    const { index: canonicalIndex, prefix, name: toolName, deferred } = resolveResponsesToolCall(context, input);
    const knownTool = context.toolCalls[canonicalIndex] || {};
    const toolCallId = isNonEmptyString(payload.call_id) ? payload.call_id : payload.item_id;
    if (custom) {
      (context.responsesCustomTools ??= {})[canonicalIndex] = input.done && !deferred ? 'done' : 'open';
    }
    // 已定位的工具只需等待参数顺序，ID、名称和自定义类型可以立即交付。
    let argumentsDelta: string | undefined;
    if (!deferToolArguments(context, deferred, text, kind)) {
      const next = explicit ? text : computeNovelResponsesDelta((knownTool.arguments ?? '') + prefix, text ?? '', !custom) || undefined;
      argumentsDelta = prefix ? prefix + (next ?? '') : next;
    }
    const shouldBackfillId = isNonEmptyString(toolCallId) && !knownTool.id;
    const shouldBackfillName = isNonEmptyString(toolName) && !knownTool.name;
    if (argumentsDelta?.trim()) context.pendingEmptyArguments?.delete(canonicalIndex);
    if (argumentsDelta === undefined && !shouldBackfillId && !shouldBackfillName) return {};

    return {
      toolCallDeltas: [{
        index: canonicalIndex,
        ...(shouldBackfillId ? { id: toolCallId } : {}),
        ...(shouldBackfillName ? { name: toolName } : {}),
        ...(argumentsDelta !== undefined ? { argumentsDelta } : {}),
      }],
    };
  }

  if (type === 'response.completed' && isNonNullObject(payload.response)) {
    const responsePayload = payload.response;
    if (isNonEmptyString(responsePayload.id)) context.id = responsePayload.id;
    if (isNonEmptyString(responsePayload.model)) context.model = responsePayload.model;
    const delta = terminalResponsesTextDelta(responsePayload, context);
    const { content: contentDelta, reasoning } = consumeThinkTaggedText(context.thinkTagParser, delta);
    const responsesReasoning = parseResponsesReasoning(responsePayload, context);
    const reasoningDelta = responsesReasoning.reasoningContent || reasoning;
    const signature = responsesReasoning.reasoningSignature;
    const toolCalls = collectIndexedToolCallsFromResponsesPayload(responsePayload, context.toolCalls);
    const reserved = reserveNamedTools(context, toolCalls);
    const previous = context.anonymousToolSnapshots;
    context.anonymousToolSnapshots = undefined;
    const changedTools = new Set<number>();
    const completedIds = new Map<string, ResponsesToolBinding>();
    const toolCallDeltas = toolCalls
      .map((toolCall, position) => {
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
          if (isDeepStrictEqual(previous?.get(toolCall.outputIndex), snapshot)) return null;
        }
        const { index: canonicalIndex, prefix, name, deferred } = resolveResponsesToolCall(context, {
          custom, primaryArguments, reserved,
          outputIndex: toolCall.outputIndex, itemId: toolCall.item.id, callId: toolCall.item.call_id, name: toolCall.name, completedIds,
        });
        if (custom) {
          (context.responsesCustomTools ??= {})[canonicalIndex] = 'done';
        }
        const knownTool = context.toolCalls[canonicalIndex] || {};
        const pending = context.pendingEmptyArguments;
        const existingArguments = (knownTool.arguments ?? '') + prefix;
        const args = primaryArguments ?? (snapshot && !existingArguments
          ? snapshot.arguments : responsesToolArguments(toolCall.item, existingArguments));
        if (args.trim() || prefix.trim()) pending?.delete(canonicalIndex);
        const held = deferToolArguments(context, deferred, toolCall.item);
        const argumentsDelta = prefix + (pending?.has(canonicalIndex) || held ? '' : computeNovelResponsesDelta(
          existingArguments, args, toolCall.item.type === 'function_call',
        ));
        const shouldBackfillId = !!toolCall.id && !knownTool.id;
        const shouldBackfillName = !!name && !knownTool.name;
        if (!argumentsDelta && !shouldBackfillId && !shouldBackfillName) {
          return null;
        }
        changedTools.add(position);
        return {
          index: canonicalIndex,
          ...(shouldBackfillId && toolCall.id ? { id: toolCall.id } : {}),
          ...(shouldBackfillName && { name }),
          ...(argumentsDelta ? { argumentsDelta } : {}),
        };
      })
      .filter((item): item is NonNullable<typeof item> => !!item);
    // 同帧中不同工具的 ID 可能跨字段重名，等本帧全部定位后再登记，供重复终帧使用。
    for (const [id, tool] of completedIds) context.responsesToolBindings.set(id, tool);
    const hasKnownToolCalls = toolCalls.length > 0 || context.nextResponsesToolCallIndex > 0;
    return {
      ...snapshotRefusal(context, responsePayload.output, contentDelta, undefined, changedTools),
      ...(contentDelta || reasoningDelta ? { role: 'assistant' as const } : {}),
      ...(contentDelta ? { contentDelta } : {}),
      ...(reasoningDelta ? { reasoningDelta } : {}),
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
  delta: NonNullable<NormalizedStreamEvent['toolCallDeltas']>[number],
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
  toolDelta: NonNullable<NormalizedStreamEvent['toolCallDeltas']>[number],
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
