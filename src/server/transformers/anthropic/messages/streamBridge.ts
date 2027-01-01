import assert from 'node:assert/strict';
import { asTrimmedString, isRecord, cloneJsonValue, parseJsonSafe } from '../../../shared/values.js';
import type { PendingToolPosition } from '../../shared/responsesToolCalls.js';
import { flushThinkTagDelta } from '../../shared/thinkTagParser.js';
import { ensureClaudeStartEvents, serializeSse } from '../../shared/streamEvents.js';
import {
  accumulateToolCallDelta,
  createClaudeDownstreamContext,
  toClaudeStopReason,
  createStreamTransformContext,
  normalizeStopReason,
  normalizeUpstreamStreamEvent,
  responsesItemState,
  responsesReasoningItemDelta,
  pullSseEventsWithDone,
  type ClaudeDownstreamContext,
  type NormalizedFinalResponse,
  type NormalizedStreamEvent,
  type StreamTransformContext,
} from '../../shared/normalized.js';
import { cleanAnthropicReasoningSignature } from '../../shared/reasoningTransport.js';
import { type AnthropicExtendedStreamEvent } from './aggregator.js';
import { buildAnthropicContent, toAnthropicCustomToolInput } from './responseBridge.js';

type AnthropicStreamPayload = Record<string, unknown>;
type NativeFrame = { name: string; payload: AnthropicStreamPayload };
type ObservedToolInput = {
  append(part: string): void;
  read(): string | undefined;
  release(): void;
};

type NativeBlock = {
  observedInput?: ObservedToolInput;
  frames: NativeFrame[];
  index?: number;
  stopped: boolean;
  tool: boolean;
  hasInitialInput?: boolean;
  input?: string;
};
type ReasoningEvent = Pick<NormalizedStreamEvent, 'reasoningDelta' | 'reasoningSignature'> & {
  reasoningItem?: ReturnType<typeof responsesItemState>;
  closeReasoning?: boolean;
};
type MessagesStreamEvent = AnthropicExtendedStreamEvent & ReasoningEvent & {
  nativeFrame?: NativeFrame;
  nativeStopReason?: string;
  reasoningItems?: ReasoningEvent[];
};
type MessagesStreamContext = StreamTransformContext & {
  nativeBlocks?: Map<number, NativeBlock>;
  inlineThinkingItem?: NormalizedStreamEvent['textItem'];
  observeNativeInput?: () => ObservedToolInput;
  nativeStopReason?: string;
};
type ContentEvent = Pick<AnthropicExtendedStreamEvent, 'anthropic' | 'contentDelta' | 'redactedReasoningContent'>
  & ReasoningEvent & { native?: NativeBlock; textItem?: NormalizedStreamEvent['textItem'] };
type QueuedOutput = number | ContentEvent | PendingToolPosition;

type ExtendedClaudeDownstreamContext = ClaudeDownstreamContext & {
  thinkingBlockIndex?: number | null;
  thinkingSourceIndex?: number | null;
  thinkingItem?: ReasoningEvent['reasoningItem'];
  redactedBlockIndex?: number | null;
  redactedSourceIndex?: number | null;
  textSourceIndex?: number | null;
  textItem?: NormalizedStreamEvent['textItem'];
  pendingSignature?: string | null;
  activeToolSlot?: number | null;
  explicitToolIndex?: number | null;
  // 数字是已知的工具槽位，待配对的调用按首次出现的位置排队。相同正文分片各自独立。
  pendingOutput?: Set<QueuedOutput>;
  toolInputScan?: { offset: number; depth: number; inString: boolean; escaped: boolean; closed: boolean };
};

const ANTHROPIC_RAW_SSE_EVENT_NAMES = new Set([
  'message_start',
  'content_block_start',
  'content_block_delta',
  'content_block_stop',
  'message_delta',
  'message_stop',
  'ping',
  'error',
]);

function serializeToolInputDelta(input: unknown): string | null {
  if (input === undefined) return null;
  if (typeof input === 'string') return input;
  return JSON.stringify(input);
}

function isAnthropicRawSseEventName(value: unknown): value is string {
  return typeof value === 'string' && ANTHROPIC_RAW_SSE_EVENT_NAMES.has(value);
}

function serializeAnthropicRawSseEvent(event: string, data: string): string {
  const dataLines = data.split('\n').map((line) => `data: ${line}`).join('\n');
  if (event) {
    return `event: ${event}\n${dataLines}\n\n`;
  }
  return `${dataLines}\n\n`;
}

function ensureContext(context: ClaudeDownstreamContext): ExtendedClaudeDownstreamContext {
  const extended = context as ExtendedClaudeDownstreamContext;
  if (extended.thinkingBlockIndex === undefined) extended.thinkingBlockIndex = null;
  if (extended.thinkingSourceIndex === undefined) extended.thinkingSourceIndex = null;
  if (extended.redactedBlockIndex === undefined) extended.redactedBlockIndex = null;
  if (extended.redactedSourceIndex === undefined) extended.redactedSourceIndex = null;
  if (extended.textSourceIndex === undefined) extended.textSourceIndex = null;
  if (extended.pendingSignature === undefined) extended.pendingSignature = null;
  if (extended.activeToolSlot === undefined) extended.activeToolSlot = null;
  return extended;
}

function syncAnthropicRawStreamStateFromEvent(
  eventName: string,
  parsedPayload: unknown,
  streamContext: StreamTransformContext,
  downstreamContext: ClaudeDownstreamContext,
) {
  const context = ensureContext(downstreamContext);
  if (eventName === 'message_start') {
    context.messageStarted = true;
    if (isRecord(parsedPayload) && isRecord(parsedPayload.message)) {
      const message = parsedPayload.message;
      if (typeof message.id === 'string' && message.id.trim().length > 0) {
        streamContext.id = message.id;
      }
      if (typeof message.model === 'string' && message.model.trim().length > 0) {
        streamContext.model = message.model;
      }
    }
    return;
  }

  if (eventName === 'content_block_start') {
    context.contentBlockStarted = true;
    return;
  }

  if (eventName === 'content_block_stop') {
    context.contentBlockStarted = false;
    return;
  }

  if (eventName === 'message_stop') {
    context.doneSent = true;
  }
}

function closeTextBlock(context: ExtendedClaudeDownstreamContext): string[] {
  if (context.textBlockIndex === null) return [];
  const index = context.textBlockIndex;
  context.textBlockIndex = null;
  context.textItem = undefined;
  context.textSourceIndex = null;
  context.contentBlockStarted = false;
  return [
    serializeSse('content_block_stop', {
      type: 'content_block_stop',
      index,
    }),
  ];
}

function emitPendingSignature(context: ExtendedClaudeDownstreamContext): string[] {
  if (!context.pendingSignature || context.thinkingBlockIndex === null || context.thinkingBlockIndex === undefined) {
    return [];
  }
  const signature = context.pendingSignature;
  context.pendingSignature = null;
  return [
    serializeSse('content_block_delta', {
      type: 'content_block_delta',
      index: context.thinkingBlockIndex,
      delta: {
        type: 'signature_delta',
        signature,
      },
    }),
  ];
}

function bufferPendingSignature(
  context: ExtendedClaudeDownstreamContext,
  signature: string,
): void {
  context.pendingSignature = `${context.pendingSignature || ''}${signature}`;
}

function closeThinkingBlock(context: ExtendedClaudeDownstreamContext): string[] {
  if (context.thinkingBlockIndex === null || context.thinkingBlockIndex === undefined) return [];
  const index = context.thinkingBlockIndex;
  const events = [
    ...emitPendingSignature(context),
    serializeSse('content_block_stop', {
      type: 'content_block_stop',
      index,
    }),
  ];
  context.thinkingBlockIndex = null;
  context.thinkingSourceIndex = null;
  context.thinkingItem = undefined;
  return events;
}

function closeRedactedBlock(context: ExtendedClaudeDownstreamContext): string[] {
  if (context.redactedBlockIndex === null || context.redactedBlockIndex === undefined) return [];
  const index = context.redactedBlockIndex;
  context.redactedBlockIndex = null;
  context.redactedSourceIndex = null;
  return [
    serializeSse('content_block_stop', {
      type: 'content_block_stop',
      index,
    }),
  ];
}

function closeActiveToolBlock(context: ExtendedClaudeDownstreamContext, stream: StreamTransformContext): string[] {
  const slot = context.activeToolSlot;
  if (slot == null) return [];
  const block = context.toolBlocks[slot];
  assert(block);
  block.open = false;
  context.activeToolSlot = null;
  context.explicitToolIndex = null;
  context.toolInputScan = undefined;
  // 自由文本需要等完成后才能决定是否包装。异常退出时不能把前缀当作完整输入。
  const input = stream.responsesCustomTools?.[slot]
    ? JSON.stringify(toAnthropicCustomToolInput(stream.toolCalls[slot].arguments))
    : undefined;
  return [
    ...emitToolInput(block.contentIndex, input),
    serializeSse('content_block_stop', { type: 'content_block_stop', index: block.contentIndex }),
  ];
}

function normalizeBlockIndex(value: unknown): number | null {
  if (typeof value !== 'number' || !Number.isFinite(value)) return null;
  return Math.max(0, Math.trunc(value));
}

function allocateContentIndex(
  context: ExtendedClaudeDownstreamContext,
  preferredIndex?: number | null,
): number {
  if (preferredIndex != null && preferredIndex >= context.nextContentBlockIndex) {
    context.nextContentBlockIndex = preferredIndex + 1;
    return preferredIndex;
  }

  const index = context.nextContentBlockIndex;
  context.nextContentBlockIndex += 1;
  return index;
}

function ensureTextBlockStart(
  context: ExtendedClaudeDownstreamContext,
  preferredIndex?: number | null,
): string[] {
  if (context.textBlockIndex !== null) return [];
  const index = allocateContentIndex(context, preferredIndex);
  context.textBlockIndex = index;
  context.textSourceIndex = preferredIndex ?? index;
  context.contentBlockStarted = true;
  return [
    serializeSse('content_block_start', {
      type: 'content_block_start',
      index,
      content_block: {
        type: 'text',
        text: '',
      },
    }),
  ];
}

function ensureThinkingBlockStart(
  context: ExtendedClaudeDownstreamContext,
  preferredIndex?: number | null,
): string[] {
  if (context.thinkingBlockIndex !== null && context.thinkingBlockIndex !== undefined) return [];
  const index = allocateContentIndex(context, preferredIndex);
  context.thinkingBlockIndex = index;
  context.thinkingSourceIndex = preferredIndex ?? index;
  return [
    serializeSse('content_block_start', {
      type: 'content_block_start',
      index,
      content_block: {
        type: 'thinking',
        thinking: '',
      },
    }),
  ];
}

function ensureRedactedBlockStart(
  context: ExtendedClaudeDownstreamContext,
  data: string,
  preferredIndex?: number | null,
): string[] {
  if (context.redactedBlockIndex !== null && context.redactedBlockIndex !== undefined) return [];
  const index = allocateContentIndex(context, preferredIndex);
  context.redactedBlockIndex = index;
  context.redactedSourceIndex = preferredIndex ?? index;
  return [
    serializeSse('content_block_start', {
      type: 'content_block_start',
      index,
      content_block: {
        type: 'redacted_thinking',
        data,
      },
    }),
  ];
}

function emitToolInput(index: number, partialJson?: string): string[] {
  if (!partialJson) return [];
  return [serializeSse('content_block_delta', {
    type: 'content_block_delta',
    index,
    delta: { type: 'input_json_delta', partial_json: partialJson },
  })];
}

function startToolBlock(
  stream: StreamTransformContext,
  context: ExtendedClaudeDownstreamContext,
  slot: number,
  preferredIndex?: number | null,
): string[] {
  const call = stream.toolCalls[slot];
  assert(call);
  const block = {
    contentIndex: allocateContentIndex(context, preferredIndex),
    id: call.id || `toolu_${slot}`,
    name: call.name || `tool_${slot}`,
    open: true,
  };
  context.toolBlocks[slot] = block;
  context.activeToolSlot = slot;
  context.explicitToolIndex = preferredIndex;
  return [
    ...closeRedactedBlock(context),
    ...closeTextBlock(context),
    ...closeThinkingBlock(context),
    serializeSse('content_block_start', {
      type: 'content_block_start',
      index: block.contentIndex,
      content_block: { type: 'tool_use', id: block.id, name: block.name, input: {} },
    }),
    ...emitToolInput(block.contentIndex, stream.responsesCustomTools?.[slot] ? undefined : call.arguments),
  ];
}

function hasClosedFunctionInput(context: ExtendedClaudeDownstreamContext, args: string, delta = ''): boolean {
  const scan = context.toolInputScan ??= { offset: 0, depth: 0, inString: false, escaped: false, closed: false };
  if (scan.closed || scan.offset === args.length) return false;
  // 出现等待者或刚切换工具时读一次已有前缀，之后直接扫描新片段，避免反复展开拼接中的长字符串。
  const part = scan.offset > 0 && scan.offset + delta.length === args.length ? delta : args.slice(scan.offset);
  scan.offset = args.length;
  for (const char of part) {
    if (scan.inString) {
      if (scan.escaped) scan.escaped = false;
      else if (char === '\\') scan.escaped = true;
      else if (char === '"') scan.inString = false;
    } else if (char === '"') {
      scan.inString = true;
    } else if (char === '{' || char === '[') {
      scan.depth++;
    } else if (char === '}' || char === ']') {
      scan.depth--;
      if (scan.depth === 0) {
        // 顶层已闭合，若当前整段语法错误，继续追加也无法使它成为单个合法对象。
        scan.closed = true;
        return char === '}';
      }
    }
  }
  return false;
}

// Messages 的 start 发出后不能改名。Responses 可能要等后续帧才补上 ID 或名称。
function hasIncompleteResponsesToolIdentity(stream: StreamTransformContext, slot: number): boolean {
  const call = stream.toolCalls[slot];
  return slot < stream.nextResponsesToolCallIndex && (!call.id || !call.name);
}

function hasCompleteToolInput(
  stream: StreamTransformContext,
  context: ExtendedClaudeDownstreamContext,
  slot: number,
  delta?: string,
): boolean {
  const custom = stream.responsesCustomTools?.[slot];
  if (custom) return custom === 'done';
  const args = stream.toolCalls[slot].arguments ?? '';
  return hasClosedFunctionInput(context, args, delta) && isRecord(parseJsonSafe(args));
}

function hasIncompleteNativeInput({ tool, input, stopped, observedInput, hasInitialInput }: NativeBlock): boolean {
  if (!tool || stopped) return false;
  const parts = observedInput ? observedInput.read() : input;
  if (observedInput && parts === undefined) return true;
  // start 里的 {} 只是占位。参数分片明确传入的 {} 才是完整对象。
  return parts ? !isRecord(parseJsonSafe(parts)) : !hasInitialInput;
}

function hasUnfinishedTool(stream: MessagesStreamContext, context: ExtendedClaudeDownstreamContext): boolean {
  if (context.activeToolSlot != null) return true;
  for (const block of stream.nativeBlocks?.values() ?? []) {
    if (hasIncompleteNativeInput(block)) return true;
  }
  return false;
}

// 没有原生 start 的独立增量仍走已有转换，例如 Chat 思考之后的 signature_delta。
function isNativeBlockFrame(stream: MessagesStreamContext, name: string, payload: AnthropicStreamPayload): boolean {
  return name === 'content_block_start'
    || ((name === 'content_block_delta' || name === 'content_block_stop')
      && !!stream.nativeBlocks?.has(normalizeBlockIndex(payload.index) ?? 0));
}

// 原生块在队列中只占一个位置。它的源索引与 Chat 工具槽位各自独立。
function trackNativeFrame(
  stream: MessagesStreamContext,
  frame: NativeFrame,
  queue?: Set<QueuedOutput>,
): void {
  const source = normalizeBlockIndex(frame.payload.index) ?? 0;
  const blocks = stream.nativeBlocks ??= new Map<number, NativeBlock>();
  if (frame.name === 'content_block_start') {
    const block = frame.payload.content_block;
    const kind = isRecord(block) ? asTrimmedString(block.type) : '';
    const native: NativeBlock = {
      frames: queue ? [frame] : [], stopped: false, tool: kind === 'tool_use' || kind.endsWith('_tool_use'),
    };
    if (!queue && !native.tool) return;
    if (native.tool && isRecord(block) && isRecord(block.input)) native.hasInitialInput = Object.keys(block.input).length > 0;
    if (!queue && stream.observeNativeInput) {
      blocks.get(source)?.observedInput?.release();
      native.observedInput = stream.observeNativeInput();
    }
    blocks.set(source, native);
    queue?.add({ native });
    return;
  }
  const native = blocks.get(source);
  if (!native) return;
  if (queue) native.frames.push(frame);
  const delta = frame.payload.delta;
  if (native.tool && isRecord(delta) && delta.type === 'input_json_delta') {
    // 首个非空分片取代 start 里的占位对象，后续分片只追加到本块。
    const part = asUntouchedString(delta.partial_json);
    if (native.observedInput) native.observedInput.append(part);
    else if (part) native.input = (native.input ?? '') + part;
  }
  if (frame.name === 'content_block_stop') {
    native.stopped = true;
    native.observedInput?.release();
    blocks.delete(source);
  }
}

function emitContent(context: ExtendedClaudeDownstreamContext, event: ContentEvent): string[] {
  const events: string[] = [];
  const native = event.native;
  if (native) {
    if (native.index == null) {
      events.push(...closeTextBlock(context), ...closeThinkingBlock(context), ...closeRedactedBlock(context));
      native.index = allocateContentIndex(context);
    }
    for (const { name, payload } of native.frames) {
      events.push(serializeSse(name, { ...payload, index: native.index }));
    }
    native.frames.length = 0;
    return events;
  }
  const start = event.anthropic?.startBlock;
  const index = normalizeBlockIndex(start?.index);
  const redacted = event.anthropic?.redactedThinkingData ?? event.redactedReasoningContent;
  const signature = cleanAnthropicReasoningSignature(event.anthropic?.signatureDelta ?? event.reasoningSignature);
  if (event.reasoningItem && context.thinkingItem && event.reasoningItem !== context.thinkingItem) {
    events.push(...closeThinkingBlock(context));
  }
  if (redacted != null) {
    events.push(...closeTextBlock(context), ...closeThinkingBlock(context), ...closeRedactedBlock(context));
    events.push(...ensureRedactedBlockStart(context, redacted, index));
  }
  if (start?.kind === 'thinking' || event.reasoningDelta || signature) {
    events.push(...closeRedactedBlock(context), ...closeTextBlock(context), ...ensureThinkingBlockStart(context, index));
    if (event.reasoningItem) context.thinkingItem = event.reasoningItem;
    if (signature) bufferPendingSignature(context, signature);
    if (event.reasoningDelta) {
      events.push(serializeSse('content_block_delta', {
        type: 'content_block_delta', index: context.thinkingBlockIndex,
        delta: { type: 'thinking_delta', thinking: event.reasoningDelta },
      }));
    }
  }
  if (start?.kind === 'text' || event.contentDelta) {
    events.push(...closeRedactedBlock(context), ...closeThinkingBlock(context), ...ensureTextBlockStart(context, index));
    context.textItem = event.textItem;
    if (event.contentDelta) {
      events.push(serializeSse('content_block_delta', {
        type: 'content_block_delta', index: context.textBlockIndex,
        delta: { type: 'text_delta', text: event.contentDelta },
      }));
    }
  }
  if (event.closeReasoning) events.push(...closeThinkingBlock(context));
  const stop = event.anthropic?.stopBlockIndex;
  if (stop != null) {
    if (context.thinkingSourceIndex === stop) events.push(...closeThinkingBlock(context));
    if (context.textSourceIndex === stop) events.push(...closeTextBlock(context));
    if (context.redactedSourceIndex === stop) events.push(...closeRedactedBlock(context));
  }
  return events;
}

function flushOutput(
  stream: StreamTransformContext,
  context: ExtendedClaudeDownstreamContext,
  event: MessagesStreamEvent,
  finishing: boolean,
): string[] {
  const events: string[] = [];
  const queue = context.pendingOutput ??= new Set<QueuedOutput>();
  const wasWaiting = queue.size > 0;
  const pending = stream.pendingToolArguments?.latest;
  if (pending && pending.index === undefined) queue.add(pending);
  const { anthropic, reasoningDelta, reasoningSignature, redactedReasoningContent, contentDelta } = event;
  const start = anthropic?.startBlock;
  const stop = anthropic?.stopBlockIndex;
  const toolStop = stop != null && stop === context.explicitToolIndex;

  // 已打开的函数实时续写。其余工具只登记槽位，参数由 stream.toolCalls 持有一份。
  let scannedDelta: string | undefined;
  const scanSlot = context.activeToolSlot ?? queue.values().next().value;
  for (const delta of event.toolCallDeltas ?? []) {
    const slot = accumulateToolCallDelta(stream, delta);
    if (slot === scanSlot) scannedDelta = delta.argumentsDelta;
    const block = context.toolBlocks[slot];
    if (!block) queue.add(slot);
    else if (block.open && !stream.responsesCustomTools?.[slot]) {
      events.push(...emitToolInput(block.contentIndex, delta.argumentsDelta));
    }
  }
  // 先补仍打开的思考块。已关闭的块无法再写入，迟到的签名单独交付。
  const active = event.reasoningItems?.find((item) => item.reasoningItem === context.thinkingItem);
  if (active) queue.add(active);
  for (const item of event.reasoningItems ?? []) queue.add(item);
  const { reasoningItem, closeReasoning } = event;
  if (reasoningItem || closeReasoning || reasoningDelta || reasoningSignature || redactedReasoningContent
    || (anthropic && start?.kind !== 'tool_use' && !toolStop)) {
    queue.add({ anthropic, reasoningDelta, reasoningSignature, redactedReasoningContent, reasoningItem, closeReasoning });
  }
  if (contentDelta) queue.add({ contentDelta, textItem: event.textItem });
  if (event.refusalDelta) queue.add({ contentDelta: event.refusalDelta, textItem: event.textItem });
  if (event.nativeFrame) trackNativeFrame(stream, event.nativeFrame, queue);
  if (event.finishReason === 'error') return events;

  const ready = (slot: number) => hasCompleteToolInput(stream, context, slot, slot === scanSlot ? scannedDelta : undefined);
  const release = () => {
    const slot = context.activeToolSlot;
    if (slot == null) return true;
    if (finishing) {
      const args = stream.toolCalls[slot].arguments;
      if (args && !stream.responsesCustomTools?.[slot] && !ready(slot)) return false;
    } else if (!(toolStop && slot === stop)) {
      if (!queue.size && stream.responsesCustomTools?.[slot] !== 'done') return false;
      if (!ready(slot)) return false;
    }
    events.push(...closeActiveToolBlock(context, stream));
    return true;
  };
  const head = queue.values();
  let next = head.next().value;
  // 未归位的参数仍可能属于当前工具，不能凭它提前关闭当前块。
  if (next && typeof next !== 'number' && 'index' in next && next.index === undefined) return events;
  if (!release()) return events;

  const open = (slot: number) => {
    if (!finishing && hasIncompleteResponsesToolIdentity(stream, slot)) return false;
    queue.delete(slot);
    const sourceIndex = start?.kind === 'tool_use' ? normalizeBlockIndex(start.index) : null;
    events.push(...startToolBlock(stream, context, slot, sourceIndex));
    return true;
  };
  const drainTools = () => {
    while (typeof next === 'number') {
      if (!open(next) || !release()) return false;
      next = head.next().value;
    }
    return true;
  };
  // 下标和 ID 分帧到达时，已打开的块与还在排队的块都可能保留配对前的下标对象。
  const boundItem = (item: ContentEvent['textItem']) => item?.id || item?.index == null
    ? item : stream.responsesItems?.get(item.index) ?? item;
  const continuing = (part: ContentEvent) => {
    const current = context.textItem ?? context.thinkingItem;
    return current && boundItem(current) === boundItem(part.reasoningItem ?? part.textItem);
  };
  // 拆开的终帧可能先补工具，再发新消息。先让刚配对的分片续写仍开着的块。
  const message = event.textItem ?? event.reasoningItem ?? active;
  if (typeof next === 'number' && next < stream.nextResponsesToolCallIndex && !pending && !message) {
    if (!finishing && hasIncompleteResponsesToolIdentity(stream, next)) return events;
    if (!context.textItem && !context.thinkingItem && !drainTools()) return events;
  }
  let emittedContent = false;
  for (const item of queue) {
    if (typeof item === 'number') continue;
    if ('index' in item) {
      const slot = item.index;
      if (slot === undefined || !stream.toolCalls[slot]) return events;
      // 已声明的调用已有位置，不能让它的别名提前打开工具，截断连续正文。
      if (slot >= item.firstNewIndex && !context.toolBlocks[slot]) {
        if (!drainTools() || !open(slot)) return events;
        queue.delete(item);
        if (!release()) return events;
      } else queue.delete(item);
      if (next === item) next = head.next().value;
      continue;
    }
    const block = item.native?.frames[0]?.payload.content_block;
    const text = item.contentDelta || (item.native?.index == null && isRecord(block) && block.type === 'text');
    if (typeof next === 'number' && next < stream.nextResponsesToolCallIndex) {
      // Responses 先交付前面排队的工具，除非当前块还在接收同一输出项的后续分片。
      if (!continuing(item) && !drainTools()) return events;
    } else {
      // Chat 可在同一帧声明工具和正文。思考优先，正文只让已收全的连续调用先行。
      while (text && typeof next === 'number' && ready(next)) {
        if (!open(next)) return events;
        events.push(...closeActiveToolBlock(context, stream));
        next = head.next().value;
      }
    }
    events.push(...emitContent(context, item));
    if (item.native && !item.native.stopped) {
      if (!finishing || hasIncompleteNativeInput(item.native)) return events;
      events.push(serializeSse('content_block_stop', { type: 'content_block_stop', index: item.native.index }));
    }
    queue.delete(item);
    if (next === item) next = head.next().value;
    emittedContent = true;
  }
  // 已经在等待的工具不要分割连续的正文或思考。恢复工具流或正常结束时按声明顺序继续。
  if (!finishing && wasWaiting && emittedContent) return events;
  drainTools();
  return events;
}

function buildDoneEvents(
  streamContext: StreamTransformContext,
  context: ExtendedClaudeDownstreamContext,
  event: MessagesStreamEvent,
): string[] {
  if (context.doneSent) return [];

  const events = [
    ...ensureClaudeStartEvents(streamContext, context),
    ...closeTextBlock(context),
    ...closeThinkingBlock(context),
    ...closeRedactedBlock(context),
    serializeSse('message_delta', {
      type: 'message_delta',
      delta: {
        stop_reason: event.nativeStopReason || toClaudeStopReason(event.finishReason),
        stop_sequence: null,
      },
      // output_tokens 是必填字段。缺失时的占位零只发给客户端，不参与计量。
      usage: context.usage ?? { output_tokens: 0 },
    }),
    serializeSse('message_stop', {
      type: 'message_stop',
    }),
  ];
  context.doneSent = true;
  return events;
}

export function serializeAnthropicFinalAsStream(
  normalizedFinal: NormalizedFinalResponse,
  streamContext: StreamTransformContext,
  downstreamContext: ClaudeDownstreamContext,
): string[] {
  streamContext.id = normalizedFinal.id;
  streamContext.model = normalizedFinal.model;
  streamContext.created = normalizedFinal.created;

  const lines = [
    ...anthropicMessagesStream.serializeEvent({ role: 'assistant' }, streamContext, downstreamContext),
  ];
  const serializeAnthropicEvent = (event: AnthropicExtendedStreamEvent) => anthropicMessagesStream.serializeEvent(
    event,
    streamContext,
    downstreamContext,
  );
  const contentBlocks = buildAnthropicContent(normalizedFinal);

  for (let index = 0; index < contentBlocks.length; index += 1) {
    const block = contentBlocks[index];
    const blockType = asTrimmedString(block.type).toLowerCase();

    if (blockType === 'thinking') {
      lines.push(...serializeAnthropicEvent(
        {
          anthropic: {
            startBlock: {
              kind: 'thinking',
              index,
            },
          },
        },
      ));
      const thinkingText = asUntouchedString(block.thinking);
      if (thinkingText) {
        lines.push(...anthropicMessagesStream.serializeEvent(
          { reasoningDelta: thinkingText },
          streamContext,
          downstreamContext,
        ));
      }
      const cleanSignature = cleanAnthropicReasoningSignature(block.signature);
      if (cleanSignature) {
        lines.push(...serializeAnthropicEvent(
          {
            anthropic: {
              signatureDelta: cleanSignature,
            },
          },
        ));
      }
      lines.push(...serializeAnthropicEvent(
        {
          anthropic: {
            stopBlockIndex: index,
          },
        },
      ));
      continue;
    }

    if (blockType === 'redacted_thinking') {
      lines.push(...serializeAnthropicEvent(
        {
          anthropic: {
            startBlock: {
              kind: 'redacted_thinking',
              index,
            },
            redactedThinkingData: asUntouchedString(block.data),
          },
        },
      ));
      lines.push(...serializeAnthropicEvent(
        {
          anthropic: {
            stopBlockIndex: index,
          },
        },
      ));
      continue;
    }

    if (blockType === 'tool_use') {
      const argumentsDelta = serializeToolInputDelta(block.input);
      lines.push(...serializeAnthropicEvent({
        anthropic: { startBlock: { kind: 'tool_use', index } },
        toolCallDeltas: [{
          index,
          id: asTrimmedString(block.id) || undefined,
          name: asTrimmedString(block.name) || undefined,
          ...(argumentsDelta !== null ? { argumentsDelta } : {}),
        }],
      }));
      lines.push(...serializeAnthropicEvent(
        {
          anthropic: {
            stopBlockIndex: index,
          },
        },
      ));
      continue;
    }

    if (blockType === 'server_tool_use' || blockType === 'web_search_tool_result') {
      lines.push(serializeSse('content_block_start', {
        type: 'content_block_start',
        index,
        content_block: cloneJsonValue(block),
      }));
      lines.push(serializeSse('content_block_stop', {
        type: 'content_block_stop',
        index,
      }));
      continue;
    }

    lines.push(...serializeAnthropicEvent(
      {
        anthropic: {
          startBlock: {
            kind: 'text',
            index,
          },
        },
      },
    ));
    if (typeof block.text === 'string') {
      lines.push(...anthropicMessagesStream.serializeEvent(
        { contentDelta: block.text },
        streamContext,
        downstreamContext,
      ));
    }
    lines.push(...serializeAnthropicEvent(
      {
        anthropic: {
          stopBlockIndex: index,
        },
      },
    ));
  }

  lines.push(
    ...anthropicMessagesStream.serializeEvent(
      { finishReason: normalizedFinal.finishReason },
      streamContext,
      downstreamContext,
    ),
  );

  return lines;
}

export function serializeAnthropicUpstreamFinalAsStream(
  payload: unknown,
  modelName: string,
  fallbackText: string,
  normalizeFinal: (payload: unknown, modelName: string, fallbackText?: string) => NormalizedFinalResponse,
  streamContext: StreamTransformContext,
  downstreamContext: ClaudeDownstreamContext,
): string[] {
  const normalizedFinal = normalizeFinal(payload, modelName, fallbackText);
  return serializeAnthropicFinalAsStream(normalizedFinal, streamContext, downstreamContext);
}

function asUntouchedString(value: unknown): string {
  return typeof value === 'string' ? value : '';
}

function normalizeAnthropicRawEvent(
  payload: AnthropicStreamPayload,
  context: MessagesStreamContext,
  fallbackModel: string,
): MessagesStreamEvent | null {
  const type = asTrimmedString(payload.type);
  if (!type) return null;

  if (context.nativeBlocks && isNativeBlockFrame(context, type, payload)) {
    return { nativeFrame: { name: type, payload } };
  }

  if (type === 'message_start' && isRecord(payload.message)) {
    const message = payload.message;
    if (asTrimmedString(message.id)) context.id = asTrimmedString(message.id);
    if (asTrimmedString(message.model)) context.model = asTrimmedString(message.model);
    else if (!context.model) context.model = fallbackModel;
    return { role: 'assistant' };
  }

  if (type === 'content_block_start' && isRecord(payload.content_block)) {
    const contentBlock = payload.content_block;
    const blockType = asTrimmedString(contentBlock.type);
    const index = typeof payload.index === 'number' ? payload.index : undefined;

    if (blockType === 'text') {
      return {
        anthropic: {
          startBlock: {
            kind: 'text',
            index,
          },
        },
      };
    }

    if (blockType === 'thinking') {
      return {
        anthropic: {
          startBlock: {
            kind: 'thinking',
            index,
          },
        },
      };
    }

    if (blockType === 'redacted_thinking') {
      return {
        anthropic: {
          startBlock: {
            kind: 'redacted_thinking',
            index,
          },
          redactedThinkingData: asUntouchedString(contentBlock.data),
        },
      };
    }

    if (blockType === 'tool_use') {
      return {
        anthropic: {
          startBlock: {
            kind: 'tool_use',
            index,
          },
        },
        toolCallDeltas: [{
          index: index ?? 0,
          id: asTrimmedString(contentBlock.id) || undefined,
          name: asTrimmedString(contentBlock.name) || undefined,
        }],
      };
    }
  }

  if (type === 'content_block_delta' && isRecord(payload.delta)) {
    const delta = payload.delta;
    const deltaType = asTrimmedString(delta.type);
    const index = typeof payload.index === 'number' ? payload.index : 0;

    if (deltaType === 'thinking_delta') {
      return {
        reasoningDelta: asUntouchedString(delta.thinking ?? delta.text) || undefined,
      };
    }

    if (deltaType === 'signature_delta') {
      return {
        anthropic: {
          signatureDelta: asTrimmedString(delta.signature) || undefined,
        },
      };
    }

    if (deltaType === 'text_delta') {
      return {
        contentDelta: asUntouchedString(delta.text) || undefined,
      };
    }

    if (deltaType === 'input_json_delta') {
      return {
        toolCallDeltas: [{
          index,
          argumentsDelta: asUntouchedString(delta.partial_json),
        }],
      };
    }
  }

  if (type === 'content_block_stop') {
    return {
      anthropic: {
        stopBlockIndex: typeof payload.index === 'number' ? payload.index : null,
      },
    };
  }

  if (type === 'message_delta' && isRecord(payload.delta)) {
    const nativeStopReason = asTrimmedString(payload.delta.stop_reason ?? payload.stop_reason);
    if (normalizeStopReason(nativeStopReason) === 'error') return { finishReason: 'error' };
    // 混合流也必须等到 message_stop，不能从 stop_reason 推断上游已经收尾。
    if (nativeStopReason) context.nativeStopReason = nativeStopReason;
    return {};
  }

  if (type === 'message_stop') {
    return { done: true, nativeStopReason: context.nativeStopReason };
  }

  return null;
}

export type AnthropicConsumedSseEvent = {
  handled: boolean;
  lines: string[];
  done: boolean;
  parsedPayload: unknown | null;
};

export function consumeAnthropicSseEvent(
  eventBlock: { event: string; data: string },
  streamContext: MessagesStreamContext,
  downstreamContext: ClaudeDownstreamContext,
): AnthropicConsumedSseEvent {
  const context = ensureContext(downstreamContext);
  let parsedPayload: unknown = null;

  try {
    parsedPayload = JSON.parse(eventBlock.data);
  } catch {
    parsedPayload = null;
  }

  if (parsedPayload && isRecord(parsedPayload)) {
    const payloadType = typeof parsedPayload.type === 'string' ? parsedPayload.type : '';
    const claudeEventName = isAnthropicRawSseEventName(eventBlock.event)
      ? eventBlock.event
      : (isAnthropicRawSseEventName(payloadType) ? payloadType : '');

    // 带错误的普通帧交由代理统一生成错误事件，不能先把 message_stop 写给客户端。
    if (claudeEventName !== 'error' && (isRecord(parsedPayload.error) || payloadType === 'error'
      || eventBlock.event === 'response.failed')) {
      return { handled: false, lines: [], done: false, parsedPayload };
    }

    // 有序转换开始后，SSE 事件名也要保留。部分上游不会在 data 中重复 type。
    if (context.nextContentBlockIndex && isNativeBlockFrame(streamContext, claudeEventName, parsedPayload)) {
      const nativeFrame = { name: claudeEventName, payload: parsedPayload };
      return {
        handled: true,
        lines: flushOutput(streamContext, context, { nativeFrame }, false),
        done: context.doneSent,
        parsedPayload,
      };
    }
    if (claudeEventName && (!context.nextContentBlockIndex || claudeEventName === 'ping' || claudeEventName === 'error')) {
      // 直通不缓存原始帧，只跟踪尚未停止的工具。上游结束但输入残缺时不转发消息结束帧。
      if (isNativeBlockFrame(streamContext, claudeEventName, parsedPayload)) {
        trackNativeFrame(streamContext, { name: claudeEventName, payload: parsedPayload });
      }
      if (claudeEventName === 'message_stop' && hasUnfinishedTool(streamContext, context)) {
        return { handled: true, lines: [], done: true, parsedPayload };
      }
      syncAnthropicRawStreamStateFromEvent(
        claudeEventName,
        parsedPayload,
        streamContext,
        context,
      );
      return {
        handled: true,
        lines: streamContext.observeNativeInput ? [] : [serializeAnthropicRawSseEvent(claudeEventName, eventBlock.data)],
        done: context.doneSent,
        parsedPayload,
      };
    }
    if (claudeEventName && !payloadType) parsedPayload = { ...parsedPayload, type: claudeEventName };
  }

  return {
    handled: false,
    lines: [],
    done: false,
    parsedPayload,
  };
}

export const anthropicMessagesStream = {
  hasUnfinishedTool,
  createContext(modelName: string): StreamTransformContext {
    return createStreamTransformContext(modelName);
  },
  createDownstreamContext(): ClaudeDownstreamContext {
    return ensureContext(createClaudeDownstreamContext());
  },
  normalizeEvent(payload: unknown, context: MessagesStreamContext, modelName: string): MessagesStreamEvent {
    if (isRecord(payload)) {
      const anthropicEvent = normalizeAnthropicRawEvent(payload, context, modelName);
      if (anthropicEvent) return anthropicEvent;
    }
    // 有些上游直到终帧才给出各项签名。先按项补差，避免扁平摘要把不同签名拼成一条。
    const reasoningItems: ReasoningEvent[] = [];
    let message: MessagesStreamEvent['textItem'];
    let messageCount = 0;
    if (isRecord(payload) && payload.type === 'response.completed' && isRecord(payload.response)
      && Array.isArray(payload.response.output)) {
      for (const [index, item] of payload.response.output.entries()) {
        if (!isRecord(item)) continue;
        if (item.type === 'message') {
          message = responsesItemState(context, item.id, item, index);
          messageCount++;
        } else if (item.type === 'reasoning') {
          const reasoningItem = responsesItemState(context, item.id, item, index);
          const delta = responsesReasoningItemDelta(item, reasoningItem);
          if (delta.reasoningSignature || delta.reasoningDelta) {
            reasoningItems.push({ ...delta, reasoningItem, closeReasoning: true });
          }
        }
      }
    }
    const event: MessagesStreamEvent = normalizeUpstreamStreamEvent(payload, context, modelName);
    if (isRecord(payload)) {
      // 没有新增文字的快照也可能首次把消息 ID 与下标配对。
      const single = isRecord(payload.item) && payload.item.type === 'message' ? payload.item : undefined;
      if (single || (typeof payload.type === 'string' && /^response\.(output_text|refusal|content_part)\./.test(payload.type))) {
        event.textItem = responsesItemState(context, single?.id ?? payload.item_id, payload);
        if (event.reasoningDelta) context.inlineThinkingItem = event.textItem;
      } else if (messageCount === 1) event.textItem = message;
      // 终帧可能在工具后还包含另一条消息，内联思考仍属于最先打开它的消息。
      if (event.reasoningDelta && !reasoningItems.length) {
        event.reasoningItem = context.inlineThinkingItem ?? event.textItem;
      }
      const item = isRecord(payload.item) && payload.item.type === 'reasoning' ? payload.item : undefined;
      if (item || payload.type === 'response.reasoning_summary_text.delta' || payload.type === 'response.reasoning_summary_text.done') {
        event.reasoningItem = responsesItemState(context, item?.id ?? payload.item_id, payload);
        // 无签名时保持当前块打开，直到收到签名、切换输出项或消息结束。
        event.closeReasoning = payload.type === 'response.output_item.done' && !!event.reasoningItem.signature;
      }
    }
    if (reasoningItems.length) event.reasoningItems = reasoningItems;
    if (event.contentDelta || event.refusalDelta || event.reasoningDelta || event.reasoningSignature || event.toolCallDeltas?.length) {
      context.nativeBlocks ??= new Map<number, NativeBlock>();
    }
    return event;
  },
  serializeEvent(
    event: NormalizedStreamEvent,
    streamContext: StreamTransformContext,
    downstreamContext: ClaudeDownstreamContext,
  ): string[] {
    const context = ensureContext(downstreamContext);
    if (context.doneSent) return [];
    const anthropicEvent = event as MessagesStreamEvent;
    const events: string[] = [];
    if (event.role || event.contentDelta || event.refusalDelta || event.reasoningDelta || event.reasoningSignature
      || event.redactedReasoningContent || event.toolCallDeltas?.length || anthropicEvent.anthropic
      || event.finishReason || event.done) {
      events.push(...ensureClaudeStartEvents(streamContext, context));
    }
    const interrupted = event.finishReason === 'error';
    const finishing = !interrupted && !!(event.finishReason || event.done);
    events.push(...flushOutput(streamContext, context, anthropicEvent, finishing));
    if (interrupted) events.push(...anthropicMessagesStream.flushInterrupted(streamContext, context));
    if (finishing && context.activeToolSlot == null && !context.pendingOutput?.size) {
      events.push(...buildDoneEvents(streamContext, context, anthropicEvent));
    }
    return events;
  },
  flushInterrupted(stream: StreamTransformContext, downstreamContext: ClaudeDownstreamContext): string[] {
    const context = ensureContext(downstreamContext);
    const slot = context.activeToolSlot;
    // stop 会被客户端视为调用已完成。宁可舍弃中断后的尾部内容，也不能让残缺参数成为可执行的调用。
    if (slot != null && !hasCompleteToolInput(stream, context, slot)) {
      context.pendingOutput?.clear();
      return [];
    }
    const tail: NormalizedStreamEvent = {};
    const events = flushThinkTagDelta(stream.thinkTagParser, tail)
      ? anthropicMessagesStream.serializeEvent(tail, stream, context) : [];
    events.push(...closeActiveToolBlock(context, stream));
    for (const item of context.pendingOutput ?? []) {
      if (typeof item === 'number' || 'index' in item) {
        const index = typeof item === 'number' ? item : item.index;
        if (index === undefined || !stream.toolCalls[index]) break;
        if (context.toolBlocks[index]) continue;
        if (hasIncompleteResponsesToolIdentity(stream, index)) break;
        context.toolInputScan = undefined;
        if (!hasCompleteToolInput(stream, context, index)) break;
        continue;
      }
      if (item.native?.tool && item.native.index == null) {
        if (hasIncompleteNativeInput(item.native)) break;
        continue;
      }
      events.push(...emitContent(context, item));
      if (item.native && !item.native.stopped) break;
    }
    context.pendingOutput?.clear();
    events.push(...emitPendingSignature(context));
    return events;
  },
  serializeDone(
    streamContext: StreamTransformContext,
    downstreamContext: ClaudeDownstreamContext,
  ): string[] {
    const context = ensureContext(downstreamContext);
    const event: NormalizedStreamEvent = { finishReason: 'stop' };
    flushThinkTagDelta(streamContext.thinkTagParser, event);
    return anthropicMessagesStream.serializeEvent(event, streamContext, context);
  },
  pullSseEvents(buffer: string) {
    return pullSseEventsWithDone(buffer);
  },
  consumeAnthropicSseEvent,
  serializeUpstreamFinalAsStream(
    payload: unknown,
    modelName: string,
    fallbackText: string,
    normalizeFinal: (payload: unknown, modelName: string, fallbackText?: string) => NormalizedFinalResponse,
    streamContext: StreamTransformContext,
    downstreamContext: ClaudeDownstreamContext,
  ) {
    return serializeAnthropicUpstreamFinalAsStream(
      payload,
      modelName,
      fallbackText,
      normalizeFinal,
      streamContext,
      downstreamContext,
    );
  },
};
