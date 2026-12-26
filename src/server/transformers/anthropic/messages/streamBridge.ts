import assert from 'node:assert/strict';
import { asTrimmedString, isRecord, cloneJsonValue, parseJsonSafe } from '../../../shared/values.js';
import { ensureClaudeStartEvents, serializeSse } from '../../shared/streamEvents.js';
import {
  accumulateToolCallDelta,
  createClaudeDownstreamContext,
  toClaudeStopReason,
  createStreamTransformContext,
  normalizeStopReason,
  normalizeUpstreamStreamEvent,
  pullSseEventsWithDone,
  type ClaudeDownstreamContext,
  type NormalizedFinalResponse,
  type NormalizedStreamEvent,
  type StreamTransformContext,
} from '../../shared/normalized.js';
import { cleanAnthropicReasoningSignature } from '../../shared/reasoningTransport.js';
import { type AnthropicExtendedStreamEvent } from './aggregator.js';

type AnthropicStreamPayload = Record<string, unknown>;
type AnthropicMessagesNormalizedFinalResponse = NormalizedFinalResponse & {
  nativeContent?: AnthropicStreamPayload[];
};

type AnthropicBlockKind = 'thinking' | 'text' | 'tool_use' | 'redacted_thinking';

type ExtendedClaudeDownstreamContext = ClaudeDownstreamContext & {
  thinkingBlockIndex?: number | null;
  thinkingSourceIndex?: number | null;
  redactedBlockIndex?: number | null;
  redactedSourceIndex?: number | null;
  textSourceIndex?: number | null;
  pendingSignature?: string | null;
  activeToolSlot?: number | null;
  pendingToolSlots?: Set<number>;
  // 正文前预先检查队首调用。若尚未闭合，保留扫描进度直到该调用开始。
  toolInputScan?: { offset: number; depth: number; inString: boolean; escaped: boolean; closed: boolean };
};

export const ANTHROPIC_RAW_SSE_EVENT_NAMES = new Set([
  'message_start',
  'content_block_start',
  'content_block_delta',
  'content_block_stop',
  'message_delta',
  'message_stop',
  'ping',
  'error',
]);

function buildAnthropicFinalContentBlocks(
  normalizedFinal: NormalizedFinalResponse,
): AnthropicStreamPayload[] {
  const anthropicNormalized = normalizedFinal as AnthropicMessagesNormalizedFinalResponse;
  if (anthropicNormalized.nativeContent?.length) {
    return anthropicNormalized.nativeContent.map((block) => {
      const cloned = cloneJsonValue(block);
      const blockType = asTrimmedString(cloned.type).toLowerCase();
      if (blockType === 'thinking') {
        const signature = cleanAnthropicReasoningSignature(cloned.signature);
        if (signature) cloned.signature = signature;
        else delete cloned.signature;
      }
      return cloned;
    });
  }

  const contentBlocks: AnthropicStreamPayload[] = [];
  const cleanSignature = cleanAnthropicReasoningSignature(normalizedFinal.reasoningSignature);
  if (normalizedFinal.reasoningContent || cleanSignature) {
    const thinkingBlock: AnthropicStreamPayload = {
      type: 'thinking',
      thinking: normalizedFinal.reasoningContent,
    };
    if (cleanSignature) thinkingBlock.signature = cleanSignature;
    contentBlocks.push(thinkingBlock);
  }
  if (normalizedFinal.redactedReasoningContent) {
    contentBlocks.push({
      type: 'redacted_thinking',
      data: normalizedFinal.redactedReasoningContent,
    });
  }
  if (normalizedFinal.content) {
    contentBlocks.push({
      type: 'text',
      text: normalizedFinal.content,
    });
  }
  for (const [index, toolCall] of normalizedFinal.toolCalls.entries()) {
    contentBlocks.push({
      type: 'tool_use',
      id: toolCall.id || `toolu_${index}`,
      name: toolCall.name || `tool_${index}`,
      input: (() => {
        try {
          return toolCall.arguments ? JSON.parse(toolCall.arguments) : {};
        } catch {
          return { value: toolCall.arguments };
        }
      })(),
    });
  }

  if (contentBlocks.length <= 0) {
    contentBlocks.push({
      type: 'text',
      text: '',
    });
  }
  return contentBlocks;
}

function serializeToolInputDelta(input: unknown): string | null {
  if (input === undefined) return null;
  if (typeof input === 'string') return input;
  return JSON.stringify(input);
}

export function isAnthropicRawSseEventName(value: unknown): value is string {
  return typeof value === 'string' && ANTHROPIC_RAW_SSE_EVENT_NAMES.has(value);
}

export function serializeAnthropicRawSseEvent(event: string, data: string): string {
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

export function syncAnthropicRawStreamStateFromEvent(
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

function closeActiveToolBlock(context: ExtendedClaudeDownstreamContext): string[] {
  if (context.activeToolSlot == null) return [];
  const block = context.toolBlocks[context.activeToolSlot];
  assert(block);
  block.open = false;
  context.activeToolSlot = null;
  context.toolInputScan = undefined;
  return [serializeSse('content_block_stop', {
    type: 'content_block_stop',
    index: block.contentIndex,
  })];
}

function emitPendingSignatureAsThinkingBlock(
  context: ExtendedClaudeDownstreamContext,
): string[] {
  if (!context.pendingSignature) return [];
  const events = ensureThinkingBlockStart(context);
  events.push(...emitPendingSignature(context));
  events.push(...closeThinkingBlock(context));
  return events;
}

function normalizeBlockIndex(value: unknown): number | null {
  if (typeof value !== 'number' || !Number.isFinite(value)) return null;
  return Math.max(0, Math.trunc(value));
}

function allocateContentIndex(
  context: ExtendedClaudeDownstreamContext,
  preferredIndex?: number | null,
): number {
  if (preferredIndex != null) {
    if (context.nextContentBlockIndex <= preferredIndex) {
      context.nextContentBlockIndex = preferredIndex + 1;
    }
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
  context.textSourceIndex = index;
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
  context.thinkingSourceIndex = index;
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
  context.redactedSourceIndex = index;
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
  return [
    ...closeRedactedBlock(context),
    ...closeTextBlock(context),
    ...closeThinkingBlock(context),
    serializeSse('content_block_start', {
      type: 'content_block_start',
      index: block.contentIndex,
      content_block: { type: 'tool_use', id: block.id, name: block.name, input: {} },
    }),
    ...emitToolInput(block.contentIndex, call.arguments),
  ];
}

function hasCompleteToolInput(context: ExtendedClaudeDownstreamContext, args: string, delta = ''): boolean {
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
        return char === '}' && isRecord(parseJsonSafe(args));
      }
    }
  }
  return false;
}

function drainPendingTools(
  stream: StreamTransformContext,
  context: ExtendedClaudeDownstreamContext,
  mode: 'advance' | 'beforeText' | 'finish',
  delta = '',
): string[] {
  const pending = context.pendingToolSlots;
  const closing = mode !== 'advance';
  if (!pending?.size) return closing ? closeActiveToolBlock(context) : [];
  const events: string[] = [];
  for (const slot of pending) {
    if (mode === 'advance' && context.activeToolSlot != null) {
      const args = stream.toolCalls[context.activeToolSlot]?.arguments;
      if (!args || !hasCompleteToolInput(context, args, delta)) break;
    }
    events.push(...closeActiveToolBlock(context));
    if (mode === 'beforeText') {
      // 完整调用仍在正文之前输出。遇到未收全的调用时，连同后面的调用一起保留。
      const args = stream.toolCalls[slot]?.arguments;
      if (!args || !hasCompleteToolInput(context, args)) break;
    }
    pending.delete(slot);
    events.push(...startToolBlock(stream, context, slot));
  }
  if (closing) events.push(...closeActiveToolBlock(context));
  return events;
}

function emitToolDeltas(
  stream: StreamTransformContext,
  context: ExtendedClaudeDownstreamContext,
  deltas: NonNullable<NormalizedStreamEvent['toolCallDeltas']>,
  preferredIndex: number | null,
  deferStart: boolean,
): string[] {
  const events: string[] = [];
  for (const delta of deltas) {
    const slot = accumulateToolCallDelta(stream, delta);
    const block = context.toolBlocks[slot];
    if (block) {
      if (!block.open) continue;
      events.push(...emitToolInput(block.contentIndex, delta.argumentsDelta));
    } else if (!deferStart && context.activeToolSlot == null && !context.pendingToolSlots?.size) {
      events.push(...startToolBlock(stream, context, slot, preferredIndex));
    } else {
      // 参数已在 stream.toolCalls 中，队列只记录尚未开始的调用顺序。
      const pending = context.pendingToolSlots ??= new Set();
      const alreadyWaiting = pending.size > 0;
      pending.add(slot);
      if (alreadyWaiting && context.activeToolSlot != null) continue;
    }
    if (!deferStart && context.pendingToolSlots?.size) {
      const activeDelta = context.activeToolSlot === slot ? delta.argumentsDelta : undefined;
      events.push(...drainPendingTools(stream, context, 'advance', activeDelta));
    }
  }
  return events;
}

function isMatchingBlockIndex(
  targetIndex: number,
  contentIndex: number | null | undefined,
  sourceIndex: number | null | undefined,
): boolean {
  return (sourceIndex ?? contentIndex) === targetIndex;
}

function handleExplicitBlockStart(
  kind: AnthropicBlockKind,
  sourceIndex: number | null,
  context: ExtendedClaudeDownstreamContext,
): string[] {
  if (kind === 'thinking') {
    return [
      ...closeRedactedBlock(context),
      ...closeActiveToolBlock(context),
      ...closeTextBlock(context),
      ...ensureThinkingBlockStart(context, sourceIndex),
    ];
  }

  if (kind === 'text') {
    return [
      ...closeRedactedBlock(context),
      ...closeActiveToolBlock(context),
      ...closeThinkingBlock(context),
      ...ensureTextBlockStart(context, sourceIndex),
    ];
  }

  return [];
}

function buildDoneEvents(
  streamContext: StreamTransformContext,
  context: ExtendedClaudeDownstreamContext,
  finishReason?: string | null,
): string[] {
  if (context.doneSent) return [];

  const events = [
    ...ensureClaudeStartEvents(streamContext, context),
    ...closeTextBlock(context),
    ...closeThinkingBlock(context),
    ...closeRedactedBlock(context),
    ...drainPendingTools(streamContext, context, 'finish'),
    ...emitPendingSignatureAsThinkingBlock(context),
    serializeSse('message_delta', {
      type: 'message_delta',
      delta: {
        stop_reason: toClaudeStopReason(finishReason),
        stop_sequence: null,
      },
      usage: {
        output_tokens: 0,
      },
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
  const contentBlocks = buildAnthropicFinalContentBlocks(normalizedFinal);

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
      lines.push(...anthropicMessagesStream.serializeEvent(
        {
          toolCallDeltas: [{
            index,
            id: asTrimmedString(block.id) || undefined,
            name: asTrimmedString(block.name) || undefined,
            ...(argumentsDelta !== null ? { argumentsDelta } : {}),
          }],
        },
        streamContext,
        downstreamContext,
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
  context: StreamTransformContext,
  fallbackModel: string,
): AnthropicExtendedStreamEvent | null {
  const type = asTrimmedString(payload.type);
  if (!type) return null;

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
    return {
      finishReason: normalizeStopReason(payload.delta.stop_reason ?? payload.stop_reason),
    };
  }

  if (type === 'message_stop') {
    return { done: true };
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
  streamContext: StreamTransformContext,
  downstreamContext: ClaudeDownstreamContext,
  fallbackModel: string,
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

    if (claudeEventName) {
      syncAnthropicRawStreamStateFromEvent(
        claudeEventName,
        parsedPayload,
        streamContext,
        context,
      );
      return {
        handled: true,
        lines: [serializeAnthropicRawSseEvent(claudeEventName, eventBlock.data)],
        done: context.doneSent,
        parsedPayload,
      };
    }
  }

  return {
    handled: false,
    lines: [],
    done: false,
    parsedPayload,
  };
}

export const anthropicMessagesStream = {
  createContext(modelName: string): StreamTransformContext {
    return createStreamTransformContext(modelName);
  },
  createDownstreamContext(): ClaudeDownstreamContext {
    return ensureContext(createClaudeDownstreamContext());
  },
  normalizeEvent(payload: unknown, context: StreamTransformContext, modelName: string): AnthropicExtendedStreamEvent {
    if (isRecord(payload)) {
      const anthropicEvent = normalizeAnthropicRawEvent(payload, context, modelName);
      if (anthropicEvent) return anthropicEvent;
    }
    return normalizeUpstreamStreamEvent(payload, context, modelName) as AnthropicExtendedStreamEvent;
  },
  serializeEvent(
    event: NormalizedStreamEvent,
    streamContext: StreamTransformContext,
    downstreamContext: ClaudeDownstreamContext,
  ): string[] {
    const context = ensureContext(downstreamContext);
    const anthropicEvent = event as AnthropicExtendedStreamEvent;
    const events: string[] = [];
    const startBlock = anthropicEvent.anthropic?.startBlock;
    const normalizedStartIndex = normalizeBlockIndex(startBlock?.index);

    const needsStart = (
      event.role === 'assistant'
      || !!event.contentDelta
      || !!event.reasoningDelta
      || event.toolCallDeltas?.length
      || !!anthropicEvent.anthropic
      || !!event.finishReason
      || !!event.done
    );
    if (needsStart) {
      events.push(...ensureClaudeStartEvents(streamContext, context));
    }

    if (startBlock && startBlock.kind !== 'redacted_thinking') {
      events.push(...handleExplicitBlockStart(startBlock.kind, normalizedStartIndex, context));
    }

    const signatureDelta = anthropicEvent.anthropic?.signatureDelta ?? event.reasoningSignature;
    const cleanSignatureDelta = cleanAnthropicReasoningSignature(signatureDelta);
    if (cleanSignatureDelta) {
      bufferPendingSignature(context, cleanSignatureDelta);
    }

    // 混合帧先续写已打开的调用，暂缓切换，避免同帧的思考或正文截断下一调用。
    const hasContent = !!(anthropicEvent.anthropic?.redactedThinkingData || event.reasoningDelta || event.contentDelta);
    const hadPendingTools = !!context.pendingToolSlots?.size;
    if (event.toolCallDeltas?.length) {
      events.push(...emitToolDeltas(streamContext, context, event.toolCallDeltas, normalizedStartIndex, hasContent));
    }

    if (anthropicEvent.anthropic?.redactedThinkingData) {
      events.push(...closeActiveToolBlock(context));
      events.push(...closeTextBlock(context));
      events.push(...closeThinkingBlock(context));
      events.push(...ensureRedactedBlockStart(
        context,
        anthropicEvent.anthropic.redactedThinkingData,
        normalizedStartIndex,
      ));
    }

    if (event.reasoningDelta) {
      events.push(...closeRedactedBlock(context));
      events.push(...closeActiveToolBlock(context));
      events.push(...closeTextBlock(context));
      events.push(...ensureThinkingBlockStart(context, normalizedStartIndex));
      assert(context.thinkingBlockIndex != null);
      events.push(serializeSse('content_block_delta', {
        type: 'content_block_delta',
        index: context.thinkingBlockIndex,
        delta: {
          type: 'thinking_delta',
          thinking: event.reasoningDelta,
        },
      }));
    }

    if (event.contentDelta) {
      events.push(...closeRedactedBlock(context));
      events.push(...drainPendingTools(streamContext, context, 'beforeText'));
      events.push(...closeThinkingBlock(context));
      events.push(...ensureTextBlockStart(context, normalizedStartIndex));
      assert(context.textBlockIndex !== null);
      events.push(serializeSse('content_block_delta', {
        type: 'content_block_delta',
        index: context.textBlockIndex,
        delta: {
          type: 'text_delta',
          text: event.contentDelta,
        },
      }));
    }

    // 本帧新建的队列可以开始输出。已有队列等工具流恢复，避免在连续的思考或正文之间打开队首。
    if (hasContent && !hadPendingTools && context.pendingToolSlots?.size) {
      events.push(...drainPendingTools(streamContext, context, 'advance'));
    }

    if (
      anthropicEvent.anthropic?.stopBlockIndex !== undefined
      && anthropicEvent.anthropic.stopBlockIndex !== null
    ) {
      const targetIndex = anthropicEvent.anthropic.stopBlockIndex;
      if (isMatchingBlockIndex(targetIndex, context.thinkingBlockIndex, context.thinkingSourceIndex)) {
        events.push(...closeThinkingBlock(context));
      }
      if (isMatchingBlockIndex(targetIndex, context.textBlockIndex, context.textSourceIndex)) {
        events.push(...closeTextBlock(context));
      }
      if (isMatchingBlockIndex(targetIndex, context.redactedBlockIndex, context.redactedSourceIndex)) {
        events.push(...closeRedactedBlock(context));
      }
      if (context.activeToolSlot === targetIndex) {
        events.push(...closeActiveToolBlock(context));
      }
    }

    if (event.finishReason || event.done) {
      events.push(...buildDoneEvents(streamContext, context, event.finishReason));
    }

    return events;
  },
  serializeDone(
    streamContext: StreamTransformContext,
    downstreamContext: ClaudeDownstreamContext,
  ): string[] {
    const context = ensureContext(downstreamContext);
    return buildDoneEvents(streamContext, context, 'stop');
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
