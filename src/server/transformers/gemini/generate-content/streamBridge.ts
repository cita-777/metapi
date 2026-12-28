import { unwrapGeminiCliPayload } from './cliBridge.js';
import { applyGeminiUsageSummary } from './usage.js';
import {
  allocateGeminiCallId, normalizeGeminiCandidate, normalizeStopReason, orderedContentBlocks,
  type NormalizedStreamEvent, type StreamTransformContext,
} from '../../shared/normalized.js';
import { consumeThinkTaggedText, flushThinkTagDelta } from '../../shared/thinkTagParser.js';
import { asNonEmptyString, isRecord } from '../../../shared/values.js';
import {
  applyGeminiGenerateContentAggregate,
  createGeminiGenerateContentAggregateState,
  indexedGeminiCandidates,
  type GeminiGenerateContentAggregateState,
} from './aggregator.js';
import { serializeGeminiGenerateContentAggregateResponse } from './responseBridge.js';

type ParsedSsePayloads = {
  events: unknown[];
  lines: string[];
  rest: string;
  error?: string;
  malformed?: boolean;
};

type GeminiGenerateContentStreamFormat = 'sse' | 'json';

type ParsedGeminiStreamPayload = {
  format: GeminiGenerateContentStreamFormat;
  events: unknown[];
  lines?: string[];
  rest: string;
};

type AppliedGeminiStreamPayloads = ParsedGeminiStreamPayload & {
  state: GeminiGenerateContentAggregateState;
};

function serializeSsePayload(payload: unknown): string {
  return `data: ${JSON.stringify(payload)}\n\n`;
}

type ResponseEnvelope = { upstream: boolean; downstream: boolean };

function parseSsePayloads(buffer: string, envelope?: ResponseEnvelope, eof = false): ParsedSsePayloads {
  const events: unknown[] = [];
  const lines: string[] = [];
  let cursor = 0;
  let error: string | undefined;
  let malformed = false;

  while (cursor < buffer.length) {
    const boundaryMatch = /\r?\n\r?\n/.exec(buffer.slice(cursor));
    if (!boundaryMatch && !eof) break;

    const boundary = boundaryMatch ? cursor + boundaryMatch.index : buffer.length;
    const block = buffer.slice(cursor, boundary);
    const end = boundary + (boundaryMatch?.[0].length ?? 0);
    lines.push(buffer.slice(cursor, end));
    cursor = end;

    if (!block.trim()) continue;
    const fields = block.split(/\r?\n/);
    const errorEvent = fields.some((line) => /^event:\s*error\s*$/.test(line));
    const data = fields
      .filter((line) => line.startsWith('data:'))
      .map((line) => line.slice(5).trimStart())
      .join('\n')
      .trim();

    if (!data || data === '[DONE]') {
      if (errorEvent) error ??= 'Gemini upstream stream failed';
      continue;
    }

    try {
      const raw: unknown = JSON.parse(data);
      const event = envelope?.upstream ? unwrapGeminiCliPayload(raw) : raw;
      events.push(event);
      const failure = getGeminiStreamError(parseJsonArrayPayload(event));
      if (errorEvent || failure) {
        const message = isRecord(event) ? asNonEmptyString(event.message) : undefined;
        error ??= failure ?? message ?? 'Gemini upstream stream failed';
        // 错误本身是独立的协议事件，保留事件名和原始数据，不再包一层 response。
        if (event === raw) continue;
      }
      // 只在两端封装不同的情况下改写数据块，记账始终读取内层事件。
      if (envelope && envelope.upstream !== envelope.downstream) {
        lines[lines.length - 1] = serializeSsePayload(envelope.downstream ? { response: event } : event);
      }
    } catch {
      if (errorEvent) error ??= 'Gemini upstream stream failed';
      if (data.startsWith('{') || data.startsWith('[')) malformed = true;
    }
  }

  return {
    events,
    lines,
    rest: buffer.slice(cursor),
    ...(error ? { error } : {}),
    ...(malformed ? { malformed } : {}),
  };
}

function parseJsonArrayPayload(payload: unknown): unknown[] {
  if (Array.isArray(payload)) return payload;
  if (isRecord(payload)) return [payload];
  return [];
}

function parseGeminiStreamPayload(
  payload: unknown,
  contentType?: string | null,
): ParsedGeminiStreamPayload {
  if (geminiGenerateContentStream.isSseContentType(contentType)) {
    const parsed = parseSsePayloads(String(payload ?? ''));
    return {
      format: 'sse',
      events: parsed.events,
      lines: parsed.lines,
      rest: parsed.rest,
    };
  }

  if (typeof payload === 'string') {
    const trimmed = payload.trim();
    if (trimmed) {
      try {
        const parsedJson = JSON.parse(trimmed);
        return {
          format: 'json',
          events: parseJsonArrayPayload(parsedJson),
          rest: '',
        };
      } catch {
        const parsed = parseSsePayloads(payload);
        return {
          format: 'sse',
          events: parsed.events,
          rest: parsed.rest,
        };
      }
    }
    return {
      format: 'json',
      events: [],
      rest: '',
    };
  }

  return {
    format: 'json',
    events: parseJsonArrayPayload(payload),
    rest: '',
  };
}

function applyParsedPayloadToAggregate(
  state: GeminiGenerateContentAggregateState,
  parsed: ParsedGeminiStreamPayload,
): AppliedGeminiStreamPayloads {
  for (const event of parsed.events) {
    applyGeminiGenerateContentAggregate(state, event);
  }

  return {
    ...parsed,
    state,
  };
}

function applyJsonPayloadToAggregate(
  state: GeminiGenerateContentAggregateState,
  payload: unknown,
): GeminiGenerateContentAggregateState {
  applyParsedPayloadToAggregate(state, parseGeminiStreamPayload(payload, 'application/json'));
  return state;
}

function applySsePayloadsToAggregate(
  state: GeminiGenerateContentAggregateState,
  buffer: string,
  envelope?: ResponseEnvelope,
): AppliedGeminiStreamPayloads {
  return applyParsedPayloadToAggregate(state, { format: 'sse', ...parseSsePayloads(buffer, envelope) });
}

// 原生转发只保留每个候选的结束标记和用量，避免随回答长度累积正文。
function createStreamState() {
  return {
    usage: {} as GeminiGenerateContentAggregateState['usage'],
    completion: {
      candidates: new Map<number, boolean>(),
      blocked: false,
      malformed: false,
      error: undefined as string | undefined,
    },
  };
}

type GeminiStreamState = ReturnType<typeof createStreamState>;
type GeminiUsageState = Pick<GeminiStreamState, 'usage'> & Partial<Pick<GeminiStreamState, 'completion'>>;

function observeCandidates(
  completion: GeminiStreamState['completion'],
  candidates: unknown[],
  finishField: 'finishReason' | 'finish_reason',
) {
  for (const [index, candidate] of indexedGeminiCandidates(candidates)) {
    if (!completion.candidates.get(index)) completion.candidates.set(index, !!asNonEmptyString(candidate[finishField]));
  }
}

function hasBlockingFeedback(feedback: unknown): boolean {
  if (!isRecord(feedback)) return false;
  if (asNonEmptyString(feedback.blockReason) || asNonEmptyString(feedback.blockReasonMessage)) return true;
  return Array.isArray(feedback.safetyRatings)
    && feedback.safetyRatings.some((rating) => isRecord(rating) && rating.blocked === true);
}

function observePayload(state: GeminiUsageState, payload: unknown): void {
  const { completion } = state;
  for (const item of parseJsonArrayPayload(payload)) {
    applyGeminiUsageSummary(state.usage, item);
    if (!completion || !isRecord(item)) continue;
    completion.error ??= getGeminiStreamError([item]);
    completion.blocked ||= hasBlockingFeedback(item.promptFeedback);
    if (Array.isArray(item.candidates)) observeCandidates(completion, item.candidates, 'finishReason');
  }
}

function getStreamFailure({ completion }: GeminiStreamState): string | undefined {
  if (completion.error) return completion.error;
  const complete = completion.candidates.size
    ? !Array.from(completion.candidates.values()).includes(false)
    : completion.blocked;
  if (!complete) return 'Gemini upstream stream closed before all candidates received a finishReason';
  if (completion.malformed) return 'Malformed Gemini upstream stream event';
}

function consumeUpstreamSseBuffer(
  state: GeminiUsageState,
  buffer: string,
  envelope?: ResponseEnvelope,
  eof = false,
): ParsedSsePayloads {
  const parsed = parseSsePayloads(buffer, envelope, eof);
  if (state.completion) {
    state.completion.error ??= parsed.error;
    state.completion.malformed ||= !!parsed.malformed;
  }
  for (const event of parsed.events) observePayload(state, event);
  return parsed;
}

async function readUpstreamSse(input: {
  reader?: ReadableStreamDefaultReader<Uint8Array>;
  state: GeminiStreamState;
  envelope: ResponseEnvelope;
  write?: (line: string) => void;
  capture?: (text: string) => void;
  aggregate?: GeminiGenerateContentAggregateState;
}) {
  const { reader, state, envelope } = input;
  if (!reader) return;
  const decoder = new TextDecoder();
  let rest = '';
  try {
    while (true) {
      const { done, value } = await reader.read();
      const text = decoder.decode(value, { stream: !done });
      input.capture?.(text);
      const parsed = consumeUpstreamSseBuffer(state, rest + text, envelope, done);
      rest = parsed.rest;
      if (input.aggregate) {
        for (const event of parsed.events) applyGeminiGenerateContentAggregate(input.aggregate, event);
      }
      if (input.write) for (const line of parsed.lines) input.write(line);
      if (done || state.completion.error) break;
    }
  } catch (error) {
    // 读取中断时不再写出。已完整到达但没有分隔空行的用量仍属于本次尝试。
    if (rest) consumeUpstreamSseBuffer(state, rest + decoder.decode(), envelope, true);
    throw error;
  } finally {
    await reader.cancel().catch(() => undefined);
    reader.releaseLock();
  }
}

export function getGeminiStreamError(events: unknown[]): string | undefined {
  for (const event of events) {
    if (!isRecord(event)) continue;
    if (isRecord(event.error)) return asNonEmptyString(event.error.message) ?? 'Gemini upstream stream failed';
    const message = asNonEmptyString(event.error);
    if (message) return message;
  }
}

function serializeAggregateJsonPayload(
  payload: GeminiGenerateContentAggregateState | unknown,
): unknown {
  return serializeGeminiGenerateContentAggregateResponse(payload);
}

function serializeAggregateSsePayload(
  payload: GeminiGenerateContentAggregateState | unknown,
): string {
  return serializeSsePayload(serializeAggregateJsonPayload(payload));
}

function serializeAggregatePayload(
  payload: GeminiGenerateContentAggregateState | unknown,
  format: GeminiGenerateContentStreamFormat = 'json',
): unknown {
  return format === 'sse'
    ? serializeAggregateSsePayload(payload)
    : serializeAggregateJsonPayload(payload);
}

function serializeAggregateForDownstream(aggregate: unknown, downstream: boolean) {
  const response = serializeAggregateJsonPayload(aggregate);
  return downstream ? { response } : response;
}

// 完整 JSON 对象与流的 JSON 数组分别处理。整包对象可以省略候选的结束原因。
function resolveUpstreamJson(state: GeminiStreamState, payload: unknown, envelope: ResponseEnvelope, aggregate: boolean) {
  const result = serializeUpstreamJsonPayload(state, payload, true, envelope);
  const inner = envelope.downstream ? unwrapGeminiCliPayload(result) : result;
  if (!Array.isArray(inner)) {
    const { error, candidates, blocked } = state.completion;
    return { payload: result, failure: error, empty: !error && !candidates.size && !blocked };
  }
  const failure = getStreamFailure(state);
  const frames = envelope.upstream && envelope.downstream ? inner.map(unwrapGeminiCliPayload) : inner;
  return {
    payload: aggregate && !failure ? serializeAggregateForDownstream(frames, envelope.downstream) : result,
    failure, empty: false,
  };
}

// 账户流转 JSON 时兼容没有标注 Content-Type 的 SSE。普通 JSON 解析失败直接报错。
function resolveUpstreamBody(input: {
  raw: string;
  contentType: string | null;
  state: GeminiStreamState;
  envelope: ResponseEnvelope;
  aggregate?: boolean;
  countTokens?: boolean;
}): { payload?: unknown; failure?: string; empty?: boolean; rawJson?: string; sse?: boolean } {
  const { raw, contentType, state, envelope, aggregate } = input;
  if (aggregate && (geminiGenerateContentStream.isSseContentType(contentType) || /^\s*(?:data:|event:|id:|:)/.test(raw))) {
    const { events } = consumeUpstreamSseBuffer(state, raw, envelope, true);
    const failure = getStreamFailure(state);
    return { sse: true, payload: failure ? undefined : serializeAggregateForDownstream(events, envelope.downstream), failure };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return { failure: 'Invalid Gemini upstream JSON' };
  }
  if (input.countTokens) return { payload: envelope.upstream ? unwrapGeminiCliPayload(parsed) : parsed };
  const result = resolveUpstreamJson(state, parsed, envelope, !!aggregate);
  return { ...result, rawJson: result.empty && result.payload === parsed ? raw : undefined };
}

function serializeUpstreamJsonPayload(
  state: GeminiUsageState,
  payload: unknown,
  streamAction = false,
  envelope?: ResponseEnvelope,
): unknown {
  // 整段 JSON 无需重建。内部流可能是逐帧包装的数组，也可能只在数组外包装一次。
  if (envelope?.upstream && streamAction && Array.isArray(payload)
      && payload.some((event) => isRecord(event) && event.response !== undefined)) {
    const events = payload.map(unwrapGeminiCliPayload);
    observePayload(state, events);
    return envelope.downstream ? payload : events;
  }
  const inner = envelope?.upstream ? unwrapGeminiCliPayload(payload) : payload;
  observePayload(state, inner);
  if (envelope?.downstream) return inner === payload ? { response: inner } : payload;
  return inner;
}

// 在原始候选完成判定和计量之后再转增量，避免把转换器生成的标记当成上游证据。
export function createGeminiStreamNormalizer(context: StreamTransformContext) {
  const tools = new Map<string, { index: number; arguments: string }>();
  const usedIds = new Set<string>();
  let nextIndex = 0;
  let started = false;
  return (payload: unknown, confirmed: boolean): NormalizedStreamEvent[] => {
    const frame = serializeGeminiGenerateContentAggregateResponse(payload);
    const candidate = Array.isArray(frame.candidates) ? frame.candidates[0] : undefined;
    const chunk = normalizeGeminiCandidate(frame, context.model, 'chunk');
    // 先为本帧预留未用过的显式 ID。早先分给其他调用的 ID 已经交付，不能再转给后到的调用。
    const reserved = chunk.toolCalls.map(({ id }) => {
      if (!id || usedIds.has(id)) return undefined;
      usedIds.add(id);
      return id;
    });
    context.model = chunk.model;
    const events: NormalizedStreamEvent[] = [];
    if (chunk.reasoningContent) events.push({ reasoningDelta: chunk.reasoningContent });
    for (const block of orderedContentBlocks(chunk)) {
      if (block.type === 'text') {
        const parsed = consumeThinkTaggedText(context.thinkTagParser, block.text);
        events.push({ contentDelta: parsed.content || undefined, reasoningDelta: parsed.reasoning || undefined });
        continue;
      }
      const tail: NormalizedStreamEvent = {};
      if (flushThinkTagDelta(context.thinkTagParser, tail)) events.push(tail);
      const call = chunk.toolCalls[block.index];
      // Gemini 每个无 ID 的完整 part 都是独立调用，不能用帧内位置或工具名续写。
      const key = call.id ? `${candidate?.index ?? 0}:${call.id}` : undefined;
      const previous = key ? tools.get(key) : undefined;
      const index = previous?.index ?? nextIndex++;
      const argumentsDelta = previous && call.arguments.startsWith(previous.arguments)
        ? call.arguments.slice(previous.arguments.length) : call.arguments;
      if (key) tools.set(key, { index, arguments: call.arguments });
      if (previous && !argumentsDelta) continue;
      events.push({ toolCallDeltas: [{
        index, argumentsDelta,
        ...(!previous && { id: reserved[block.index] ?? allocateGeminiCallId(usedIds, `call_gemini_${index}`), name: call.name }),
      }] });
    }
    if (!events.length) events.push({});
    if (!started) {
      context.id = chunk.id;
      events[0].role = 'assistant';
      started = true;
    }
    const reason = asNonEmptyString(candidate?.finishReason)?.toUpperCase();
    if (confirmed && reason) {
      const last = events[events.length - 1];
      if (reason === 'RECITATION') last.finishReason = 'content_filter';
      else if (reason === 'FUNCTION_CALL' || (nextIndex && reason === 'STOP')) last.finishReason = 'tool_calls';
      else last.finishReason = normalizeStopReason(reason) ?? 'stop';
      flushThinkTagDelta(context.thinkTagParser, last);
    }
    return events;
  };
}

export const geminiGenerateContentStream = {
  isSseContentType(contentType: string | null | undefined): boolean {
    return (contentType || '').toLowerCase().includes('text/event-stream');
  },

  parseJsonArrayPayload,
  parseGeminiStreamPayload,
  parseSsePayloads,
  serializeSsePayload,
  serializeAggregateJsonPayload,
  serializeAggregatePayload,
  serializeAggregateSsePayload,
  serializeUpstreamJsonPayload,
  resolveUpstreamBody,
  serializeAggregateForDownstream,
  applyParsedPayloadToAggregate,
  applyJsonPayloadToAggregate,
  applySsePayloadsToAggregate,
  consumeUpstreamSseBuffer,
  createStreamState,
  observeCandidates,
  observePayload,
  getStreamFailure,
  readUpstreamSse,
  getStreamError: getGeminiStreamError,

  createAggregateState(): GeminiGenerateContentAggregateState {
    return createGeminiGenerateContentAggregateState();
  },

  applyAggregate(state: GeminiGenerateContentAggregateState, payload: unknown): GeminiGenerateContentAggregateState {
    return applyGeminiGenerateContentAggregate(state, payload);
  },
};

export {
  applyParsedPayloadToAggregate,
  applyJsonPayloadToAggregate,
  applySsePayloadsToAggregate,
  parseGeminiStreamPayload,
  parseJsonArrayPayload,
  parseSsePayloads,
  serializeAggregateJsonPayload,
  serializeAggregatePayload,
  serializeAggregateSsePayload,
  serializeUpstreamJsonPayload,
  serializeSsePayload,
  consumeUpstreamSseBuffer,
};
export type {
  AppliedGeminiStreamPayloads,
  GeminiGenerateContentStreamFormat,
  ParsedGeminiStreamPayload,
  ParsedSsePayloads,
};
