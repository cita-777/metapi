import { unwrapGeminiCliPayload } from './cliBridge.js';
import { isRecord } from '../../../shared/values.js';
import {
  applyGeminiGenerateContentAggregate,
  applyGeminiUsageSummary,
  createGeminiGenerateContentAggregateState,
  type GeminiGenerateContentAggregateState,
} from './aggregator.js';
import { serializeGeminiGenerateContentAggregateResponse } from './responseBridge.js';

type ParsedSsePayloads = {
  events: unknown[];
  lines: string[];
  rest: string;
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

function parseSsePayloads(buffer: string, envelope?: ResponseEnvelope): ParsedSsePayloads {
  const events: unknown[] = [];
  const lines: string[] = [];
  let cursor = 0;

  while (cursor < buffer.length) {
    const boundaryMatch = /\r?\n\r?\n/.exec(buffer.slice(cursor));
    if (!boundaryMatch) break;

    const boundary = cursor + boundaryMatch.index;
    const block = buffer.slice(cursor, boundary);
    const rawBlock = buffer.slice(cursor, boundary + boundaryMatch[0].length);
    cursor = boundary + boundaryMatch[0].length;

    if (!block.trim()) continue;
    lines.push(rawBlock);

    const data = block
      .replace(/\r\n/g, '\n')
      .split('\n')
      .filter((line) => line.startsWith('data:'))
      .map((line) => line.slice(5).trimStart())
      .join('\n')
      .trim();

    if (!data || data === '[DONE]') continue;

    try {
      const raw: unknown = JSON.parse(data);
      const event = envelope?.upstream ? unwrapGeminiCliPayload(raw) : raw;
      events.push(event);
      // 只在两端封装不同的情况下改写数据块，记账始终读取内层事件。
      if (envelope && envelope.upstream !== envelope.downstream) {
        const wrap = envelope.downstream && !(isRecord(event) && event.error);
        lines[lines.length - 1] = serializeSsePayload(wrap ? { response: event } : event);
      }
    } catch {
      // Ignore malformed event payloads so aggregation remains tolerant.
    }
  }

  return {
    events,
    lines,
    rest: buffer.slice(cursor),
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

type GeminiUsageState = Pick<GeminiGenerateContentAggregateState, 'usage'>;

function observeUsage(state: GeminiUsageState, payload: unknown): void {
  for (const item of parseJsonArrayPayload(payload)) applyGeminiUsageSummary(state.usage, item);
}

function consumeUpstreamSseBuffer(
  state: GeminiUsageState,
  buffer: string,
  envelope?: ResponseEnvelope,
): ParsedSsePayloads {
  const parsed = parseSsePayloads(buffer, envelope);
  for (const event of parsed.events) observeUsage(state, event);
  return parsed;
}

export function getGeminiStreamError(events: unknown[]): string | undefined {
  for (const event of events) {
    if (isRecord(event) && isRecord(event.error)) {
      return typeof event.error.message === 'string' && event.error.message
        ? event.error.message : 'Gemini upstream stream failed';
    }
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

// 仅在内部端点强制请求流、下游要求单个 JSON 时拼接事件。
function materializeInternalStream(raw: string, contentType: string | null, envelope?: 'gemini-cli'): unknown {
  const parsed = parseGeminiStreamPayload(raw, contentType);
  if (parsed.format === 'json' && parsed.events.length === 1) {
    const inner = unwrapGeminiCliPayload(parsed.events[0]);
    if (!Array.isArray(inner)) return envelope === 'gemini-cli' ? parsed.events[0] : inner;
  }
  if (parsed.rest.trim()) {
    parsed.events.push(...parseSsePayloads(`${parsed.rest}\n\n`).events);
  }
  const response = serializeAggregateJsonPayload(parsed.events.map(unwrapGeminiCliPayload));
  return envelope === 'gemini-cli' ? { response } : response;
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
    observeUsage(state, events);
    return envelope.downstream ? payload : events;
  }
  const inner = envelope?.upstream ? unwrapGeminiCliPayload(payload) : payload;
  observeUsage(state, inner);
  if (envelope?.downstream) return inner === payload ? { response: inner } : payload;
  return inner;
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
  materializeInternalStream,
  applyParsedPayloadToAggregate,
  applyJsonPayloadToAggregate,
  applySsePayloadsToAggregate,
  consumeUpstreamSseBuffer,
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
