import { isNonNullObject, isRecord } from '../../shared/values.js';
import { collectResponsesSnapshot, getResponsesStreamFailureMessage } from '../../transformers/openai/responses/aggregator.js';
import { openAiResponsesTransformer } from '../../transformers/openai/responses/index.js';
import { pullSseEventsWithDone } from '../../transformers/shared/streamEvents.js';
import { classifyResponsesStreamEvent } from '../../transformers/shared/protocolLifecycle.js';
import { hasProxyUsagePayload, mergeProxyUsage, parseProxyUsage } from '../../services/proxyUsageParser.js';
import { readRuntimeResponseText, type RuntimeResponse } from '../executors/types.js';

type ResponsesTerminalStatus = 'completed' | 'incomplete';

function parseResponsesSsePayload(data: string): Record<string, unknown> | null {
  try {
    const parsed = JSON.parse(data);
    return isNonNullObject(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function rememberStreamResponseEnvelope(
  streamContext: ReturnType<typeof openAiResponsesTransformer.createStreamContext>,
  payload: Record<string, unknown>,
): void {
  const responsePayload = isNonNullObject(payload.response) ? payload.response : payload;
  if (typeof responsePayload.id === 'string' && responsePayload.id.trim().length > 0) {
    streamContext.id = responsePayload.id;
  }
  if (typeof responsePayload.model === 'string' && responsePayload.model.trim().length > 0) {
    streamContext.model = responsePayload.model;
  }
  const createdAt = (
    typeof responsePayload.created_at === 'number' && Number.isFinite(responsePayload.created_at)
      ? responsePayload.created_at
      : (typeof responsePayload.created === 'number' && Number.isFinite(responsePayload.created)
        ? responsePayload.created
        : null)
  );
  if (createdAt !== null) {
    streamContext.created = createdAt;
  }
}

export function looksLikeResponsesSseText(rawText: string): boolean {
  const { events, rest } = pullSseEventsWithDone(rawText, true);
  if (events.length === 0 || rest.trim().length > 0) return false;
  return events.some((event) => {
    if (event.data === '[DONE]') return true;
    if (event.event === 'error' || event.event.startsWith('response.')) return true;
    const payload = parseResponsesSsePayload(event.data);
    const payloadType = typeof payload?.type === 'string' ? payload.type : '';
    return payloadType === 'error' || payloadType.startsWith('response.');
  });
}

export function createSingleChunkStreamReader(rawText: string): {
  read(): Promise<{ done: boolean; value?: Uint8Array }>;
  cancel(reason?: unknown): Promise<unknown>;
  releaseLock(): void;
} {
  const chunk = Buffer.from(rawText, 'utf8');
  let done = false;
  return {
    async read() {
      if (done) return { done: true };
      done = true;
      return { done: false, value: chunk };
    },
    async cancel() {
      done = true;
      return undefined;
    },
    releaseLock() {},
  };
}

export function collectResponsesFinalPayloadFromSseText(
  rawText: string,
  modelName: string,
) {
  const { events } = pullSseEventsWithDone(rawText, true);
  const streamContext = openAiResponsesTransformer.createStreamContext(modelName);
  const aggregateState = openAiResponsesTransformer.aggregator.createState(modelName);
  let usage = parseProxyUsage(null);
  let upstreamUsagePresent = false;
  let terminal: { status: ResponsesTerminalStatus; response: Record<string, unknown> } | undefined;
  let failureReason: string | undefined;

  for (const event of events) {
    if (event.data === '[DONE]') continue;
    const payload = parseResponsesSsePayload(event.data);
    if (!payload) continue;

    const payloadType = typeof payload.type === 'string' ? payload.type : '';
    const eventType = payloadType || event.event;
    upstreamUsagePresent ||= hasProxyUsagePayload(payload);
    usage = mergeProxyUsage(usage, parseProxyUsage(payload));
    if (terminal) continue;
    const outcome = classifyResponsesStreamEvent(event, payload);
    if (outcome.isFailureEvent) {
      failureReason = getResponsesStreamFailureMessage(payload);
      break;
    }
    rememberStreamResponseEnvelope(streamContext, payload);
    if (outcome.isCompletedEvent || outcome.isIncompleteEvent) {
      const response = isRecord(payload.response) ? payload.response : payload;
      terminal = { status: outcome.isIncompleteEvent ? 'incomplete' : 'completed', response };
      continue;
    }
    const normalized = eventType.startsWith('response.')
      ? { responsesEventType: eventType, responsesPayload: payloadType ? payload : { ...payload, type: eventType } }
      : openAiResponsesTransformer.transformStreamEvent(payload, streamContext, modelName);
    openAiResponsesTransformer.aggregator.serialize({
      state: aggregateState, streamContext, event: normalized, usage: { ...usage, upstreamUsagePresent },
    });
  }

  if (!terminal) {
    // 失败终帧和提前断流都要把已报告的用量交给调用方结算。
    return {
      payload: {} as Record<string, unknown>, rawText, parsedUsage: usage, upstreamUsagePresent,
      failure: { status: 502, reason: failureReason ?? 'stream disconnected before terminal responses event' },
    };
  }
  const payload = collectResponsesSnapshot(
    aggregateState, streamContext, { ...usage, upstreamUsagePresent }, terminal.status, terminal.response,
  );
  // 终帧可能只剩输出用量。结算使用逐帧合并的读数，不能再从客户端响应反推。
  usage.reportedCache = {
    ...usage.reportedCache,
    includedInPrompt: usage.promptTokensIncludeCache ?? usage.reportedCache?.includedInPrompt,
  };
  return { payload, rawText, parsedUsage: usage, upstreamUsagePresent };
}

export async function collectResponsesFinalPayloadFromSse(
  upstream: RuntimeResponse,
  modelName: string,
) {
  const rawText = await readRuntimeResponseText(upstream);
  return collectResponsesFinalPayloadFromSseText(rawText, modelName);
}
