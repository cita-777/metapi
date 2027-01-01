import { readRuntimeResponseText, type RuntimeResponse } from '../executors/types.js';
import type { ResponseDecision } from '../originalResponse.js';
import type { ProxyDispatchTrace } from '../proxyDispatchTrace.js';
import {
  collectResponsesFinalPayloadFromSse,
  collectResponsesFinalPayloadFromSseText,
  looksLikeResponsesSseText,
} from '../runtime/responsesSseFinal.js';

// 下游要求整包时，上游仍可能发送 Responses 事件流，甚至没有正确标注 Content-Type。
export async function readConversationResponse(input: {
  upstream: RuntimeResponse;
  upstreamPath: string;
  modelName: string;
  decision: ResponseDecision;
  dispatchTrace: ProxyDispatchTrace;
}) {
  const { upstream, upstreamPath, modelName, decision, dispatchTrace } = input;
  const contentType = upstream.headers.get('content-type')?.toLowerCase();
  if (contentType?.includes('text/event-stream')
    && (upstreamPath.endsWith('/responses') || upstreamPath.endsWith('/responses/compact'))) {
    const collected = await collectResponsesFinalPayloadFromSse(upstream, modelName);
    return { rawText: collected.rawText, upstreamData: collected.payload, collected };
  }

  const original = decision.mode === 'original' ? decision : undefined;
  const rawText = await readRuntimeResponseText(upstream, { preserveUtf8: !!original, strict: !!original });
  if (looksLikeResponsesSseText(rawText)) {
    dispatchTrace.markSse();
    const collected = collectResponsesFinalPayloadFromSseText(rawText, modelName);
    return { rawText, upstreamData: collected.payload, collected };
  }

  let upstreamData: unknown;
  try {
    upstreamData = JSON.parse(original ? rawText.replace(/^\uFEFF/, '') : rawText);
  } catch {
    upstreamData = rawText;
  }
  return { rawText, upstreamData, original };
}
