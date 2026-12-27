import { SiteApiEndpointRequestError } from '../services/siteApiEndpointService.js';
import { asTrimmedString } from '../shared/values.js';
import {
  shouldInferResponsesPreviousResponseId,
  stripResponsesPreviousResponseId,
  withResponsesPreviousResponseId,
} from '../transformers/openai/responses/continuation.js';
import { getCodexSessionResponseId } from './runtime/codexSessionResponseStore.js';
import { validateFunctionCallOutputs } from './responsesPreflight.js';

export type WebsocketTurnHistory = { input: unknown[]; complete: boolean };
export type ConversationHistory = WebsocketTurnHistory & {
  model: unknown;
  instructions: unknown;
  sessionKey: string | null;
  responseId: string | null;
  awaitingReplay?: boolean;
};

// 重连前的上下文只存在于原上游。换地址、换通道或删掉 ID 都无法找回它。
export class PreviousResponseNotFoundError extends SiteApiEndpointRequestError {
  logged = false;

  constructor() {
    super('Previous response not found. Resend the full conversation without previous_response_id.', {
      status: 400, addressIndependent: true,
    });
  }

  readonly payload = {
    error: { type: 'invalid_request_error', code: 'previous_response_not_found', message: this.message },
  };
}

export function requireCompleteInput(history: WebsocketTurnHistory) {
  if (!history.complete) throw new PreviousResponseNotFoundError();
  return history.input;
}

// 只有没有本地历史的首轮和普通 HTTP 请求可以从会话缓存推断 ID。
export function prepareResponsesContinuation(
  body: Record<string, unknown>,
  sessionKey: string | null,
  local?: { previous: ConversationHistory; input: unknown[]; replace: boolean; append: boolean },
): Record<string, unknown> {
  if (local?.replace) return stripResponsesPreviousResponseId(body).body;
  if (local && (local.append || !sessionKey || sessionKey !== local.previous.sessionKey)) {
    if (!local.previous.complete && asTrimmedString(body.previous_response_id)) throw new PreviousResponseNotFoundError();
    return { ...stripResponsesPreviousResponseId(body).body, input: local.input };
  }
  if (asTrimmedString(body.previous_response_id)) return body;
  const candidate = local ? local.previous.responseId : sessionKey && getCodexSessionResponseId(sessionKey);
  if (shouldInferResponsesPreviousResponseId(body, candidate)) return withResponsesPreviousResponseId(body, candidate);
  return local ? { ...stripResponsesPreviousResponseId(body).body, input: local.input } : body;
}

export function hasCompleteResponsesHistory(
  snapshot: WebsocketTurnHistory,
  previous: ConversationHistory | null,
  sentPreviousId: string,
) {
  if (!snapshot.complete) return false;
  if (sentPreviousId) return sentPreviousId === previous?.responseId;
  // 首轮去掉失效 ID 后可能只剩工具结果，成功响应本身不能证明有对应的调用。
  return validateFunctionCallOutputs({ input: snapshot.input }).ok;
}
