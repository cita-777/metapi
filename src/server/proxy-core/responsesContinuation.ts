import { SiteApiEndpointRequestError } from '../services/siteApiEndpointService.js';
import { asTrimmedString } from '../shared/values.js';
import {
  shouldInferResponsesPreviousResponseId,
  stripResponsesPreviousResponseId,
  withResponsesPreviousResponseId,
} from '../transformers/openai/responses/continuation.js';
import { toResponsesInputMessageFromText } from '../transformers/openai/responses/normalization.js';
import { getCodexSessionResponseId } from './runtime/codexSessionResponseStore.js';
import { validateFunctionCallOutputs } from './responsesPreflight.js';

type LocalResponse = { input: unknown[]; complete: boolean; responseId: string | null };
export type ConversationHistory = {
  model: unknown;
  instructions: unknown;
  // 成功时两者指向同一份内容。部分输出只改变当前对话，不改变最近成功响应对应的前缀。
  current: LocalResponse | null;
  lastSuccess: LocalResponse | null;
  sessionKey: string | null;
  awaitingReplay?: boolean;
};

export type WebsocketTurn = {
  sessionKey: string | null;
  request: Record<string, unknown>;
  input: unknown[];
  base: LocalResponse | null;
  first: boolean;
  rebuilt: boolean;
  /** 客户端指定或本地历史不完整时，派发前不能自行替换此 ID。 */
  requiredPreviousId?: string;
  keepAwaitingReplay?: boolean;
  /** HTTP 回退时记录转换前的响应 ID，避免把代理生成的 ID 发回上游。 */
  upstreamResponseId?: string | null;
};

export type WebsocketTurnResult = {
  output: unknown[];
  completed: boolean;
  responseId: string | null;
  previousResponseNotFound: boolean;
};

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

function withInferredId(body: Record<string, unknown>, candidate: string | null) {
  return shouldInferResponsesPreviousResponseId(body, candidate)
    ? withResponsesPreviousResponseId(body, candidate)
    : body;
}

// 在实际发送的会话中查缓存。已有本地内容或等待补发时，不能从缓存补回旧 ID。
export function prepareResponsesContinuation(body: Record<string, unknown>, sessionKey: string, turn?: WebsocketTurn) {
  if ((turn && !turn.first) || asTrimmedString(body.previous_response_id)) return body;
  return withInferredId(body, getCodexSessionResponseId(sessionKey));
}

export function isFirstWebsocketTurn(history: ConversationHistory | null) {
  return !history?.current && !history?.awaitingReplay;
}

export function prepareWebsocketTurn(
  parsed: Record<string, unknown>,
  history: ConversationHistory | null,
  sessionKey: string | null,
): WebsocketTurn {
  const first = isFirstWebsocketTurn(history);
  const delta = typeof parsed.input === 'string'
    ? [toResponsesInputMessageFromText(parsed.input)]
    : Array.isArray(parsed.input) ? parsed.input : [];
  let request: Record<string, unknown> = { ...parsed, input: delta, stream: true };
  delete request.type;
  if (!('model' in request) && typeof history?.model === 'string') request.model = history.model;
  if (!('instructions' in request) && history?.instructions !== undefined) request.instructions = history.instructions;
  if (first && !sessionKey && parsed.generate === false) delete request.generate;

  const explicit = asTrimmedString(parsed.previous_response_id);
  const create = asTrimmedString(parsed.type) === 'response.create';
  const replace = history?.awaitingReplay && create && !explicit;
  // append 只能追加到已有的完整历史，不能代替客户端补发整段对话。
  const keepAwaitingReplay = history?.awaitingReplay && !create && !explicit;
  if (keepAwaitingReplay && !history.current?.complete) throw new PreviousResponseNotFoundError();
  const needsId = !explicit && !history?.awaitingReplay && history?.current?.complete === false;
  const canContinue = (create || needsId) && !!sessionKey && sessionKey === history?.sessionKey;
  let base = replace ? null : history?.current ?? null;
  if (explicit) {
    // 只能用这个 ID 对应的内容重建请求。旧分支或其他连接的 ID 只能原样交给原上游。
    if (explicit === history?.lastSuccess?.responseId) base = history.lastSuccess;
    else if (explicit !== base?.responseId) base = null;
    if (!first && !canContinue && !base?.complete) throw new PreviousResponseNotFoundError();
  } else if (needsId) {
    // 普通消息和 append 也依赖原上游的前文。失败轮已失去续接资格，不能拼接残缺历史。
    if (!canContinue || !base?.responseId) throw new PreviousResponseNotFoundError();
    request = withResponsesPreviousResponseId(request, base.responseId);
  } else {
    delete request.previous_response_id;
    if (canContinue && base) request = withInferredId(request, base.responseId);
  }

  const input = base ? base.input.concat(delta) : delta;
  const previousId = asTrimmedString(request.previous_response_id);
  const rebuilt = !!base && (!canContinue || !previousId);
  if (rebuilt) request = { ...stripResponsesPreviousResponseId(request).body, input };
  return {
    sessionKey, request: structuredClone(request), input, base, first, rebuilt, keepAwaitingReplay,
    requiredPreviousId: !rebuilt && (explicit || needsId) ? previousId : undefined,
  };
}

// 请求规则和兼容重试都可能改写正文。只有代理推断的 ID 才能在派发前改用完整历史。
export function websocketInputIfIdLost(
  turn: WebsocketTurn,
  responsesBody: Record<string, unknown> | undefined,
  requiredPreviousId = turn.requiredPreviousId,
) {
  const id = requiredPreviousId || asTrimmedString(turn.request.previous_response_id);
  if (!id || asTrimmedString(responsesBody?.previous_response_id) === id) return undefined;
  if (requiredPreviousId || !turn.base?.complete) throw new PreviousResponseNotFoundError();
  return turn.input;
}

// 初次输入没有本地前缀。只有缓存推断且所有工具调用都在本轮时，才可以单独重发本轮。
export function responsesRecoveryInput(
  sent: Record<string, unknown>,
  turn: WebsocketTurn | undefined,
  standaloneBody?: Record<string, unknown>,
) {
  const id = asTrimmedString(sent.previous_response_id);
  if (id && turn?.base?.responseId === id && turn.base.complete) return turn.input;
  const original = turn?.request ?? standaloneBody;
  if (original && (!turn || turn.first) && shouldInferResponsesPreviousResponseId(original, id)
    && validateFunctionCallOutputs(original).ok) return undefined;
  throw new PreviousResponseNotFoundError();
}

export function finishWebsocketTurn(
  previous: ConversationHistory | null,
  turn: WebsocketTurn,
  result: WebsocketTurnResult | null,
  sentPreviousId: string,
): ConversationHistory {
  const { model, instructions } = turn.request;
  if (!result?.completed) {
    if (previous?.awaitingReplay) return previous;
    if (!result?.output.length) {
      return previous?.current ? { ...previous, sessionKey: null }
        : { model, instructions, current: null, lastSuccess: null, sessionKey: null };
    }
  }
  const external = !!sentPreviousId && sentPreviousId !== turn.base?.responseId;
  const input = external && turn.base ? turn.input.slice(turn.base.input.length) : turn.input;
  const complete = !external && (turn.base?.complete ?? true);
  const current = {
    responseId: !complete && turn.upstreamResponseId !== undefined ? turn.upstreamResponseId : result.responseId,
    input: input.concat(result.output),
    complete,
  };
  return {
    model, instructions, current,
    lastSuccess: result.completed ? current : previous?.lastSuccess ?? null,
    // HTTP 转换产生的 ID 只能定位本地历史。原生 WebSocket 不经 HTTP，upstreamResponseId 保持 undefined。
    sessionKey: result.completed && turn.upstreamResponseId !== null ? turn.sessionKey : null,
    awaitingReplay: turn.keepAwaitingReplay,
  };
}

export function waitForResponsesReplay(
  previous: ConversationHistory | null,
  request: Record<string, unknown>,
  sessionKey: string | null,
): ConversationHistory {
  if (previous && !isFirstWebsocketTurn(previous)) return { ...previous, awaitingReplay: true };
  return {
    model: request.model ?? previous?.model, instructions: request.instructions ?? previous?.instructions,
    current: null, lastSuccess: null, sessionKey, awaitingReplay: true,
  };
}
