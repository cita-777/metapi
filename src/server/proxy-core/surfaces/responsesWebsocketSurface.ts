import {
  buildForcedChannelUnavailableMessage, getTesterForcedChannelId, TESTER_FORCED_CHANNEL_HEADER,
  TESTER_REQUEST_HEADER, withConversationProtocol,
} from '../channelSelection.js';
import { ProxyDispatchTrace } from '../proxyDispatchTrace.js';
import { stripTrailingSlashes } from '../../../shared/urlNormalization.js';
import { asTrimmedString, isRecord } from '../../shared/values.js';
import { randomUUID } from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import type { IncomingMessage } from 'node:http';
import WebSocket, { type RawData } from 'ws';
import { on } from 'node:events';
import { text as readStreamText } from 'node:stream/consumers';
import { headerValueToString, withoutConnectionHeaders } from '../../shared/headers.js';
import { type createCodexWebsocketRuntime, CodexWebsocketRuntimeError } from '../runtime/codexWebsocketRuntime.js';
import { buildCodexSessionResponseStoreKey } from '../runtime/codexSessionResponseStore.js';
import { authorizeProxyRequest } from '../../middleware/auth.js';
import {
  consumeManagedKeyRequest,
  recordManagedKeyCostUsage,
  isModelAllowedByPolicyOrAllowedRoutes,
  type DownstreamTokenAuthSuccess,
} from '../../services/downstreamApiKeyService.js';
import { runWithSiteApiEndpointPool, SiteApiEndpointRequestError } from '../../services/siteApiEndpointService.js';
import { tokenRouter } from '../../services/tokenRouter.js';
import { buildOauthProviderHeaders } from '../../services/oauth/service.js';
import { getOauthInfoFromAccount } from '../../services/oauth/oauthAccount.js';
import { openAiResponsesTransformer } from '../../transformers/openai/responses/index.js';
import {
  extractResponsesTerminalResponseId,
  isResponsesPreviousResponseNotFoundError,
} from '../../transformers/openai/responses/continuation.js';
import { buildUpstreamEndpointRequest } from '../../services/upstreamRequestBuilder.js';
import { config } from '../../config.js';
import { awaitRequestOperation, createLogicalRequestLifecycle, getCurrentRequestLifecycle, LogicalRequestError, runWithLogicalRequest, throwIfRequestTerminated } from '../logicalRequestLifecycle.js';
import { hasProxyUsagePayload, mergeProxyUsage, parseProxyUsage } from '../../services/proxyUsageParser.js';
import { detectDownstreamClientContext } from '../downstreamClientContext.js';
import { runProxyBestEffort, writeSurfaceProxyLog } from '../proxyAccounting.js';
import { recordMeteredSurfaceOutcome, writeNoChannelProxyLog } from './sharedSurface.js';
import {
  hasCompleteResponsesHistory, prepareResponsesContinuation, PreviousResponseNotFoundError,
  requireCompleteInput, type ConversationHistory, type WebsocketTurnHistory,
} from '../responsesContinuation.js';
import { applyOpenAiServiceTierPolicy } from '../serviceTierPolicy.js';

const RESPONSES_WEBSOCKET_MODE_HEADER = 'x-metapi-responses-websocket-mode';
const RESPONSES_WEBSOCKET_TRANSPORT_HEADER = 'x-metapi-responses-websocket-transport';

type SelectedChannel = NonNullable<Awaited<ReturnType<typeof tokenRouter.selectChannel>>>;
type ResponsesWebsocketAuthContext = DownstreamTokenAuthSuccess;
type TurnResult = { output: unknown[]; completed: boolean; responseId: string | null; previousResponseNotFound: boolean };

function getServiceTierPolicyRules(): unknown {
  return (config as typeof config & { openAiServiceTierRules?: unknown }).openAiServiceTierRules;
}

function toBooleanLike(value: unknown): boolean | null {
  if (typeof value === 'boolean') return value;
  if (typeof value === 'string') {
    const normalized = value.trim().toLowerCase();
    if (normalized === 'true' || normalized === '1' || normalized === 'yes' || normalized === 'on') return true;
    if (normalized === 'false' || normalized === '0' || normalized === 'no' || normalized === 'off') return false;
  }
  return null;
}

function parseExtraConfigRecord(extraConfig: unknown): Record<string, unknown> | null {
  if (isRecord(extraConfig)) return extraConfig;
  if (typeof extraConfig !== 'string') return null;
  try {
    const parsed = JSON.parse(extraConfig);
    return isRecord(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function readNestedRecord(value: unknown, key: string): Record<string, unknown> | null {
  if (!isRecord(value)) return null;
  const nested = value[key];
  return isRecord(nested) ? nested : null;
}
function selectedChannelModelMatches(
  selectedChannel: SelectedChannel | null,
  requestModel: string,
): boolean {
  if (!selectedChannel) return false;
  const selectedModel = asTrimmedString(selectedChannel.actualModel).toLowerCase();
  const normalizedRequestModel = asTrimmedString(requestModel).toLowerCase();
  if (!selectedModel || !normalizedRequestModel) return true;
  return selectedModel === normalizedRequestModel;
}

function selectedChannelSupportsCodexWebsocketTransport(
  selectedChannel: SelectedChannel | null,
  requestModel: string,
): boolean {
  if (!selectedChannel) return false;
  const platform = asTrimmedString(selectedChannel.site?.platform).toLowerCase();
  if (platform !== 'codex') return false;
  if (!selectedChannelModelMatches(selectedChannel, requestModel)) return false;
  if (!config.codexUpstreamWebsocketEnabled) return false;

  const extraConfig = parseExtraConfigRecord(selectedChannel.account.extraConfig);
  const oauth = readNestedRecord(extraConfig, 'oauth');
  const providerData = readNestedRecord(oauth, 'providerData');
  const candidateFlags = [
    extraConfig?.websockets,
    readNestedRecord(extraConfig, 'attributes')?.websockets,
    readNestedRecord(extraConfig, 'metadata')?.websockets,
    providerData?.websockets,
    readNestedRecord(providerData, 'attributes')?.websockets,
    readNestedRecord(providerData, 'metadata')?.websockets,
  ];
  for (const candidate of candidateFlags) {
    const parsed = toBooleanLike(candidate);
    if (parsed !== null) return parsed;
  }
  return true;
}

function incrementalSessionKey(
  selectedChannel: SelectedChannel | null,
  requestModel: string,
  sessionId: string,
): string | null {
  if (!selectedChannel || !selectedChannelSupportsCodexWebsocketTransport(selectedChannel, requestModel)) return null;
  return buildCodexSessionResponseStoreKey({
    sessionId, siteId: selectedChannel.site.id, accountId: selectedChannel.account.id, channelId: selectedChannel.channel.id,
  });
}

function unwrapCodexWebsocketRuntimeError(error: unknown): CodexWebsocketRuntimeError {
  if (error instanceof CodexWebsocketRuntimeError) return error;
  if (error instanceof SiteApiEndpointRequestError && error.cause instanceof CodexWebsocketRuntimeError) {
    return error.cause;
  }
  return new CodexWebsocketRuntimeError(
    error instanceof Error && error.message.trim()
      ? error.message
      : 'upstream websocket request failed',
  );
}

function parseJsonObject(raw: RawData): Record<string, unknown> | null {
  try {
    const parsed = JSON.parse(String(raw));
    return isRecord(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function cloneJsonObject<T>(value: T): T {
  return structuredClone(value);
}

function validateTurn(parsed: Record<string, unknown>, history: ConversationHistory | null): string | null {
  const type = asTrimmedString(parsed.type);
  if (type !== 'response.create' && type !== 'response.append') return `unsupported websocket request type: ${type || 'unknown'}`;
  if (!history) {
    if (type !== 'response.create') return 'websocket request received before response.create';
    if (!asTrimmedString(parsed.model)) return 'missing model in response.create request';
  } else if (!Array.isArray(parsed.input)) {
    return 'websocket request requires array field: input';
  }
  return null;
}

function normalizeResponsesWebsocketRequest(
  parsed: Record<string, unknown>,
  history: ConversationHistory | null,
  sessionKey: string | null,
) {
  const input = Array.isArray(parsed.input) ? parsed.input : [];
  let next: Record<string, unknown> = { ...parsed, input, stream: true };
  delete next.type;
  const replace = !!history?.awaitingReplay && parsed.type === 'response.create' && !asTrimmedString(parsed.previous_response_id);
  const fullInput = history && !replace ? history.input.concat(input) : input;
  if (!history) {
    // 重连的首轮没有本地历史，保留客户端提供的续接 ID。
    if (!sessionKey && parsed.generate === false) delete next.generate;
  } else {
    if (!('model' in next) && typeof history.model === 'string') next.model = history.model;
    if (!('instructions' in next) && history.instructions !== undefined) next.instructions = history.instructions;
    next = prepareResponsesContinuation(next, sessionKey, {
      previous: history, input: fullInput, replace, append: parsed.type === 'response.append',
    });
  }
  return {
    request: cloneJsonObject(next),
    snapshot: {
      model: next.model, instructions: next.instructions, input: fullInput,
      complete: replace || !history || history.complete,
    },
  };
}

function sendFrame(socket: WebSocket, payload: unknown): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    if (socket.readyState !== WebSocket.OPEN) {
      reject(new LogicalRequestError('client_abort'));
      return;
    }
    socket.send(JSON.stringify(payload), (error) => error ? reject(error) : resolve());
  });
}

function writeResponsesWebsocketError(
  socket: WebSocket,
  status: number,
  message: string,
  errorPayload?: unknown,
) {
  return sendFrame(socket, {
    type: 'error',
    status,
    error: isRecord(errorPayload) && isRecord(errorPayload.error)
      ? errorPayload.error
      : {
        type: status >= 500 ? 'server_error' : 'invalid_request_error',
        message,
      },
  });
}

function synthesizePrewarmResponsePayloads(request: Record<string, unknown>) {
  const responseId = `resp_prewarm_${randomUUID()}`;
  const modelName = asTrimmedString(request.model) || 'unknown';
  const createdAt = Math.floor(Date.now() / 1000);
  return [
    {
      type: 'response.created',
      response: {
        id: responseId,
        object: 'response',
        created_at: createdAt,
        status: 'in_progress',
        model: modelName,
        output: [],
      },
    },
    {
      type: 'response.completed',
      response: {
        id: responseId,
        object: 'response',
        created_at: createdAt,
        status: 'completed',
        model: modelName,
        output: [],
        usage: {
          input_tokens: 0,
          output_tokens: 0,
          total_tokens: 0,
        },
      },
    },
  ];
}

function createOutputCollector() {
  const outputByIndex = new Map<number, unknown>();
  let completedOutput: unknown[] | null = null;
  let completed = false;
  let previousResponseNotFound = false;
  let responseId: string | null = null;
  const fallbackStatusForType = (type: string): string => {
    if (type === 'response.completed') return 'completed';
    if (type === 'response.failed') return 'failed';
    return 'incomplete';
  };

  function accept(payload: unknown) {
    if (!isRecord(payload)) return;
    const type = asTrimmedString(payload.type);
    if (type === 'error' || type === 'response.failed' || type === 'response.incomplete') {
      previousResponseNotFound = isResponsesPreviousResponseNotFoundError({ payload });
    }
    const status = asTrimmedString(isRecord(payload.response) ? payload.response.status : payload.status);
    completed = type === 'response.completed' ? !status || status === 'completed' : !type && status === 'completed';
    if (completed) responseId = extractResponsesTerminalResponseId(payload);
    if ((type === 'response.output_item.added' || type === 'response.output_item.done')
      && Number.isInteger(payload.output_index)
      && payload.item !== undefined) {
      outputByIndex.set(Number(payload.output_index), cloneJsonObject(payload.item));
      return;
    }
    if (
      (type === 'response.completed' || type === 'response.incomplete' || type === 'response.failed')
      && isRecord(payload.response)
      && Array.isArray(payload.response.output)
    ) {
      const terminalOutput = cloneJsonObject(payload.response.output);
      if (terminalOutput.length > 0 || outputByIndex.size === 0) {
        completedOutput = terminalOutput;
      }
      return;
    }
    if (
      (type === 'response.completed' || type === 'response.incomplete' || type === 'response.failed')
      && isRecord(payload.response)
      && typeof payload.response.output_text === 'string'
      && payload.response.output_text.trim()
    ) {
      completedOutput = [{
        id: `msg_${asTrimmedString(payload.response.id) || type}`,
        type: 'message',
        role: 'assistant',
        status: asTrimmedString(payload.response.status) || fallbackStatusForType(type),
        content: [{
          type: 'output_text',
          text: payload.response.output_text,
        }],
      }];
      return;
    }
    if (Array.isArray(payload.output)) {
      const terminalOutput = cloneJsonObject(payload.output);
      if (terminalOutput.length > 0 || outputByIndex.size === 0) {
        completedOutput = terminalOutput;
      }
      return;
    }
    if (typeof payload.output_text === 'string' && payload.output_text.trim()) {
      const fallbackStatus = asTrimmedString(payload.status) || fallbackStatusForType(type || 'response.completed');
      completedOutput = [{
        id: `msg_${type || 'response'}`,
        type: 'message',
        role: 'assistant',
        status: fallbackStatus,
        content: [{
          type: 'output_text',
          text: payload.output_text,
        }],
      }];
    }
  }

  return {
    accept,
    result: (): TurnResult => ({
      completed, responseId, previousResponseNotFound,
      output: completedOutput ?? [...outputByIndex.entries()]
        .sort((left, right) => left[0] - right[0])
        .map(([, value]) => value),
    }),
  };
}

async function forwardResponsesRequestViaHttp(input: {
  app: FastifyInstance;
  socket: WebSocket;
  headers: IncomingMessage['headers'];
  payload: Record<string, unknown>;
  preserveIncrementalMode: boolean;
  authToken: string;
}): Promise<TurnResult | null> {
  const injectHeaders: Record<string, string | string[]> = {
    ...buildInjectHeaders(input.headers),
    authorization: `Bearer ${input.authToken}`,
    [RESPONSES_WEBSOCKET_TRANSPORT_HEADER]: '1',
    ...(input.preserveIncrementalMode ? { [RESPONSES_WEBSOCKET_MODE_HEADER]: 'incremental' } : {}),
  };

  const lifecycle = getCurrentRequestLifecycle();
  const response = await input.app.inject({
    method: 'POST',
    url: '/v1/responses',
    headers: injectHeaders,
    payload: input.payload,
    payloadAsStream: true,
    signal: lifecycle?.signal,
  });
  const stream = response.stream();
  const output = createOutputCollector();
  const ok = response.statusCode >= 200 && response.statusCode < 300;
  if (!ok || !String(response.headers['content-type']).toLowerCase().includes('text/event-stream')) {
    const body = await readStreamText(stream);
    throwIfRequestTerminated();
    let payload: unknown;
    try {
      payload = JSON.parse(body);
    } catch {
      payload = null;
    }
    if (!ok || payload === null) {
      if (response.statusCode === 400 && lifecycle?.websocketFallback
        && isRecord(payload) && isRecord(payload.error) && payload.error.code === 'previous_response_not_found') {
        throw new PreviousResponseNotFoundError();
      }
      await awaitRequestOperation(() => writeResponsesWebsocketError(input.socket, ok ? 502 : response.statusCode,
        ok ? 'Unexpected non-JSON websocket proxy response' : response.statusMessage || 'Upstream error', payload));
      lifecycle?.terminate('upstream_error');
      return null;
    }
    output.accept(payload);
    await awaitRequestOperation(() => sendFrame(input.socket, payload));
    return output.result();
  }

  let rest = '';
  let terminal: 'completed' | 'upstream_error' | undefined;
  for await (const chunk of stream.setEncoding('utf8')) {
    const pulled = openAiResponsesTransformer.pullSseEvents(rest + chunk);
    rest = pulled.rest;
    for (const event of pulled.events) {
      if (event.data === '[DONE]') continue;
      let payload: unknown;
      try {
        payload = JSON.parse(event.data);
      } catch {
        continue;
      }
      if (!isRecord(payload)) continue;
      output.accept(payload);
      if (payload.type === 'response.completed') terminal = 'completed';
      if (payload.type === 'error' || payload.type === 'response.failed' || payload.type === 'response.incomplete') {
        terminal = 'upstream_error';
      }
      await awaitRequestOperation(() => sendFrame(input.socket, payload));
    }
  }
  throwIfRequestTerminated();
  if (!terminal) {
    await awaitRequestOperation(() => writeResponsesWebsocketError(input.socket, 408, 'stream closed before response.completed'));
  }
  lifecycle?.terminate(terminal ?? 'upstream_error');
  return output.result();
}

function buildInjectHeaders(source: IncomingMessage['headers']): Record<string, string | string[]> {
  const headers: Record<string, string | string[]> = {};
  for (const [rawKey, rawValue] of Object.entries(source)) {
    const key = rawKey.trim().toLowerCase();
    if (!rawValue) continue;
    if (
      key === 'host'
      // 内部请求只使用本轮验证的密钥，避免按过滤后的握手头再次选择身份。
      || key === 'authorization'
      || key === 'x-api-key'
      || key === 'x-goog-api-key'
      || key === 'connection'
      || key === 'content-encoding'
      || key === 'content-length'
      || key === 'content-type'
      || key === 'transfer-encoding'
      || key === 'upgrade'
      || key === 'sec-websocket-key'
      || key === 'sec-websocket-version'
      || key === 'sec-websocket-extensions'
      || key === 'sec-websocket-protocol'
    ) {
      continue;
    }
    headers[rawKey] = rawValue as string | string[];
  }
  return headers;
}

type ResponsesRuntime = ReturnType<typeof createCodexWebsocketRuntime>;

/** null 表示升级尚未产生输出，可由同一个逻辑请求走 HTTP fallback。 */
async function forwardCodexWebsocketTurn(input: {
  runtime: ResponsesRuntime;
  socket: WebSocket;
  selected: SelectedChannel;
  requestModel: string;
  body: Record<string, unknown>;
  downstreamHeaders: Record<string, unknown>;
  sessionId: string;
  runtimeSessionKey: string;
  history?: WebsocketTurnHistory;
  onDispatch: (body: Record<string, unknown>) => void;
  downstreamKeyId: number | null;
}): Promise<TurnResult | null> {
  const { selected, requestModel, socket, downstreamHeaders, downstreamKeyId } = input;
  const modelActual = selected.actualModel || requestModel;
  const providerHeaders = buildOauthProviderHeaders({ account: selected.account, downstreamHeaders });
  const lifecycle = getCurrentRequestLifecycle();
  const output = createOutputCollector();
  const startedAt = Date.now();
  let firstByteLatencyMs: number | null = null;
  let parsedUsage = parseProxyUsage(null);
  let upstreamUsagePresent = false;
  let upstreamPath: string | null = null;
  let failure: string | undefined;
  let httpStatus = 200;
  let fallback = false;
  let continuationError: PreviousResponseNotFoundError | undefined;

  async function forward(event: Record<string, unknown>) {
    firstByteLatencyMs ??= Date.now() - startedAt;
    if (hasProxyUsagePayload(event)) {
      upstreamUsagePresent = true;
      parsedUsage = mergeProxyUsage(parsedUsage, parseProxyUsage(event));
    }
    output.accept(event);
    if (event.type === 'response.failed' || event.type === 'response.incomplete' || event.type === 'error') {
      failure ??= asTrimmedString(event.type);
    }
    await awaitRequestOperation(() => sendFrame(socket, event));
  }

  try {
    const result = await runWithSiteApiEndpointPool(selected.site, async (target) => {
      const prepare = (body: Record<string, unknown>) => buildUpstreamEndpointRequest({
        endpoint: 'responses', modelName: modelActual, stream: true, tokenValue: selected.tokenValue,
        siteId: selected.site.id,
        sitePlatform: selected.site.platform, siteUrl: target.baseUrl, openaiBody: body,
        downstreamFormat: 'responses', responsesOriginalBody: body, downstreamHeaders,
        providerHeaders, codexExplicitSessionId: input.sessionId,
      });
      const prepared = prepare(input.body);
      const history = input.history;
      const source = selected.sourceSnapshot;
      upstreamPath = prepared.path;
      try {
        return await input.runtime.sendRequest({
          sessionId: input.runtimeSessionKey,
          buildRequestWithHistory: history
            ? () => prepare({ ...input.body, input: requireCompleteInput(history) }).body
            : undefined,
          requestUrl: `${stripTrailingSlashes(target.baseUrl)}${prepared.path}`,
          headers: prepared.headers,
          body: prepared.body,
          credentialRevision: source && [source.accountIdentityRevision, source.tokenId, source.tokenRevision].join('/'),
          onDispatch: (recovered, body) => {
            input.onDispatch(body);
            lifecycle?.websocketTrace?.websocket(prepared.path, recovered ? 'previous_response' : undefined);
          },
          onIntermediateEvent: forward,
        });
      } catch (error) {
        throwIfRequestTerminated();
        if (error instanceof PreviousResponseNotFoundError) throw error;
        const runtimeError = unwrapCodexWebsocketRuntimeError(error);
        // 已开始输出时运行时不会尝试恢复，仍要区分缺少前文和通道故障。
        if (runtimeError.outputStarted && input.history?.complete === false
          && isResponsesPreviousResponseNotFoundError({ payload: runtimeError.payload, rawErrText: runtimeError.message })) {
          throw new PreviousResponseNotFoundError();
        }
        // 已经交付部分输出时，地址池不能重新派发该 turn。
        if (runtimeError.outputStarted) return runtimeError;
        throw new SiteApiEndpointRequestError(runtimeError.message, { status: runtimeError.status, cause: runtimeError });
      }
    });
    if (result instanceof CodexWebsocketRuntimeError) throw result;
    for (const event of result.events) await forward(event);
  } catch (error) {
    if (error instanceof PreviousResponseNotFoundError) {
      continuationError = error;
      failure = error.message;
      httpStatus = 400;
      throw error;
    }
    const runtimeError = unwrapCodexWebsocketRuntimeError(error);
    failure = runtimeError.message;
    httpStatus = runtimeError.status || 408;
    throwIfRequestTerminated();
    if (error instanceof LogicalRequestError) {
      lifecycle?.terminate(error.cause);
      throw error;
    }
    if (runtimeError.status && !runtimeError.outputStarted && !runtimeError.events.length) {
      fallback = true;
      return null;
    }
    for (const event of runtimeError.events) await forward(event);
    if (!runtimeError.events.some((event) =>
      ['response.completed', 'response.incomplete', 'response.failed', 'error'].includes(String(event.type)))) {
      await awaitRequestOperation(() => writeResponsesWebsocketError(socket, httpStatus, runtimeError.message, runtimeError.payload));
    }
  } finally {
    if (upstreamPath && !fallback) {
      lifecycle?.terminate(failure ? 'upstream_error' : 'completed');
      if (failure && !continuationError && failure !== 'response.incomplete' && !lifecycle?.signal.aborted) {
        await runProxyBestEffort('responses', 'record channel failure', () => tokenRouter.recordFailure(selected.channel.id, {
          status: httpStatus, errorText: failure, modelName: modelActual,
        }, selected.account.id, selected.sourceSnapshot));
      }
      await recordMeteredSurfaceOutcome({
        warningScope: 'responses', selected, modelRequested: requestModel, modelActual,
        downstreamPath: '/v1/responses', upstreamPath, downstreamApiKeyId: downstreamKeyId,
        clientContext: detectDownstreamClientContext({ downstreamPath: '/v1/responses', headers: downstreamHeaders, body: input.body }),
        failure, httpStatus, isStream: true, firstByteLatencyMs,
        requestStartedAtMs: startedAt, latencyMs: Date.now() - startedAt, retryCount: 0,
        parsedUsage, upstreamUsagePresent, upstreamHeaders: null,
        recordDownstreamCost: async (cost) => {
          if (downstreamKeyId !== null) await recordManagedKeyCostUsage(downstreamKeyId, cost);
        },
      });
      if (continuationError) continuationError.logged = true;
    }
  }
  return output.result();
}

export async function handleResponsesWebsocketConnection(
  app: FastifyInstance,
  socket: WebSocket,
  request: IncomingMessage,
  authContext: ResponsesWebsocketAuthContext,
  codexWebsocketRuntime: ResponsesRuntime,
) {
  const headers = { ...withoutConnectionHeaders(request.headers) };
  const forcedChannelId = getTesterForcedChannelId({
    headers, originalHeaders: request.headers, clientIp: request.socket.remoteAddress,
  });
  // 内部 HTTP 请求来自回环地址，测试头只能按原握手来源校验。
  if (forcedChannelId === null) {
    delete headers[TESTER_REQUEST_HEADER];
    delete headers[TESTER_FORCED_CHANNEL_HEADER];
  }
  const websocketSessionId = headerValueToString(headers['session-id'])
    || headerValueToString(headers['session_id'])
    || headerValueToString(headers['conversation-id'])
    || headerValueToString(headers['conversation_id'])
    || randomUUID();
  const runtimeSessionKeys = new Set<string>();
  let history: ConversationHistory | null = null;
  let selectedChannel: SelectedChannel | null = null;

  socket.once('close', () => {
    const sessionKeys = runtimeSessionKeys.size > 0
      ? Array.from(runtimeSessionKeys)
      : [websocketSessionId];
    void Promise.all(sessionKeys.map(async (sessionKey) => {
      try {
        await codexWebsocketRuntime.closeSession(sessionKey);
      } catch {
        // Ignore close-time cleanup failures after downstream disconnects.
      }
    }));
  });

  async function handleTurn(raw: RawData) {
    try {
      const currentAuth = await authorizeProxyRequest(request, authContext.token);
      if (!currentAuth.ok) {
        const payload = 'retryAfterSec' in currentAuth
          ? { error: { type: 'rate_limit_error', message: currentAuth.error, retry_after: currentAuth.retryAfterSec } }
          : undefined;
        await writeResponsesWebsocketError(socket, currentAuth.statusCode, currentAuth.error, payload);
        return;
      }
      const parsed = parseJsonObject(raw);
      if (!parsed) {
        await writeResponsesWebsocketError(socket, 400, 'Invalid websocket JSON payload');
        return;
      }

      const requestModel = asTrimmedString(parsed.model) || asTrimmedString(history?.model);
      if (requestModel && !await isModelAllowedByPolicyOrAllowedRoutes(requestModel, currentAuth.policy)) {
        await writeResponsesWebsocketError(socket, 403, 'model is not allowed for this downstream key');
        return;
      }
      const serviceTierPolicy = applyOpenAiServiceTierPolicy({
        body: parsed,
        context: {
          requestedModel: requestModel,
        },
        rules: getServiceTierPolicyRules(),
      });
      if (!serviceTierPolicy.ok) {
        await writeResponsesWebsocketError(
          socket,
          serviceTierPolicy.statusCode,
          serviceTierPolicy.payload.error.message,
          serviceTierPolicy.payload,
        );
        return;
      }
      parsed.service_tier = serviceTierPolicy.body.service_tier;
      if (serviceTierPolicy.body.service_tier === undefined) delete parsed.service_tier;
      const invalid = validateTurn(parsed, history);
      if (invalid) {
        await writeResponsesWebsocketError(socket, 400, invalid);
        return;
      }

      if (socket.readyState !== WebSocket.OPEN) return;
      if (currentAuth.source === 'managed' && currentAuth.key?.id) {
        await consumeManagedKeyRequest(currentAuth.key.id);
      }

      const policy = withConversationProtocol(currentAuth.policy, 'responses');
      const selectForTurn = async (preview = false) => {
        if (forcedChannelId !== null) {
          return tokenRouter.selectPreferredChannel(requestModel, forcedChannelId, policy, [], { forced: true, preview });
        }
        if (preview) return tokenRouter.previewSelectedChannel(requestModel, policy);
        const preferred = selectedChannel && selectedChannelModelMatches(selectedChannel, requestModel)
          ? await tokenRouter.selectPreferredChannel(requestModel, selectedChannel.channel.id, policy)
          : null;
        return preferred ?? (requestModel ? tokenRouter.selectChannel(requestModel, policy) : null);
      };
      const reportUnavailable = async (requestStartedAtMs: number) => {
        const message = buildForcedChannelUnavailableMessage(forcedChannelId, policy.protocolRouting);
        const downstreamPath = '/v1/responses';
        await writeNoChannelProxyLog({
          warningScope: 'responses', downstreamPath, downstreamTransport: 'websocket',
          modelRequested: requestModel, retryCount: 0, requestStartedAtMs, errorMessage: message,
          isStream: true, downstreamApiKeyId: currentAuth.key?.id ?? null,
          clientContext: detectDownstreamClientContext({ downstreamPath, headers, body: parsed }),
        });
        await awaitRequestOperation(() => writeResponsesWebsocketError(socket, 503, message));
        getCurrentRequestLifecycle()?.terminate('upstream_error');
      };
      if (!history && parsed.generate === false) {
        const requestStartedAtMs = Date.now();
        const preview = await selectForTurn(true).catch(() => null);
        if (!preview && (forcedChannelId !== null || policy.protocolRouting?.mode === 'strict')) {
          return await reportUnavailable(requestStartedAtMs);
        }
        if (!selectedChannelSupportsCodexWebsocketTransport(preview, requestModel)) {
          const normalized = normalizeResponsesWebsocketRequest(parsed, null, null);
          for (const payload of synthesizePrewarmResponsePayloads(normalized.request)) {
            await awaitRequestOperation(() => sendFrame(socket, payload));
          }
          history = { ...normalized.snapshot, sessionKey: null, responseId: null };
          return;
        }
      }

      if (socket.readyState !== WebSocket.OPEN) return;
      const lifecycle = createLogicalRequestLifecycle({
        token: currentAuth.token,
        source: currentAuth.source,
        keyId: currentAuth.key?.id ?? null,
        keyName: currentAuth.key?.name ?? 'global',
        policy,
      }, new ProxyDispatchTrace());
      if (!lifecycle.admitted) {
        lifecycle.release();
        await writeResponsesWebsocketError(socket, 429, 'Proxy busy: global concurrency limit reached');
        return;
      }
      const onClientClose = () => lifecycle.terminate('client_abort');
      const onAbort = () => {
        if (lifecycle.cause === 'timeout') {
          void writeResponsesWebsocketError(socket, 504, 'Proxy request deadline exceeded').catch(() => socket.terminate());
        }
      };
      socket.once('close', onClientClose);
      lifecycle.signal.addEventListener('abort', onAbort, { once: true });
      const requestStartedAtMs = Date.now();
      const previous = history;
      const previousChannel = selectedChannel;
      let selected: SelectedChannel | null = selectedChannel;
      let actualSessionKey: string | null = null;
      const waitForReplay = () => {
        if (previous) {
          history = { ...previous, awaitingReplay: true };
          selectedChannel = previousChannel;
        } else if (history) {
          // 首轮也可能在去掉 ID 后再次被拒绝。只保留实际归属，供客户端带 ID 重试。
          history = { ...history, sessionKey: actualSessionKey, complete: false, awaitingReplay: true };
          selectedChannel = selected;
        }
      };
      try {
        await runWithLogicalRequest(lifecycle, async () => {
          selected = await selectForTurn();
          throwIfRequestTerminated();
          if (!selected && forcedChannelId !== null) return reportUnavailable(requestStartedAtMs);

          const sessionKey = incrementalSessionKey(selected, requestModel, websocketSessionId);
          const normalized = normalizeResponsesWebsocketRequest(parsed, previous, sessionKey);
          const turnHistory = previous ? normalized.snapshot : undefined;
          const selectedServiceTierPolicy = applyOpenAiServiceTierPolicy({
            body: normalized.request,
            context: {
              requestedModel: requestModel,
              actualModel: asTrimmedString(selected?.actualModel),
              sitePlatform: asTrimmedString(selected?.site?.platform),
              accountType: getOauthInfoFromAccount(selected?.account)?.planType,
            },
            rules: getServiceTierPolicyRules(),
          });
          if (!selectedServiceTierPolicy.ok) {
            await writeResponsesWebsocketError(
              socket,
              selectedServiceTierPolicy.statusCode,
              selectedServiceTierPolicy.payload.error.message,
              selectedServiceTierPolicy.payload,
            );
            return;
          }
          // 只有成功完成的轮次才能续接。没有输出的失败不提交输入，也不重复上轮输出。
          if (!previous?.awaitingReplay) {
            selectedChannel = null;
            history = {
              ...(previous ?? { ...normalized.snapshot, input: [] }),
              sessionKey: null, responseId: null,
            };
          }
          // 每次重发都可能改变 ID。只根据最后实际发送的正文提交本轮历史。
          let sentPreviousId = '';
          const onDispatch = (body: Record<string, unknown>) => {
            sentPreviousId = asTrimmedString(body.previous_response_id);
          };
          let result: TurnResult | null = null;
          actualSessionKey = sessionKey;
          if (sessionKey && selected) {
            lifecycle.websocketTrace?.selectChannel(selected);
            const downstreamHeaders: Record<string, unknown> = {
              ...headers,
              [RESPONSES_WEBSOCKET_TRANSPORT_HEADER]: '1',
              [RESPONSES_WEBSOCKET_MODE_HEADER]: 'incremental',
            };
            runtimeSessionKeys.add(sessionKey);
            result = await forwardCodexWebsocketTurn({
              runtime: codexWebsocketRuntime, socket, selected,
              requestModel, body: selectedServiceTierPolicy.body, downstreamHeaders,
              sessionId: websocketSessionId, runtimeSessionKey: sessionKey, history: turnHistory, onDispatch,
              downstreamKeyId: lifecycle.auth?.keyId ?? null,
            });
          }

          if (!result) {
            selected = null;
            actualSessionKey = null;
            lifecycle.websocketFallback = {
              history: turnHistory, onDispatch,
              selectChannel(channel) {
                selected = channel;
                actualSessionKey = sessionKey && incrementalSessionKey(channel, requestModel, websocketSessionId);
                if (!previous || actualSessionKey === sessionKey) return null;
                return normalizeResponsesWebsocketRequest(parsed, previous, actualSessionKey).request;
              },
            };
            result = await forwardResponsesRequestViaHttp({
              app, socket, headers, payload: selectedServiceTierPolicy.body,
              preserveIncrementalMode: !!sessionKey, authToken: currentAuth.token,
            });
          }
          if (result?.previousResponseNotFound) return waitForReplay();
          if (previous?.awaitingReplay && !result?.completed) return;
          if (result?.completed) selectedChannel = selected;
          if (result?.completed || result?.output.length) {
            history = {
              ...normalized.snapshot,
              complete: hasCompleteResponsesHistory(normalized.snapshot, previous, sentPreviousId),
              input: normalized.snapshot.input.concat(result.output),
              sessionKey: result.completed ? actualSessionKey : null,
              responseId: result.completed ? result.responseId : null,
            };
          }
        });
        lifecycle.terminate('completed');
      } catch (error) {
        lifecycle.terminate(error instanceof LogicalRequestError ? error.cause : 'upstream_error');
        if (error instanceof PreviousResponseNotFoundError) {
          waitForReplay();
          const downstreamPath = '/v1/responses';
          if (!error.logged) await writeSurfaceProxyLog({
            warningScope: 'responses', downstreamPath, downstreamTransport: 'websocket', dispatchTrace: lifecycle.websocketTrace,
            selected: selected ?? { channel: { id: null, routeId: null }, account: { id: null } },
            modelRequested: requestModel, modelActual: selected?.actualModel ?? null, isStream: true,
            status: 'failed', httpStatus: 400, errorMessage: error.message, usageSource: 'unknown',
            retryCount: 0, latencyMs: Date.now() - requestStartedAtMs, downstreamApiKeyId: currentAuth.key?.id ?? null,
            clientContext: detectDownstreamClientContext({ downstreamPath, headers, body: parsed }),
          });
          return await writeResponsesWebsocketError(socket, 400, error.message, error.payload);
        }
        throw error;
      } finally {
        await lifecycle.waitForNestedHandlers();
        socket.off('close', onClientClose);
        lifecycle.signal.removeEventListener('abort', onAbort);
        lifecycle.release();
      }
    } catch (error) {
      if (error instanceof LogicalRequestError || socket.readyState !== WebSocket.OPEN) return;
      await writeResponsesWebsocketError(socket, 500, 'internal websocket proxy error');
    }
  }

  for await (const [raw] of on(socket, 'message', { close: ['close'], highWaterMark: 1, lowWaterMark: 1 })) {
    if (socket.readyState !== WebSocket.OPEN) break;
    await handleTurn(raw);
  }
}
