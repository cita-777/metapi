import { responseFrame, responsePreview, responseTurn } from '../../../../test/fixtures/clients/index.mjs';
import { chatCompletionBody, chatStreamChunks } from '../../../../test/fixtures/upstream/mock-upstream.mjs';
import { logValues, resolveUsage } from '../../test-fixtures/proxyAccountingMock.js';
import { parseProxyLogMetadata } from '../../../shared/proxyLogMeta.js';
import { withConfig } from '../../test-fixtures/withConfig.js';
import { fetchMock, jsonRecords, postedJson } from '../../test-fixtures/undiciMock.js';
import Fastify, { type FastifyInstance, type FastifyReply, type FastifyRequest } from 'fastify';
import { createServer, type IncomingHttpHeaders, type Server } from 'node:http';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { z } from 'zod';
import WebSocket, { WebSocketServer } from 'ws';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, onTestFinished, vi } from 'vitest';
import { config } from '../../config.js';
import { responsesProxyRoute } from './responses.js';
import { getProxyAuthContext, proxyAuthMiddleware } from '../../middleware/auth.js';
import { resetRequestRateLimitStore } from '../../middleware/requestRateLimit.js';
import {
  createLogicalRequestLifecycle, registerLogicalRequestLifecycle, runWithLogicalRequest,
} from '../../proxy-core/logicalRequestLifecycle.js';
import * as websocketSurface from '../../proxy-core/surfaces/responsesWebsocketSurface.js';
import {
  isTurnTerminal, messageBody, sendResponseTurn, waitForSocketMessageMatching, waitForSocketMessages,
} from '../../test-fixtures/responsesWebsocket.js';
import { prepareWebsocketTurn } from '../../proxy-core/responsesContinuation.js';
import { proxyChannelCoordinator } from '../../services/proxyChannelCoordinator.js';
import {
  buildCodexSessionResponseStoreKey, getCodexSessionResponseId, resetCodexSessionResponseStore, setCodexSessionResponseId,
} from '../../proxy-core/runtime/codexSessionResponseStore.js';

const selectChannelMock = vi.fn();
const selectNextChannelMock = vi.fn();
const selectPreferredChannelMock = vi.fn();
const previewSelectedChannelMock = vi.fn();
const recordSuccessMock = vi.fn();
const recordFailureMock = vi.fn();
const endpointUpdate = vi.fn();
const authorizeDownstreamTokenMock = vi.fn();
const consumeManagedKeyRequestMock = vi.fn();
const recordManagedKeyCostUsageMock = vi.fn().mockResolvedValue(undefined);
const refreshModelsAndRebuildRoutesMock = vi.fn();
const reportProxyAllFailedMock = vi.fn();
const reportTokenExpiredMock = vi.fn();
type Schema = typeof import('../../db/index.js').schema;
type DebugRow = Schema['proxyDebugTraces']['$inferInsert'] | Schema['proxyDebugAttempts']['$inferInsert'];
const debugValues = vi.fn((_row: DebugRow) => ({ run: () => ({ lastInsertRowid: 1 }) }));
const proxyLogs = vi.hoisted(() => ({}));
const trackedClientSockets = new Set<WebSocket>();
let siteApiEndpointRows: Array<Record<string, unknown>> = [];

vi.mock('../../services/tokenRouter.js', () => ({
  tokenRouter: {
    selectChannel: (...args: unknown[]) => selectChannelMock(...args),
    selectNextChannel: (...args: unknown[]) => selectNextChannelMock(...args),
    selectPreferredChannel: (...args: unknown[]) => selectPreferredChannelMock(...args),
    previewSelectedChannel: (...args: unknown[]) => previewSelectedChannelMock(...args),
    recordSuccess: (...args: unknown[]) => recordSuccessMock(...args),
    recordFailure: (...args: unknown[]) => recordFailureMock(...args),
  },
}));

vi.mock('../../services/modelService.js', () => ({
  refreshModelsAndRebuildRoutes: (...args: unknown[]) => refreshModelsAndRebuildRoutesMock(...args),
}));

vi.mock('../../services/alertService.js', () => ({
  reportProxyAllFailed: (...args: unknown[]) => reportProxyAllFailedMock(...args),
  reportTokenExpired: (...args: unknown[]) => reportTokenExpiredMock(...args),
}));

vi.mock('../../services/downstreamApiKeyService.js', () => ({
  authorizeDownstreamToken: (...args: unknown[]) => authorizeDownstreamTokenMock(...args),
  consumeManagedKeyRequest: (...args: unknown[]) => consumeManagedKeyRequestMock(...args),
  recordManagedKeyCostUsage: (...args: unknown[]) => recordManagedKeyCostUsageMock(...args),
  isModelAllowedByPolicyOrAllowedRoutes: async (
    model: string,
    policy: { supportedModels?: string[]; allowedRouteIds?: number[]; denyAllWhenEmpty?: boolean },
  ) => {
    const supportedModels = Array.isArray(policy?.supportedModels) ? policy.supportedModels : [];
    const allowedRouteIds = Array.isArray(policy?.allowedRouteIds) ? policy.allowedRouteIds : [];
    if (supportedModels.length === 0 && allowedRouteIds.length === 0) {
      return policy?.denyAllWhenEmpty === true ? false : true;
    }
    return supportedModels.includes(model);
  },
}));

vi.mock('../../services/alertRules.js', () => ({
  isTokenExpiredError: () => false,
}));

vi.mock('../../services/proxyRetryPolicy.js', () => ({
  shouldRetryProxyRequest: () => false,
  shouldAbortSameSiteEndpointFallback: () => false,
  RETRYABLE_TIMEOUT_PATTERNS: [/(request timed out|connection timed out|read timeout|\btimed out\b)/i],
}));

vi.mock('../../services/oauth/quota.js', () => ({
  recordOauthQuotaHeadersSnapshot: async () => undefined,
  recordOauthQuotaResetHint: async () => undefined,
}));

vi.mock('../../db/index.js', () => ({
  db: {
    insert: (table: unknown) => ({ values: table === proxyLogs ? logValues : debugValues }),
    delete: () => ({ where: () => ({ run: () => ({ changes: 0 }) }) }),
    select: () => ({
      from: () => ({
        where: () => ({
          orderBy: () => ({
            all: async () => siteApiEndpointRows,
          }),
        }),
      }),
    }),
    update: () => ({
      set: (values: unknown) => ({
        where: () => ({
          run: async () => endpointUpdate(values),
        }),
      }),
    }),
  },
  schema: {
    proxyLogs,
    proxyDebugTraces: { id: {}, createdAt: {} },
    proxyDebugAttempts: {},
    siteApiEndpoints: {
      id: {},
      siteId: {},
      sortOrder: {},
    },
  },
}));

function createSseResponse(chunks: string[], status = 200) {
  const encoder = new TextEncoder();
  return new Response(new ReadableStream<Uint8Array>({
    start(controller) {
      for (const chunk of chunks) {
        controller.enqueue(encoder.encode(chunk));
      }
      controller.close();
    },
  }), {
    status,
    headers: { 'content-type': 'text/event-stream; charset=utf-8' },
  });
}

function createSelectedChannel(options?: {
  siteName?: string;
  siteUrl?: string;
  sitePlatform?: string;
  username?: string;
  extraConfig?: unknown;
  tokenValue?: string;
  actualModel?: string;
}) {
  const sitePlatform = options?.sitePlatform ?? 'codex';
  const isCodex = sitePlatform === 'codex';
  return {
    channel: { id: 11, routeId: 22 },
    site: {
      id: 44,
      name: options?.siteName ?? (isCodex ? 'codex-site' : 'openai-site'),
      url: options?.siteUrl ?? (isCodex ? 'https://chatgpt.com/backend-api/codex' : 'https://api.openai.com'),
      platform: sitePlatform,
    },
    account: {
      id: 33,
      username: options?.username ?? (isCodex ? 'codex-user@example.com' : 'openai-user@example.com'),
      extraConfig: options?.extraConfig ?? (isCodex
        ? JSON.stringify({
          credentialMode: 'session',
          oauth: {
            provider: 'codex',
            accountId: 'chatgpt-account-123',
            email: 'codex-user@example.com',
          },
        })
        : '{}'),
    },
    tokenName: 'default',
    tokenValue: options?.tokenValue ?? (isCodex ? 'oauth-access-token' : 'sk-openai-token'),
    actualModel: options?.actualModel ?? (isCodex ? 'gpt-5.4' : 'gpt-4.1'),
  };
}

function waitForSocketOpen(socket: WebSocket) {
  return new Promise<void>((resolve, reject) => {
    socket.once('open', () => resolve());
    socket.once('error', reject);
  });
}

function waitForSocketClose(socket: WebSocket) {
  return new Promise<void>((resolve) => {
    if (socket.readyState === WebSocket.CLOSED) {
      resolve();
      return;
    }
    socket.once('close', () => resolve());
  });
}

function terminateClientSocket(socket: WebSocket) {
  const closed = waitForSocketClose(socket);
  // ws 主动取消未完成的握手时会先触发一次 error，再触发 close。
  if (socket.readyState === WebSocket.CONNECTING) socket.once('error', () => {});
  socket.terminate();
  return closed;
}

function waitForSocketUpgrade(socket: WebSocket) {
  return new Promise<{ headers: IncomingHttpHeaders }>((resolve, reject) => {
    socket.once('upgrade', (response) => resolve({ headers: response.headers }));
    socket.once('error', reject);
  });
}

function upstreamUrl(server: WebSocketServer | Server) {
  const address = server.address();
  assert(address && typeof address === 'object');
  return `http://127.0.0.1:${address.port}/backend-api/codex`;
}

function createClientSocket(baseUrl: string, headers: Record<string, string> = {}) {
  return createClientSocketForPath(`${baseUrl}/v1/responses`, {
    Authorization: 'Bearer sk-global-proxy-token',
    ...headers,
  });
}

function createClientSocketForPath(path: string, headers: Record<string, string> = {}) {
  const socket = new WebSocket(path, { headers });
  trackedClientSockets.add(socket);
  socket.once('close', () => {
    trackedClientSockets.delete(socket);
  });
  return socket;
}

describe('responses websocket transport', () => {
  const handleConnection = vi.spyOn(websocketSurface, 'handleResponsesWebsocketConnection');
  let app: FastifyInstance;
  let baseUrl: string;
  let upstreamServer: WebSocketServer;
  let upstreamSiteUrl: string;
  let upstreamConnectionCount: number;
  let upstreamUpgradeHeaders: Record<string, string>;
  let upstreamPath: string | undefined;
  let upstreamFrames: string[];
  let upstreamRequests: Record<string, unknown>[];
  let upstreamMessageHandler: (socket: WebSocket, parsed: Record<string, unknown>, requestIndex: number) => void;
  let rejectedUpgradeServer: Server;
  let rejectedUpgradeSiteUrl: string;
  let rejectedUpgradeStatus: number;
  let rejectedUpgradeStatusText: string;
  let rejectedUpgradeBody: string;

  beforeAll(async () => {
    app = Fastify();
    const authenticate = (request: FastifyRequest, reply: FastifyReply) => proxyAuthMiddleware(request, reply);
    app.get('/v1/auth-check', { onRequest: authenticate }, async () => ({ ok: true }));
    await app.register(async (proxy) => {
      registerLogicalRequestLifecycle(proxy, getProxyAuthContext);
      proxy.addHook('onRequest', authenticate);
      await proxy.register(responsesProxyRoute);
    });
    const address = await app.listen({ port: 0, host: '127.0.0.1' });
    baseUrl = address.replace(/^http:/, 'ws:');

    upstreamServer = new WebSocketServer({ port: 0, host: '127.0.0.1' });
    upstreamServer.on('connection', (socket, request) => {
      upstreamConnectionCount += 1;
      upstreamPath = request.url;
      upstreamUpgradeHeaders = Object.fromEntries(
        Object.entries(request.headers)
          .map(([key, value]) => [key, Array.isArray(value) ? value[0] || '' : value || '']),
      );
      socket.on('message', (payload) => {
        upstreamFrames.push(String(payload));
        const parsed = messageBody.parse(JSON.parse(String(payload)));
        upstreamRequests.push(parsed);
        upstreamMessageHandler(socket, parsed, upstreamRequests.length);
      });
    });
    await once(upstreamServer, 'listening');
    upstreamSiteUrl = upstreamUrl(upstreamServer);

    rejectedUpgradeServer = createServer();
    rejectedUpgradeServer.on('upgrade', (_request, socket) => {
      const body = rejectedUpgradeBody;
      socket.write(
        `HTTP/1.1 ${rejectedUpgradeStatus} ${rejectedUpgradeStatusText}\r\n`
        + 'Content-Type: text/plain\r\n'
        + `Content-Length: ${Buffer.byteLength(body)}\r\n`
        + 'Connection: close\r\n'
        + '\r\n'
        + body,
      );
      socket.destroy();
    });
    rejectedUpgradeServer.listen(0, '127.0.0.1');
    await once(rejectedUpgradeServer, 'listening');
    rejectedUpgradeSiteUrl = upstreamUrl(rejectedUpgradeServer);
  });

  beforeEach(() => {
    resetCodexSessionResponseStore();
    fetchMock.mockReset();
    selectChannelMock.mockReset();
    selectNextChannelMock.mockReset();
    selectPreferredChannelMock.mockReset();
    previewSelectedChannelMock.mockReset();
    recordSuccessMock.mockReset();
    recordFailureMock.mockReset();
    endpointUpdate.mockClear();
    debugValues.mockClear();
    authorizeDownstreamTokenMock.mockReset();
    consumeManagedKeyRequestMock.mockReset();
    recordManagedKeyCostUsageMock.mockClear();
    refreshModelsAndRebuildRoutesMock.mockReset();
    reportProxyAllFailedMock.mockReset();
    reportTokenExpiredMock.mockReset();
    siteApiEndpointRows = [];

    const selectedChannel = createSelectedChannel();
    selectChannelMock.mockReturnValue(selectedChannel);
    selectNextChannelMock.mockReturnValue(null);
    selectPreferredChannelMock.mockReturnValue(null);
    previewSelectedChannelMock.mockResolvedValue(selectedChannel);
    upstreamConnectionCount = 0;
    upstreamUpgradeHeaders = {};
    upstreamRequests = [];
    upstreamFrames = [];
    withConfig({
      codexUpstreamWebsocketEnabled: true,
      openAiServiceTierRules: undefined,
    });
    rejectedUpgradeStatus = 426;
    rejectedUpgradeStatusText = 'Upgrade Required';
    rejectedUpgradeBody = 'Upgrade Required';
    authorizeDownstreamTokenMock.mockResolvedValue({
      ok: true,
      source: 'global',
      token: 'sk-global-proxy-token',
      key: null,
      policy: {
        supportedModels: [],
        allowedRouteIds: [],
        siteWeightMultipliers: {},
      },
    });
    upstreamMessageHandler = (socket, parsed, requestIndex) => {
      const responseId = `resp_upstream_${requestIndex}`;
      socket.send(JSON.stringify({
        type: 'response.completed',
        response: {
          id: responseId,
          object: 'response',
          model: parsed.model || 'gpt-5.4',
          status: 'completed',
          output: [],
          usage: {
            input_tokens: 1,
            output_tokens: 1,
            total_tokens: 2,
          },
        },
      }));
    };
  });

  afterEach(async () => {
    await Promise.all(Array.from(trackedClientSockets, terminateClientSocket));
    // 客户端关闭时，服务端可能仍在给回退的 HTTP 请求记账。
    await Promise.allSettled(handleConnection.mock.results.map(({ value }) => value));
    handleConnection.mockClear();
    resetRequestRateLimitStore();
  });

  async function recordHttpFailures(count: number, headers: Record<string, string>) {
    for (let i = 0; i < count; i++) {
      authorizeDownstreamTokenMock.mockResolvedValueOnce({
        ok: false, statusCode: 403, reason: 'invalid', error: 'Invalid API key',
      });
      const response = await app.inject({
        url: '/v1/auth-check', headers: { ...headers, 'x-api-key': 'unknown' }, remoteAddress: '127.0.0.1',
      });
      expect(response.statusCode).toBe(403);
    }

    authorizeDownstreamTokenMock.mockClear();
  }

  async function rejectedUpgrade(headers: Record<string, string>) {
    const blocked = createClientSocket(baseUrl, headers);
    const [, rejection] = await once(blocked, 'unexpected-response');
    rejection.resume();
    await terminateClientSocket(blocked);
    return rejection;
  }

  it('upgrades with x-api-key when Authorization is empty', async () => {
    const socket = createClientSocket(baseUrl, { Authorization: '', 'x-api-key': 'valid-proxy-key' });
    await waitForSocketOpen(socket);
    expect(authorizeDownstreamTokenMock).toHaveBeenCalledExactlyOnceWith('valid-proxy-key');
  });

  it('rejects a bare Bearer upgrade without spending the last available attempt', async () => {
    await recordHttpFailures(119, {});
    const rejection = await rejectedUpgrade({ Authorization: 'Bearer' });
    expect(rejection.statusCode).toBe(401);
    expect(authorizeDownstreamTokenMock).not.toHaveBeenCalled();
    const valid = createClientSocket(baseUrl);
    await waitForSocketOpen(valid);
    expect(authorizeDownstreamTokenMock).toHaveBeenCalledTimes(1);
  });

  it('shares the HTTP failure budget with upgrades and turns for the same trusted client only', async () => {
    withConfig({ trustedProxies: ['127.0.0.1'] });
    const headers = { 'x-forwarded-for': '192.0.2.1' };
    const active = createClientSocket(baseUrl, headers);
    await waitForSocketOpen(active);
    await recordHttpFailures(120, headers);
    const rejection = await rejectedUpgrade(headers);
    expect(rejection.statusCode).toBe(429);
    expect(Number(rejection.headers['retry-after'])).toBeGreaterThan(0);

    const messages = waitForSocketMessages(active, 1);
    active.send(JSON.stringify({ type: 'response.create', model: 'gpt-5.4', input: [] }));
    expect(await messages).toMatchObject([{
      type: 'error', status: 429, error: { type: 'rate_limit_error', retry_after: expect.any(Number) },
    }]);
    expect(authorizeDownstreamTokenMock).not.toHaveBeenCalled();
    const other = createClientSocket(baseUrl, { 'x-forwarded-for': '192.0.2.2' });
    await waitForSocketOpen(other);
    expect(authorizeDownstreamTokenMock).toHaveBeenCalledTimes(1);
  });

  afterAll(async () => {
    handleConnection.mockRestore();
    if (rejectedUpgradeServer) {
      await new Promise<void>((resolve) => rejectedUpgradeServer.close(() => resolve()));
    }
    if (upstreamServer) {
      for (const socket of upstreamServer.clients) socket.terminate();
      await new Promise<void>((resolve) => upstreamServer.close(() => resolve()));
    }
    if (app) {
      await app.close();
    }
  });

  it('accepts response.create over GET /v1/responses websocket and forwards streamed responses events', async () => {
    const selectedChannel = createSelectedChannel({
      siteUrl: upstreamSiteUrl,
    });
    selectChannelMock.mockReturnValue(selectedChannel);
    previewSelectedChannelMock.mockResolvedValue(selectedChannel);
    upstreamMessageHandler = (socket) => {
      socket.send(JSON.stringify({
        type: 'response.created',
        response: {
          id: 'resp_ws',
          model: 'gpt-5.4',
          created_at: 1706000000,
          status: 'in_progress',
          output: [],
        },
      }));
      socket.send(JSON.stringify({
        type: 'response.output_item.added',
        output_index: 0,
        item: {
          id: 'msg_ws',
          type: 'message',
          role: 'assistant',
          status: 'in_progress',
          content: [],
        },
      }));
      socket.send(JSON.stringify({
        type: 'response.output_text.delta',
        output_index: 0,
        item_id: 'msg_ws',
        delta: 'pong',
      }));
      socket.send(JSON.stringify({
        type: 'response.completed',
        response: {
          id: 'resp_ws',
          model: 'gpt-5.4',
          status: 'completed',
          output: [{
            id: 'msg_ws',
            type: 'message',
            role: 'assistant',
            status: 'completed',
            content: [{ type: 'output_text', text: 'pong' }],
          }],
          usage: {
            input_tokens: 3,
            output_tokens: 1,
            total_tokens: 4,
          },
        },
      }));
    };

    const socket = createClientSocket(baseUrl);
    await waitForSocketOpen(socket);
    const messagesPromise = waitForSocketMessages(socket, 4);

    socket.send(JSON.stringify({
      type: 'response.create',
      model: 'gpt-5.4',
      input: [
        {
          type: 'message',
          role: 'user',
          content: [{ type: 'input_text', text: 'hello websocket' }],
        },
      ],
    }));

    const messages = await messagesPromise;
    socket.close();

    expect(messages.map((message) => message.type)).toEqual([
      'response.created',
      'response.output_item.added',
      'response.output_text.delta',
      'response.completed',
    ]);
    expect(messages[3]).toHaveProperty('response.output.0.content.0.text', 'pong');
    expect(fetchMock).toHaveBeenCalledTimes(0);
    expect(upstreamConnectionCount).toBe(1);
  });

  function selectNativeChannel(siteUrl = upstreamSiteUrl, sitePlatform = 'openai') {
    const channel = createSelectedChannel({ sitePlatform, siteUrl: new URL(siteUrl).origin });
    const selected = { ...channel, site: { ...channel.site, preserveOriginalContent: true } };
    selectChannelMock.mockReturnValue(selected);
    previewSelectedChannelMock.mockResolvedValue(selected);
    return selected;
  }

  it('仅映射模型时保留其他字节，命中服务等级策略则按策略去掉字段', async () => {
    const { actualModel } = selectNativeChannel();
    const socket = createClientSocket(baseUrl);
    await waitForSocketOpen(socket);
    const alias = 'requested';
    const frame = responseFrame('websocketPriority', alias);
    const send = async () => {
      const terminal = waitForSocketMessageMatching(socket, isTurnTerminal);
      socket.send(JSON.stringify(frame, null, 2));
      expect((await terminal).type).toBe('response.completed');
    };
    await send();
    expect(upstreamFrames[0]).toBe(JSON.stringify({ ...frame, model: actualModel }, null, 2));
    config.openAiServiceTierRules = [{ action: 'filter', tiers: ['priority'], platforms: ['openai'] }];
    await send();
    expect(upstreamRequests[1]).not.toHaveProperty('service_tier');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('同协议 WebSocket 先按当前调用者解析本地文件，文件不存在时不派发', async () => {
    const { actualModel } = selectNativeChannel();
    const lookup = vi.spyOn(await import('../../services/proxyFileStore.js'), 'getProxyFileByPublicIdForOwner')
      .mockResolvedValue(null);
    onTestFinished(() => lookup.mockRestore());
    const socket = createClientSocket(baseUrl);
    await waitForSocketOpen(socket);
    const terminal = waitForSocketMessageMatching(socket, isTurnTerminal);
    socket.send(JSON.stringify(responseFrame('websocketFile', actualModel)));
    expect(await terminal).toMatchObject({ type: 'error', status: 404 });
    expect(lookup).toHaveBeenCalledWith('file-metapi-deleted', { ownerType: 'global_proxy_token', ownerId: 'global' });
    expect(upstreamConnectionCount).toBe(0);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('共用会话 ID 的两个客户端各自握手，关闭其中一个不影响另一个', async () => {
    const { actualModel } = selectNativeChannel();
    const connect = (agent: string) => createClientSocket(baseUrl, { 'session-id': 'conversation', 'User-Agent': agent });
    const first = connect('first');
    const second = connect('second');
    await Promise.all([waitForSocketOpen(first), waitForSocketOpen(second)]);
    await sendResponseTurn(first, actualModel);
    expect(upstreamUpgradeHeaders['user-agent']).toBe('first');
    await sendResponseTurn(second, actualModel);
    expect(upstreamUpgradeHeaders['user-agent']).toBe('second');
    await terminateClientSocket(first);
    await sendResponseTurn(second, actualModel, 'Reply only OK', 'resp_upstream_2');
    expect(upstreamConnectionCount).toBe(2);
    expect(upstreamRequests[2].previous_response_id).toBe('resp_upstream_2');
  });

  it('失败帧已含用量时只结算一次，不换地址或改走 HTTP 重发', async () => {
    const { actualModel } = selectNativeChannel();
    siteApiEndpointRows = [{ id: 901, siteId: 44, url: upstreamSiteUrl, enabled: true, sortOrder: 0 }];
    const failure = JSON.stringify({
      type: 'error', status: 503, error: { message: 'unavailable' },
      usage: { input_tokens: 3, output_tokens: 1, total_tokens: 4 },
    }, null, 2);
    upstreamMessageHandler = (upstream) => upstream.send(failure);
    const socket = createClientSocket(baseUrl);
    await waitForSocketOpen(socket);
    const received = once(socket, 'message');
    expect((await sendResponseTurn(socket, actualModel)).type).toBe('error');
    expect(String((await received)[0])).toBe(failure);
    expect(upstreamRequests).toHaveLength(1);
    expect(fetchMock).not.toHaveBeenCalled();
    await vi.waitFor(() => expect(logValues).toHaveBeenCalledTimes(1));
    expect(logValues.mock.calls[0][0]).toMatchObject({ totalTokens: 4, status: 'failed' });
    expect(endpointUpdate).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({
      cooldownUntil: expect.any(String), lastFailureReason: expect.stringContaining('503'),
    }));
  });

  it('上游收到生成请求后直接断连，记录地址故障并停止派发', async () => {
    const { actualModel } = selectNativeChannel();
    siteApiEndpointRows = [{ id: 901, siteId: 44, url: upstreamSiteUrl, enabled: true, sortOrder: 0 }];
    upstreamMessageHandler = (ws) => {
      siteApiEndpointRows = [];
      ws.terminate();
    };
    const socket = createClientSocket(baseUrl);
    await waitForSocketOpen(socket);
    expect((await sendResponseTurn(socket, actualModel)).type).toBe('error');
    expect(upstreamRequests).toHaveLength(1);
    expect(fetchMock).not.toHaveBeenCalled();
    expect(endpointUpdate).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({
      cooldownUntil: expect.any(String), lastFailureReason: expect.any(String),
    }));
  });

  it('下游已经开始关闭时到达的上游事件不会使地址进入冷却', async () => {
    const { actualModel } = selectNativeChannel();
    siteApiEndpointRows = [{ id: 901, siteId: 44, url: upstreamSiteUrl, enabled: true, sortOrder: 0 }];
    const socket = createClientSocket(baseUrl);
    await waitForSocketOpen(socket);
    const downstream = handleConnection.mock.calls[0][1];
    const finish = upstreamMessageHandler;
    upstreamMessageHandler = (...args) => {
      // 让服务端保持在 CLOSING，直到它处理完最后一帧。
      socket.pause();
      downstream.close();
      finish(...args);
    };
    try {
      socket.send(JSON.stringify(responseTurn(actualModel, 'Reply only OK')));
      await vi.waitFor(() => expect(logValues).toHaveBeenCalledTimes(1));
      expect(endpointUpdate).not.toHaveBeenCalled();
      expect(upstreamRequests).toHaveLength(1);
      expect(fetchMock).not.toHaveBeenCalled();
    } finally {
      socket.resume();
    }
  });

  it.each([
    ['codex', false], ['codex', true], ['openai', false], ['openai', true],
  ] as const)('%s 同一会话只在同一下游密钥重连时续接，回退 HTTP %s', async (platform, fallback) => {
    const selected = platform === 'openai' ? selectNativeChannel() : createSelectedChannel({ siteUrl: upstreamSiteUrl });
    selectChannelMock.mockReturnValue(selected);
    const model = selected.actualModel;
    const connect = async (id: number) => {
      authorizeDownstreamTokenMock.mockResolvedValue({
        ok: true, source: 'managed', key: { id, name: 'test' }, token: 'local-' + id,
        policy: { supportedModels: [], allowedRouteIds: [], siteWeightMultipliers: {} },
      });
      const socket = createClientSocket(baseUrl, { session_id: 'shared', Authorization: 'Bearer local-' + id });
      await waitForSocketOpen(socket);
      return socket;
    };
    const first = await connect(1);
    expect((await sendResponseTurn(first, model)).type).toBe('response.completed');
    await terminateClientSocket(first);
    if (fallback) {
      if (platform === 'openai') selectNativeChannel(rejectedUpgradeSiteUrl);
      else selectChannelMock.mockReturnValue(createSelectedChannel({ siteUrl: rejectedUpgradeSiteUrl }));
      fetchMock.mockImplementation(async () => createSseResponse([
        'data: {"type":"response.completed","response":{"id":"resp_fallback","status":"completed","output":[]}}\n\n',
      ]));
    }
    for (const [id, expected] of [[2, undefined], [1, 'resp_upstream_1'], [1, fallback ? 'resp_fallback' : 'resp_upstream_3']] as const) {
      const socket = await connect(id);
      const received = waitForSocketMessageMatching(socket, isTurnTerminal);
      socket.send(JSON.stringify(responseFrame('websocketToolResult', model)));
      expect((await received).type).toBe('response.completed');
      await terminateClientSocket(socket);
      const body = fallback ? postedJson(fetchMock.mock.calls.length - 1).body : upstreamRequests.at(-1);
      expect(body?.previous_response_id).toBe(expected);
    }
  });

  it.each(['json', 'sse'])('HTTP 回退到 Chat %s 后，显式续接转换得到的 ID 使用完整历史', async (format) => {
    const { actualModel } = selectNativeChannel(rejectedUpgradeSiteUrl);
    fetchMock.mockImplementation(async (url: string) => {
      if (url.endsWith('/responses')) return Response.json({ error: { message: 'endpoint not found' } }, { status: 404 });
      return format === 'sse' ? createSseResponse([chatStreamChunks(actualModel)]) : Response.json(chatCompletionBody(actualModel));
    });
    const sessionId = 'converted-chat';
    const sessionKey = buildCodexSessionResponseStoreKey({ sessionId, siteId: 44, accountId: 33, channelId: 11 });
    setCodexSessionResponseId(sessionKey, 'resp_stale');
    const socket = createClientSocket(baseUrl, { session_id: sessionId });
    await waitForSocketOpen(socket);
    const first = await sendResponseTurn(socket, actualModel, 'one');
    expect(first.type).toBe('response.completed');
    const id = first.response?.id;
    assert(typeof id === 'string' && id);
    const second = await sendResponseTurn(socket, actualModel, 'two', id);
    expect(second.type).toBe('response.completed');
    const last = postedJson(fetchMock.mock.calls.length - 1);
    expect(last.url).toContain('/chat/completions');
    expect(last.body).not.toHaveProperty('previous_response_id');
    expect(last.body.messages).toMatchObject([{ role: 'user' }, { role: 'assistant' }, { role: 'user' }]);
    await terminateClientSocket(socket);
    await handleConnection.mock.results[0].value;
    selectNativeChannel();
    const reconnected = createClientSocket(baseUrl, { session_id: sessionId });
    await waitForSocketOpen(reconnected);
    const terminal = waitForSocketMessageMatching(reconnected, isTurnTerminal);
    reconnected.send(JSON.stringify(responseFrame('websocketToolResult', actualModel)));
    expect((await terminal).type).toBe('response.completed');
    expect(upstreamRequests.at(-1)).not.toHaveProperty('previous_response_id');
  });

  it('握手后的密钥归属变化时不派发，也不消费新密钥的次数', async () => {
    const { actualModel } = selectNativeChannel();
    const socket = createClientSocket(baseUrl);
    await waitForSocketOpen(socket);
    authorizeDownstreamTokenMock.mockResolvedValueOnce({
      ok: true, source: 'managed', key: { id: 3, name: 'test' }, token: 'local',
      policy: { supportedModels: [], allowedRouteIds: [], siteWeightMultipliers: {} },
    });
    expect(await sendResponseTurn(socket, actualModel)).toMatchObject({ type: 'error', status: 401 });
    expect(consumeManagedKeyRequestMock).not.toHaveBeenCalled();
    expect(upstreamConnectionCount).toBe(0);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it.each(['同账号', '其他账号', '未提供账号', '未开启'])('Codex 登录站点仅为同账号保留原文和路由信息（%s）', async (mode) => {
    const channel = selectNativeChannel(upstreamSiteUrl, 'codex');
    if (mode === '未开启') channel.site.preserveOriginalContent = false;
    const socket = createClientSocket(baseUrl, {
      ...(mode === '未提供账号' ? {} : { 'chatgpt-account-id': mode === '其他账号' ? 'other' : 'chatgpt-account-123' }),
      'x-codex-installation-id': 'installation', 'x-codex-routing-hint': 'route',
      'x-codex-exclude-stream-fields': 'fields', Cookie: 'private',
    });
    await waitForSocketOpen(socket);
    const frame = JSON.stringify({ ...responseTurn(channel.actualModel, 'Reply only OK'), store: false }, null, 2);
    const terminal = waitForSocketMessageMatching(socket, isTurnTerminal);
    socket.send(frame);
    expect((await terminal).type).toBe('response.completed');
    socket.close();
    expect(upstreamUpgradeHeaders).toMatchObject({
      authorization: 'Bearer ' + channel.tokenValue, 'chatgpt-account-id': 'chatgpt-account-123',
    });
    expect(upstreamUpgradeHeaders).not.toHaveProperty('cookie');
    if (mode === '同账号') {
      expect(upstreamFrames).toEqual([frame]);
      expect(upstreamUpgradeHeaders).toMatchObject({
        'x-codex-installation-id': 'installation', 'x-codex-routing-hint': 'route',
        'x-codex-exclude-stream-fields': 'fields',
      });
      expect(upstreamUpgradeHeaders).not.toHaveProperty('session_id');
    } else {
      expect(upstreamFrames).not.toContain(frame);
      expect(upstreamUpgradeHeaders).not.toHaveProperty('x-codex-routing-hint');
      expect(upstreamUpgradeHeaders).not.toHaveProperty('x-codex-installation-id');
    }
  });

  it.each(['openai', 'sub2api'])('%s 同协议 API Key 保留预览、续接与上游事件的原文，握手只沿用允许的客户端字段', async (platform) => {
    const channel = selectNativeChannel(upstreamSiteUrl, platform);
    const socket = createClientSocket(baseUrl, {
      'X-Stainless-Lang': 'js', 'X-Codex-Exclude': 'field', 'X-Metapi-Internal': 'private', Cookie: 'private',
    });
    await waitForSocketOpen(socket);
    const responses: string[] = [];
    upstreamMessageHandler = (ws, _, index) => {
      const created = { type: 'response.created', response: { id: 'resp_' + index, status: 'in_progress' } };
      const completed = {
        type: 'response.completed',
        response: { id: 'resp_' + index, status: 'completed', output: [],
          ...(index === 2 ? { usage: { input_tokens: 3, output_tokens: 1, total_tokens: 4 } } : {}) },
      };
      for (const event of [created, completed]) {
        responses.push(JSON.stringify(event, null, 2));
        ws.send(responses.at(-1)!);
      }
    };
    const received: string[] = [];
    socket.on('message', (bytes) => received.push(String(bytes)));
    const frames = [responsePreview(channel.actualModel), responseTurn(channel.actualModel, 'Reply only OK', 'resp_1')]
      .map((turn) => JSON.stringify(turn, null, 2));
    for (const frame of frames) {
      const terminal = waitForSocketMessageMatching(socket, isTurnTerminal);
      socket.send(frame);
      expect((await terminal).type).toBe('response.completed');
    }
    socket.close();
    expect(upstreamConnectionCount).toBe(1);
    expect(upstreamPath).toBe('/v1/responses');
    expect(upstreamFrames).toEqual(frames);
    expect(received).toEqual(responses);
    expect(upstreamUpgradeHeaders).toMatchObject({
      authorization: 'Bearer ' + channel.tokenValue, 'x-stainless-lang': 'js', 'x-codex-exclude': 'field',
    });
    for (const name of ['cookie', 'x-metapi-internal', 'openai-beta', 'originator', 'content-type', 'session_id']) {
      expect(upstreamUpgradeHeaders).not.toHaveProperty(name);
    }
    expect(fetchMock).not.toHaveBeenCalled();
    await vi.waitFor(() => expect(logValues).toHaveBeenCalledTimes(2));
    expect(logValues.mock.calls.map(([row]) => row.totalTokens)).toEqual([null, 4]);
  });

  it('uses the configured site api endpoint pool for codex websocket transport', async () => {
    siteApiEndpointRows = [{
      id: 901,
      siteId: 44,
      url: upstreamSiteUrl,
      enabled: true,
      sortOrder: 0,
      cooldownUntil: null,
      lastSelectedAt: null,
      lastFailedAt: null,
      lastFailureReason: null,
      updatedAt: null,
    }];
    const selectedChannel = createSelectedChannel({
      siteUrl: rejectedUpgradeSiteUrl,
    });
    selectChannelMock.mockReturnValue(selectedChannel);
    previewSelectedChannelMock.mockResolvedValue(selectedChannel);

    const socket = createClientSocket(baseUrl);
    await waitForSocketOpen(socket);
    const messagePromise = waitForSocketMessageMatching(
      socket,
      (message) => message?.type === 'response.completed',
    );

    socket.send(JSON.stringify({
      type: 'response.create',
      model: 'gpt-5.4',
      input: [],
    }));

    const message = await messagePromise;
    socket.close();

    expect(message?.type).toBe('response.completed');
    expect(fetchMock).toHaveBeenCalledTimes(0);
    expect(upstreamConnectionCount).toBe(1);
  });

  it('preserves the site endpoint exhaustion message on websocket errors', async () => {
    siteApiEndpointRows = [{
      id: 902,
      siteId: 44,
      url: upstreamSiteUrl,
      enabled: false,
      sortOrder: 0,
      cooldownUntil: null,
      lastSelectedAt: null,
      lastFailedAt: null,
      lastFailureReason: null,
      updatedAt: null,
    }];
    const selectedChannel = createSelectedChannel({
      siteUrl: rejectedUpgradeSiteUrl,
    });
    selectChannelMock.mockReturnValue(selectedChannel);
    previewSelectedChannelMock.mockResolvedValue(selectedChannel);

    const socket = createClientSocket(baseUrl);
    await waitForSocketOpen(socket);
    const errorPromise = waitForSocketMessageMatching(
      socket,
      (message) => message?.type === 'error',
    );

    socket.send(JSON.stringify({
      type: 'response.create',
      model: 'gpt-5.4',
      input: [],
    }));

    const errorMessage = await errorPromise;
    socket.close();

    expect(errorMessage).toMatchObject({
      type: 'error',
      status: 408,
      error: {
        message: '当前站点的 API 请求地址均不可用',
      },
    });
    expect(fetchMock).toHaveBeenCalledTimes(0);
    expect(upstreamConnectionCount).toBe(0);
  });

  it('echoes x-codex-turn-state on websocket upgrade responses', async () => {
    const socket = createClientSocket(baseUrl, {
      'x-codex-turn-state': 'turn-state-123',
    });

    const [upgrade] = await Promise.all([
      waitForSocketUpgrade(socket),
      waitForSocketOpen(socket),
    ]);
    socket.close();

    expect(upgrade.headers['x-codex-turn-state']).toBe('turn-state-123');
  });

  it('reuses one upstream codex websocket session across sequential websocket turns', async () => {
    withConfig({ codexResponsesWebsocketBeta: 'responses_websockets=2099-01-01' });
    const selectedChannel = createSelectedChannel({
      siteUrl: upstreamSiteUrl,
    });
    selectChannelMock.mockReturnValue(selectedChannel);
    previewSelectedChannelMock.mockResolvedValue(selectedChannel);

    const socket = createClientSocket(baseUrl, {
      'x-codex-turn-state': 'turn-state-123',
      'x-codex-beta-features': 'feature-a,feature-b',
    });
    await waitForSocketOpen(socket);
    const firstMessagesPromise = waitForSocketMessages(socket, 1);

    socket.send(JSON.stringify({
      type: 'response.create',
      model: 'gpt-5.4',
      input: [],
    }));

    const firstMessages = await firstMessagesPromise;

    const secondMessagesPromise = waitForSocketMessages(socket, 1);
    socket.send(JSON.stringify({
      type: 'response.create',
      model: 'gpt-5.4',
      previous_response_id: firstMessages[0]?.response?.id,
      input: [],
    }));

    const secondMessages = await secondMessagesPromise;
    socket.close();

    expect(fetchMock).toHaveBeenCalledTimes(0);
    expect(firstMessages[0]?.type).toBe('response.completed');
    expect(secondMessages[0]?.type).toBe('response.completed');
    expect(upstreamConnectionCount).toBe(1);
    expect(upstreamRequests).toHaveLength(2);
    expect(upstreamRequests[0]).toMatchObject({
      type: 'response.create',
      model: 'gpt-5.4',
    });
    expect(upstreamRequests[1]).toMatchObject({
      type: 'response.create',
      previous_response_id: firstMessages[0]?.response?.id,
    });
    expect(upstreamUpgradeHeaders['x-codex-turn-state']).toBe('turn-state-123');
    expect(upstreamUpgradeHeaders['x-codex-beta-features']).toBe('feature-a,feature-b');
    expect(upstreamUpgradeHeaders['openai-beta']).toContain('responses_websockets=2099-01-01');
  });

  it('infers previous_response_id for websocket tool-output follow-up turns when the client omits it', async () => {
    const selectedChannel = createSelectedChannel({
      siteUrl: upstreamSiteUrl,
    });
    selectChannelMock.mockReturnValue(selectedChannel);
    previewSelectedChannelMock.mockResolvedValue(selectedChannel);

    const socket = createClientSocket(baseUrl, {
      session_id: 'ws-session-prev-infer',
    });
    await waitForSocketOpen(socket);

    const firstResponsePromise = waitForSocketMessageMatching(
      socket,
      (message) => message?.type === 'response.completed',
    );
    socket.send(JSON.stringify({
      type: 'response.create',
      model: 'gpt-5.4',
      input: [],
    }));
    const firstResponse = await firstResponsePromise;

    const secondResponsePromise = waitForSocketMessageMatching(
      socket,
      (message) => message?.type === 'response.completed' && message?.response?.id === 'resp_upstream_2',
    );
    socket.send(JSON.stringify({
      type: 'response.create',
      model: 'gpt-5.4',
      input: [
        {
          id: 'tool_out_ws_1',
          type: 'function_call_output',
          call_id: 'call_ws_1',
          output: '{"ok":true}',
        },
      ],
    }));
    await secondResponsePromise;
    socket.close();

    expect(firstResponse?.response?.id).toBe('resp_upstream_1');
    expect(upstreamRequests).toHaveLength(2);
    expect(upstreamRequests[1]).toMatchObject({
      type: 'response.create',
      previous_response_id: 'resp_upstream_1',
      input: [
        {
          id: 'tool_out_ws_1',
          type: 'function_call_output',
          call_id: 'call_ws_1',
          output: '{"ok":true}',
        },
      ],
    });
  });

  it('infers previous_response_id for websocket tool-output follow-up turns when the client only sends conversation_id', async () => {
    const selectedChannel = createSelectedChannel({
      siteUrl: upstreamSiteUrl,
    });
    selectChannelMock.mockReturnValue(selectedChannel);
    previewSelectedChannelMock.mockResolvedValue(selectedChannel);

    const socket = createClientSocket(baseUrl, {
      conversation_id: 'ws-conversation-prev-infer',
    });
    await waitForSocketOpen(socket);

    const firstResponsePromise = waitForSocketMessageMatching(
      socket,
      (message) => message?.type === 'response.completed',
    );
    socket.send(JSON.stringify({
      type: 'response.create',
      model: 'gpt-5.4',
      input: [],
    }));
    const firstResponse = await firstResponsePromise;

    const secondResponsePromise = waitForSocketMessageMatching(
      socket,
      (message) => message?.type === 'response.completed' && message?.response?.id === 'resp_upstream_2',
    );
    socket.send(JSON.stringify({
      type: 'response.create',
      model: 'gpt-5.4',
      input: [
        {
          id: 'tool_out_ws_conv_1',
          type: 'function_call_output',
          call_id: 'call_ws_conv_1',
          output: '{"ok":true}',
        },
      ],
    }));
    await secondResponsePromise;
    socket.close();

    expect(firstResponse?.response?.id).toBe('resp_upstream_1');
    expect(upstreamUpgradeHeaders.session_id).toBe('ws-conversation-prev-infer');
    expect(upstreamUpgradeHeaders.conversation_id).toBe('ws-conversation-prev-infer');
    expect(upstreamRequests).toHaveLength(2);
    expect(upstreamRequests[1]).toMatchObject({
      type: 'response.create',
      previous_response_id: 'resp_upstream_1',
      input: [
        {
          id: 'tool_out_ws_conv_1',
          type: 'function_call_output',
          call_id: 'call_ws_conv_1',
          output: '{"ok":true}',
        },
      ],
    });
  });

  it('preserves websocket continuation across downstream reconnects on the same conversation_id', async () => {
    const selectedChannel = createSelectedChannel({
      siteUrl: upstreamSiteUrl,
    });
    selectChannelMock.mockReturnValue(selectedChannel);
    previewSelectedChannelMock.mockResolvedValue(selectedChannel);

    const firstSocket = createClientSocket(baseUrl, {
      conversation_id: 'ws-conversation-reconnect-1',
    });
    await waitForSocketOpen(firstSocket);

    const firstResponsePromise = waitForSocketMessageMatching(
      firstSocket,
      (message) => message?.type === 'response.completed' && message?.response?.id === 'resp_upstream_1',
    );
    firstSocket.send(JSON.stringify({
      type: 'response.create',
      model: 'gpt-5.4',
      input: [],
    }));
    await firstResponsePromise;
    firstSocket.close();
    await waitForSocketClose(firstSocket);

    const secondSocket = createClientSocket(baseUrl, {
      conversation_id: 'ws-conversation-reconnect-1',
    });
    await waitForSocketOpen(secondSocket);

    const secondResponsePromise = waitForSocketMessageMatching(
      secondSocket,
      (message) => message?.type === 'response.completed' && message?.response?.id === 'resp_upstream_2',
    );
    secondSocket.send(JSON.stringify({
      type: 'response.create',
      model: 'gpt-5.4',
      input: [
        {
          id: 'tool_out_ws_reconnect_1',
          type: 'function_call_output',
          call_id: 'call_ws_reconnect_1',
          output: '{"ok":true}',
        },
      ],
    }));
    await secondResponsePromise;
    secondSocket.close();

    expect(upstreamConnectionCount).toBe(2);
    expect(upstreamRequests).toHaveLength(2);
    expect(upstreamRequests[1]).toMatchObject({
      type: 'response.create',
      previous_response_id: 'resp_upstream_1',
      input: [
        {
          id: 'tool_out_ws_reconnect_1',
          type: 'function_call_output',
          call_id: 'call_ws_reconnect_1',
          output: '{"ok":true}',
        },
      ],
    });
  });

  it('logs a single dispatch when the first explicit websocket continuation is missing', async () => {
    const selectedChannel = createSelectedChannel({
      siteUrl: upstreamSiteUrl,
    });
    selectChannelMock.mockReturnValue(selectedChannel);
    previewSelectedChannelMock.mockResolvedValue(selectedChannel);
    upstreamMessageHandler = (socket, parsed, requestIndex) => {
      if (requestIndex === 1) {
        socket.send(JSON.stringify({
          type: 'error',
          error: {
            message: 'previous_response_not_found',
            code: 'previous_response_not_found',
            type: 'invalid_request_error',
          },
        }));
        return;
      }
      socket.send(JSON.stringify({
        type: 'response.completed',
        response: {
          id: 'resp_upstream_recovered',
          object: 'response',
          model: parsed.model || 'gpt-5.4',
          status: 'completed',
          output: [],
          usage: {
            input_tokens: 1,
            output_tokens: 1,
            total_tokens: 2,
          },
        },
      }));
    };

    const socket = createClientSocket(baseUrl, {
      session_id: 'ws-session-prev-recovery',
    });
    await waitForSocketOpen(socket);

    const responsePromise = waitForSocketMessageMatching(
      socket,
      (message) => message?.type === 'error' || message?.type === 'response.completed',
    );
    socket.send(JSON.stringify({
      type: 'response.create',
      model: 'gpt-5.4',
      previous_response_id: 'resp_stale_ws',
      input: [
        {
          id: 'tool_out_ws_retry_1',
          type: 'function_call_output',
          call_id: 'call_ws_retry_1',
          output: '{"retry":true}',
        },
      ],
    }));
    expect(await responsePromise).toMatchObject({
      type: 'error', status: 400, error: { code: 'previous_response_not_found' },
    });
    socket.close();

    expect(upstreamRequests).toHaveLength(1);
    expect(upstreamRequests[0]).toMatchObject({
      type: 'response.create',
      previous_response_id: 'resp_stale_ws',
    });
    await vi.waitFor(() => expect(parseProxyLogMetadata(logValues.mock.calls.at(-1)?.[0].errorMessage ?? '').protocol)
      .toMatchObject({ downstreamTransport: 'websocket', upstreamTransport: 'websocket',
        dispatchCount: 1, retryReasons: [] }));
  });

  it.each([
    { channelId: 11, accountId: 33, dispatchCount: 2, retryReasons: ['transport'] },
    { channelId: 12, accountId: 33, dispatchCount: 1, retryReasons: [] },
    { channelId: 11, accountId: 34, dispatchCount: 1, retryReasons: [] },
  ])('only includes WebSocket sends owned by HTTP channel $channelId and account $accountId', async ({
    channelId, accountId, dispatchCount, retryReasons,
  }) => {
    const original = createSelectedChannel({ siteUrl: rejectedUpgradeSiteUrl });
    const fallback = createSelectedChannel({ siteUrl: rejectedUpgradeSiteUrl });
    fallback.channel.id = channelId;
    fallback.account.id = accountId;
    selectChannelMock.mockReturnValueOnce(original).mockReturnValue(fallback);
    previewSelectedChannelMock.mockResolvedValue(original);
    siteApiEndpointRows = [{ id: 901, siteId: 44, url: upstreamSiteUrl, enabled: true, sortOrder: 0 }];
    // 首个地址已收到模型请求，轮换到的地址拒绝升级，随后才走 HTTP。
    upstreamMessageHandler = (socket) => {
      siteApiEndpointRows = [];
      socket.send(JSON.stringify({ type: 'error', status: 503, error: { message: 'unavailable' } }));
    };
    fetchMock.mockResolvedValueOnce(createSseResponse([
      'data: {"type":"response.completed","response":{"id":"resp_fallback","model":"gpt-5.4","status":"completed","output":[],"usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2}}}\n\n',
      'data: [DONE]\n\n',
    ]));
    const socket = createClientSocket(baseUrl);
    await waitForSocketOpen(socket);
    const terminal = waitForSocketMessageMatching(socket, (message) =>
      message?.type === 'response.completed' || message?.type === 'error');
    socket.send(JSON.stringify({ type: 'response.create', model: 'gpt-5.4', input: [] }));
    expect((await terminal)?.type).toBe('response.completed');
    socket.close();
    expect(upstreamRequests).toHaveLength(1);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    await vi.waitFor(() => expect(logValues).toHaveBeenCalledTimes(1));
    expect(logValues).toHaveBeenCalledWith(expect.objectContaining({ channelId, accountId, totalTokens: 2 }));
    expect(parseProxyLogMetadata(logValues.mock.calls[0][0].errorMessage ?? '').protocol).toMatchObject({
      downstreamTransport: 'websocket', upstreamTransport: 'sse', dispatchCount, retryReasons,
    });
    expect(recordSuccessMock).toHaveBeenCalledTimes(1);
    expect(recordFailureMock).not.toHaveBeenCalled();
  });

  it('falls back to the HTTP responses executor when the upstream codex websocket upgrade returns 426', async () => {
    const selectedChannel = createSelectedChannel({
      siteUrl: rejectedUpgradeSiteUrl,
    });
    selectChannelMock.mockReturnValue(selectedChannel);
    previewSelectedChannelMock.mockResolvedValue(selectedChannel);
    fetchMock.mockResolvedValueOnce(createSseResponse([
      'event: response.completed\n',
      'data: {"type":"response.completed","response":{"id":"resp_http_fallback","model":"gpt-5.4","status":"completed","output":[],"usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2}}}\n\n',
      'data: [DONE]\n\n',
    ]));

    const socket = createClientSocket(baseUrl);
    await waitForSocketOpen(socket);
    const messagesPromise = waitForSocketMessageMatching(
      socket,
      (message) => message?.type === 'response.completed',
    );

    socket.send(JSON.stringify({
      type: 'response.create',
      model: 'gpt-5.4',
      input: [],
    }));

    const message = await messagesPromise;
    socket.close();

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(message?.type).toBe('response.completed');
    expect(message?.response?.id).toBe('resp_http_fallback');
    await vi.waitFor(() => expect(parseProxyLogMetadata(logValues.mock.calls.at(-1)?.[0].errorMessage ?? '').protocol)
      .toMatchObject({ downstreamTransport: 'websocket', upstreamTransport: 'sse', dispatchCount: 1 }));
  });

  it('treats response.incomplete as a terminal HTTP fallback payload without appending websocket error', async () => {
    const selectedChannel = createSelectedChannel({
      siteUrl: rejectedUpgradeSiteUrl,
    });
    selectChannelMock.mockReturnValue(selectedChannel);
    previewSelectedChannelMock.mockResolvedValue(selectedChannel);
    fetchMock.mockResolvedValueOnce(createSseResponse([
      'event: response.incomplete\n',
      'data: {"type":"response.incomplete","response":{"id":"resp_http_incomplete","model":"gpt-5.4","status":"incomplete","output":[{"id":"msg_http_incomplete","type":"message","role":"assistant","status":"incomplete","content":[{"type":"output_text","text":"partial"}]}],"output_text":"partial","incomplete_details":{"reason":"max_output_tokens"},"usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2}}}\n\n',
      'data: [DONE]\n\n',
    ]));

    const socket = createClientSocket(baseUrl);
    await waitForSocketOpen(socket);
    const messagesPromise = waitForSocketMessages(socket, 2);

    socket.send(JSON.stringify({
      type: 'response.create',
      model: 'gpt-5.4',
      input: [],
    }));

    const messages = await messagesPromise;
    socket.close();

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(messages.map((message) => message?.type)).toEqual([
      'response.created',
      'response.incomplete',
    ]);
    expect(messages.some((message) => message?.type === 'error')).toBe(false);
    const terminalMessage = messages[1];
    expect(terminalMessage).toHaveProperty('response.incomplete_details.reason', 'max_output_tokens');
  });

  it('falls back to the HTTP responses executor when the upstream codex websocket upgrade returns 401', async () => {
    rejectedUpgradeStatus = 401;
    rejectedUpgradeStatusText = 'Unauthorized';
    rejectedUpgradeBody = JSON.stringify({
      error: {
        message: 'expired token',
        type: 'invalid_request_error',
      },
    });
    const selectedChannel = createSelectedChannel({
      siteUrl: rejectedUpgradeSiteUrl,
    });
    selectChannelMock.mockReturnValue(selectedChannel);
    previewSelectedChannelMock.mockResolvedValue(selectedChannel);
    fetchMock.mockResolvedValueOnce(createSseResponse([
      'event: response.completed\n',
      'data: {"type":"response.completed","response":{"id":"resp_http_fallback_401","model":"gpt-5.4","status":"completed","output":[],"usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2}}}\n\n',
      'data: [DONE]\n\n',
    ]));

    const socket = createClientSocket(baseUrl);
    await waitForSocketOpen(socket);
    const messagesPromise = waitForSocketMessageMatching(
      socket,
      (message) => message?.type === 'response.completed',
    );

    socket.send(JSON.stringify({
      type: 'response.create',
      model: 'gpt-5.4',
      input: [],
    }));

    const message = await messagesPromise;
    socket.close();

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(message?.type).toBe('response.completed');
    expect(message?.response?.id).toBe('resp_http_fallback_401');
  });

  it('treats response.incomplete as a terminal HTTP fallback event instead of appending a websocket error', async () => {
    rejectedUpgradeStatus = 426;
    rejectedUpgradeStatusText = 'Upgrade Required';
    rejectedUpgradeBody = JSON.stringify({
      error: {
        message: 'upgrade required',
        type: 'invalid_request_error',
      },
    });
    const selectedChannel = createSelectedChannel({
      siteUrl: rejectedUpgradeSiteUrl,
    });
    selectChannelMock.mockReturnValue(selectedChannel);
    previewSelectedChannelMock.mockResolvedValue(selectedChannel);
    fetchMock.mockResolvedValueOnce(createSseResponse([
      'event: response.incomplete\n',
      'data: {"type":"response.incomplete","response":{"id":"resp_http_incomplete","model":"gpt-5.4","status":"incomplete","output":[{"id":"msg_incomplete","type":"message","role":"assistant","status":"incomplete","content":[{"type":"output_text","text":"partial"}]}],"output_text":"partial","incomplete_details":{"reason":"max_output_tokens"},"usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2}}}\n\n',
      'data: [DONE]\n\n',
    ]));

    fetchMock.mockResolvedValueOnce(createSseResponse([
      'data: {"type":"response.completed","response":{"id":"resp_next","model":"gpt-5.4","status":"completed","output":[]}}\n\n',
      'data: [DONE]\n\n',
    ]));

    const socket = createClientSocket(baseUrl);
    await waitForSocketOpen(socket);
    // 同一连接按轮次串行处理。先订阅两个终态，首轮多发的错误即便与 incomplete 同批到达也会被捕获。
    const received = waitForSocketMessages(socket, 2, { match: isTurnTerminal });
    socket.send(JSON.stringify({ type: 'response.create', model: 'gpt-5.4', input: [] }));
    socket.send(JSON.stringify({ type: 'response.create', model: 'gpt-5.4', input: 'next' }));

    expect(await received).toMatchObject([
      { type: 'response.incomplete', response: { id: 'resp_http_incomplete' } },
      { type: 'response.completed', response: { id: 'resp_next' } },
    ]);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    socket.close();
  });

  it('preserves previous_response_id when websocket upgrade fallback uses HTTP on incremental-capable upstreams', async () => {
    rejectedUpgradeStatus = 426;
    rejectedUpgradeStatusText = 'Upgrade Required';
    rejectedUpgradeBody = JSON.stringify({
      error: {
        message: 'upgrade required',
        type: 'invalid_request_error',
      },
    });

    const selectedChannel = createSelectedChannel({
      siteUrl: rejectedUpgradeSiteUrl,
    });
    selectChannelMock.mockReturnValue(selectedChannel);
    previewSelectedChannelMock.mockResolvedValue(selectedChannel);
    fetchMock
      .mockResolvedValueOnce(createSseResponse([
        'event: response.completed\n',
        'data: {"type":"response.completed","response":{"id":"resp_http_fallback_1","model":"gpt-5.4","status":"completed","output":[{"id":"msg_1","type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":"first"}]}],"usage":{"input_tokens":3,"output_tokens":1,"total_tokens":4}}}\n\n',
        'data: [DONE]\n\n',
      ]))
      .mockResolvedValueOnce(createSseResponse([
        'event: response.completed\n',
        'data: {"type":"response.completed","response":{"id":"resp_http_fallback_2","model":"gpt-5.4","status":"completed","output":[{"id":"msg_2","type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":"second"}]}],"usage":{"input_tokens":5,"output_tokens":1,"total_tokens":6}}}\n\n',
        'data: [DONE]\n\n',
      ]));

    const socket = createClientSocket(baseUrl);
    await waitForSocketOpen(socket);
    const firstResponsePromise = waitForSocketMessageMatching(
      socket,
      (message) => message?.type === 'response.completed',
    );

    socket.send(JSON.stringify({
      type: 'response.create',
      model: 'gpt-5.4',
      instructions: 'be helpful',
      input: [],
    }));

    const firstMessage = await firstResponsePromise;
    const secondResponsePromise = waitForSocketMessageMatching(
      socket,
      (message) => message?.type === 'response.completed' && message?.response?.id === 'resp_http_fallback_2',
    );
    socket.send(JSON.stringify({
      type: 'response.create',
      model: 'gpt-5.4',
      previous_response_id: 'resp_http_fallback_1',
      input: [
        {
          id: 'tool_out_1',
          type: 'function_call_output',
          call_id: 'call_1',
          output: 'tool result',
        },
      ],
    }));

    await secondResponsePromise;
    socket.close();

    expect(firstMessage?.type).toBe('response.completed');
    expect(fetchMock).toHaveBeenCalledTimes(2);
    const secondBody = postedJson(1).body;
    expect(secondBody.previous_response_id).toBe('resp_http_fallback_1');
    expect(secondBody.input).toEqual([
      {
        id: 'tool_out_1',
        type: 'function_call_output',
        call_id: 'call_1',
        output: 'tool result',
      },
    ]);
  });

  it('carries forward incomplete-turn output into the next fallback websocket request input', async () => {
    rejectedUpgradeStatus = 426;
    rejectedUpgradeStatusText = 'Upgrade Required';
    rejectedUpgradeBody = JSON.stringify({
      error: {
        message: 'upgrade required',
        type: 'invalid_request_error',
      },
    });

    const selectedChannel = createSelectedChannel({
      siteUrl: rejectedUpgradeSiteUrl,
    });
    selectChannelMock.mockReturnValue(selectedChannel);
    previewSelectedChannelMock.mockResolvedValue(selectedChannel);
    fetchMock
      .mockResolvedValueOnce(createSseResponse([
        'event: response.incomplete\n',
        'data: {"type":"response.incomplete","response":{"id":"resp_http_incomplete_1","model":"gpt-5.4","status":"incomplete","output":[{"id":"msg_http_incomplete_1","type":"message","role":"assistant","status":"incomplete","content":[{"type":"output_text","text":"carry me"}]}],"output_text":"carry me","incomplete_details":{"reason":"max_output_tokens"},"usage":{"input_tokens":3,"output_tokens":1,"total_tokens":4}}}\n\n',
        'data: [DONE]\n\n',
      ]))
      .mockResolvedValueOnce(createSseResponse([
        'event: response.completed\n',
        'data: {"type":"response.completed","response":{"id":"resp_http_incomplete_2","model":"gpt-5.4","status":"completed","output":[],"usage":{"input_tokens":5,"output_tokens":1,"total_tokens":6}}}\n\n',
        'data: [DONE]\n\n',
      ]));

    const socket = createClientSocket(baseUrl);
    await waitForSocketOpen(socket);
    const firstResponsePromise = waitForSocketMessageMatching(
      socket,
      (message) => message?.type === 'response.incomplete',
    );

    socket.send(JSON.stringify({
      type: 'response.create',
      model: 'gpt-5.4',
      input: [],
    }));

    const firstMessage = await firstResponsePromise;
    const secondResponsePromise = waitForSocketMessageMatching(
      socket,
      (message) => message?.type === 'response.completed',
    );
    socket.send(JSON.stringify({
      type: 'response.create',
      model: 'gpt-5.4',
      input: [
        {
          type: 'message',
          role: 'user',
          content: [{ type: 'input_text', text: 'continue' }],
        },
      ],
    }));

    await secondResponsePromise;
    socket.close();

    expect(firstMessage?.type).toBe('response.incomplete');
    expect(fetchMock).toHaveBeenCalledTimes(2);
    const secondBody = postedJson(1).body;
    const inputItems = jsonRecords.parse(secondBody.input);
    expect(inputItems).toHaveLength(2);
    expect(inputItems[0]).toMatchObject({
      type: 'message',
      role: 'assistant',
      status: 'incomplete',
      content: [{ type: 'output_text', text: 'carry me' }],
    });
    expect(inputItems[1]).toEqual({
      type: 'message',
      role: 'user',
      content: [{ type: 'input_text', text: 'continue' }],
    });
  });

  it('carries forward terminal output from incomplete HTTP fallback turns on non-incremental upstreams', async () => {
    rejectedUpgradeStatus = 426;
    rejectedUpgradeStatusText = 'Upgrade Required';
    rejectedUpgradeBody = JSON.stringify({
      error: {
        message: 'upgrade required',
        type: 'invalid_request_error',
      },
    });

    const selectedChannel = createSelectedChannel({
      sitePlatform: 'openai',
      siteUrl: rejectedUpgradeSiteUrl,
      actualModel: 'gpt-4.1',
    });
    selectChannelMock.mockReturnValue(selectedChannel);
    previewSelectedChannelMock.mockResolvedValue(selectedChannel);
    fetchMock
      .mockResolvedValueOnce(createSseResponse([
        'event: response.incomplete\n',
        'data: {"type":"response.incomplete","response":{"id":"resp_http_incomplete_1","model":"gpt-4.1","status":"incomplete","output":[{"id":"msg_1","type":"message","role":"assistant","status":"incomplete","content":[{"type":"output_text","text":"partial tool call"}]}],"output_text":"partial tool call","incomplete_details":{"reason":"max_output_tokens"},"usage":{"input_tokens":3,"output_tokens":1,"total_tokens":4}}}\n\n',
        'data: [DONE]\n\n',
      ]))
      .mockResolvedValueOnce(createSseResponse([
        'event: response.completed\n',
        'data: {"type":"response.completed","response":{"id":"resp_http_complete_2","model":"gpt-4.1","status":"completed","output":[{"id":"msg_2","type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":"done"}]}],"usage":{"input_tokens":5,"output_tokens":1,"total_tokens":6}}}\n\n',
        'data: [DONE]\n\n',
      ]));

    const socket = createClientSocket(baseUrl);
    await waitForSocketOpen(socket);

    const firstResponsePromise = waitForSocketMessageMatching(
      socket,
      (message) => message?.type === 'response.incomplete',
    );
    socket.send(JSON.stringify({
      type: 'response.create',
      model: 'gpt-4.1',
      instructions: 'be helpful',
      input: [
        {
          id: 'msg_user_1',
          type: 'message',
          role: 'user',
          content: [{ type: 'input_text', text: 'call the tool' }],
        },
      ],
    }));
    await firstResponsePromise;

    const secondResponsePromise = waitForSocketMessageMatching(
      socket,
      (message) => message?.type === 'response.completed',
    );
    socket.send(JSON.stringify({
      type: 'response.create',
      previous_response_id: 'resp_http_incomplete_1',
      input: [
        {
          id: 'tool_out_1',
          type: 'function_call_output',
          call_id: 'call_1',
          output: 'tool result',
        },
      ],
    }));
    await secondResponsePromise;
    socket.close();

    expect(fetchMock).toHaveBeenCalledTimes(2);
    const secondBody = postedJson(1).body;
    expect(secondBody.previous_response_id).toBeUndefined();
    expect(secondBody.model).toBe('gpt-4.1');
    expect(secondBody.instructions).toBe('be helpful');
    const inputItems = jsonRecords.parse(secondBody.input);
    expect(inputItems).toHaveLength(3);
    expect(inputItems[0]).toEqual({
      id: 'msg_user_1',
      type: 'message',
      role: 'user',
      content: [{ type: 'input_text', text: 'call the tool' }],
    });
    expect(inputItems[1]).toMatchObject({
      type: 'message',
      role: 'assistant',
      status: 'incomplete',
      content: [{ type: 'output_text', text: 'partial tool call' }],
    });
    expect(inputItems[2]).toEqual({
      id: 'tool_out_1',
      type: 'function_call_output',
      call_id: 'call_1',
      output: 'tool result',
    });
  });

  it('preserves query parameter auth when websocket transport falls back to the HTTP responses route', async () => {
    rejectedUpgradeStatus = 401;
    rejectedUpgradeStatusText = 'Unauthorized';
    rejectedUpgradeBody = JSON.stringify({
      error: {
        message: 'expired token',
        type: 'invalid_request_error',
      },
    });
    const selectedChannel = createSelectedChannel({
      siteUrl: rejectedUpgradeSiteUrl,
    });
    selectChannelMock.mockReturnValue(selectedChannel);
    previewSelectedChannelMock.mockResolvedValue(selectedChannel);
    authorizeDownstreamTokenMock.mockResolvedValueOnce({
      ok: true,
      source: 'global',
      token: 'sk-query-auth',
      key: null,
      policy: {
        supportedModels: [],
        allowedRouteIds: [],
        siteWeightMultipliers: {},
      },
    });
    fetchMock.mockResolvedValueOnce(createSseResponse([
      'event: response.completed\n',
      'data: {"type":"response.completed","response":{"id":"resp_http_fallback_query","model":"gpt-5.4","status":"completed","output":[],"usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2}}}\n\n',
      'data: [DONE]\n\n',
    ]));

    const socket = createClientSocketForPath(`${baseUrl}/v1/responses?key=sk-query-auth`);
    await waitForSocketOpen(socket);
    const messagesPromise = waitForSocketMessages(socket, 1);

    socket.send(JSON.stringify({
      type: 'response.create',
      model: 'gpt-5.4',
      input: [],
    }));

    const messages = await messagesPromise;
    socket.close();

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(messages[0]?.response?.id).toBe('resp_http_fallback_query');
  });

  it('rejects websocket turns whose model is blocked by the downstream key policy before channel selection', async () => {
    authorizeDownstreamTokenMock.mockResolvedValue({
      ok: true,
      source: 'managed',
      token: 'sk-managed-denied',
      key: {
        id: 99,
        name: 'limited-key',
      },
      policy: {
        supportedModels: ['gpt-4.1'],
        allowedRouteIds: [],
        siteWeightMultipliers: {},
      },
    });

    const socket = createClientSocket(baseUrl);
    await waitForSocketOpen(socket);
    const messagesPromise = waitForSocketMessages(socket, 1);

    socket.send(JSON.stringify({
      type: 'response.create',
      model: 'gpt-5.4',
      input: [],
    }));

    const messages = await messagesPromise;
    socket.close();

    expect(messages[0]).toMatchObject({
      type: 'error',
      status: 403,
    });
    expect(selectChannelMock).not.toHaveBeenCalled();
  });

  it('merges follow-up response.create payloads when the selected upstream does not support incremental mode', async () => {
    const selectedChannel = createSelectedChannel({
      sitePlatform: 'openai',
      actualModel: 'gpt-4.1',
    });
    selectChannelMock.mockReturnValue(selectedChannel);
    previewSelectedChannelMock.mockResolvedValue(selectedChannel);
    fetchMock
      .mockResolvedValueOnce(createSseResponse([
        'event: response.output_item.done\n',
        'data: {"type":"response.output_item.done","output_index":0,"item":{"id":"fc_1","type":"function_call","call_id":"call_1"}}\n\n',
        'event: response.output_item.done\n',
        'data: {"type":"response.output_item.done","output_index":1,"item":{"id":"msg_1","type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":"call tool"}]}}\n\n',
        'event: response.completed\n',
        'data: {"type":"response.completed","response":{"id":"resp_ws_1","model":"gpt-4.1","status":"completed","output":[{"id":"fc_1","type":"function_call","call_id":"call_1"},{"id":"msg_1","type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":"call tool"}]}],"usage":{"input_tokens":3,"output_tokens":1,"total_tokens":4}}}\n\n',
        'data: [DONE]\n\n',
      ]))
      .mockResolvedValueOnce(createSseResponse([
        'event: response.completed\n',
        'data: {"type":"response.completed","response":{"id":"resp_ws_2","model":"gpt-4.1","status":"completed","output":[{"id":"msg_2","type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":"done"}]}],"usage":{"input_tokens":5,"output_tokens":1,"total_tokens":6}}}\n\n',
        'data: [DONE]\n\n',
      ]));

    const socket = createClientSocket(baseUrl);
    await waitForSocketOpen(socket);

    const firstResponsePromise = waitForSocketMessageMatching(
      socket,
      (message) => message?.type === 'response.completed',
    );
    socket.send(JSON.stringify({
      type: 'response.create',
      model: 'gpt-4.1',
      instructions: 'be helpful',
      input: [
        {
          id: 'msg_user_1',
          type: 'message',
          role: 'user',
          content: [{ type: 'input_text', text: 'call the tool' }],
        },
      ],
    }));
    await firstResponsePromise;

    const secondResponsePromise = waitForSocketMessageMatching(
      socket,
      (message) => message?.type === 'response.completed',
    );
    socket.send(JSON.stringify({
      type: 'response.create',
      previous_response_id: 'resp_ws_1',
      input: [
        {
          id: 'tool_out_1',
          type: 'function_call_output',
          call_id: 'call_1',
          output: 'tool result',
        },
      ],
    }));
    await secondResponsePromise;
    socket.close();

    expect(fetchMock).toHaveBeenCalledTimes(2);
    const firstBody = postedJson().body;
    const secondBody = postedJson(1).body;

    expect(firstBody.input).toHaveLength(1);
    expect(secondBody.previous_response_id).toBeUndefined();
    expect(secondBody.model).toBe('gpt-4.1');
    expect(secondBody.instructions).toBe('be helpful');
    const inputItems = jsonRecords.parse(secondBody.input);
    expect(inputItems).toHaveLength(4);
    expect(inputItems[0]).toEqual({
      id: 'msg_user_1',
      type: 'message',
      role: 'user',
      content: [{ type: 'input_text', text: 'call the tool' }],
    });
    expect(inputItems[1]).toMatchObject({
      id: 'fc_1',
      type: 'function_call',
      call_id: 'call_1',
    });
    expect(inputItems[2]).toEqual({
      id: 'msg_1',
      type: 'message',
      role: 'assistant',
      status: 'completed',
      content: [{ type: 'output_text', text: 'call tool' }],
    });
    expect(inputItems[3]).toEqual({
      id: 'tool_out_1',
      type: 'function_call_output',
      call_id: 'call_1',
      output: 'tool result',
    });
  });

  it('applies service_tier policy to websocket frames before upstream dispatch', async () => {
    config.openAiServiceTierRules = [{
      action: 'filter',
      tiers: ['priority'],
      platforms: ['openai'],
    }];
    const selectedChannel = createSelectedChannel({
      sitePlatform: 'openai',
      actualModel: 'gpt-4.1',
    });
    selectChannelMock.mockReturnValue(selectedChannel);
    previewSelectedChannelMock.mockResolvedValue(selectedChannel);
    fetchMock.mockResolvedValueOnce(createSseResponse([
      'event: response.completed\n',
      'data: {"type":"response.completed","response":{"id":"resp_ws_tier","model":"gpt-4.1","status":"completed","output":[],"usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2}}}\n\n',
      'data: [DONE]\n\n',
    ]));

    const socket = createClientSocket(baseUrl);
    await waitForSocketOpen(socket);
    const responsePromise = waitForSocketMessageMatching(
      socket,
      (message) => message?.type === 'response.completed',
    );
    socket.send(JSON.stringify({
      type: 'response.create',
      model: 'gpt-4.1',
      service_tier: 'fast',
      input: [],
    }));
    await responsePromise;
    socket.close();

    const forwardedBody = postedJson().body;
    expect(forwardedBody.service_tier).toBeUndefined();
    config.openAiServiceTierRules = undefined;
  });

  it('blocks websocket service_tier before upstream dispatch', async () => {
    config.openAiServiceTierRules = [{
      action: 'block',
      tiers: ['priority'],
      platforms: ['openai'],
    }];
    const selectedChannel = createSelectedChannel({
      sitePlatform: 'openai',
      actualModel: 'gpt-4.1',
    });
    selectChannelMock.mockReturnValue(selectedChannel);
    previewSelectedChannelMock.mockResolvedValue(selectedChannel);

    const socket = createClientSocket(baseUrl);
    await waitForSocketOpen(socket);
    const errorPromise = waitForSocketMessageMatching(
      socket,
      (message) => message?.type === 'error',
    );
    socket.send(JSON.stringify({
      type: 'response.create',
      model: 'gpt-4.1',
      service_tier: 'fast',
      input: [],
    }));
    const message = await errorPromise;
    socket.close();

    expect(message.status).toBe(400);
    expect(message).toHaveProperty('error.message', expect.stringContaining('service_tier'));
    expect(fetchMock).not.toHaveBeenCalled();
    config.openAiServiceTierRules = undefined;
  });

  it('keeps streamed output items for follow-up turns when the terminal HTTP fallback payload has an empty output array', async () => {
    const selectedChannel = createSelectedChannel({
      sitePlatform: 'openai',
      actualModel: 'gpt-4.1',
    });
    selectChannelMock.mockReturnValue(selectedChannel);
    previewSelectedChannelMock.mockResolvedValue(selectedChannel);
    fetchMock
      .mockResolvedValueOnce(createSseResponse([
        'event: response.output_item.done\n',
        'data: {"type":"response.output_item.done","output_index":0,"item":{"id":"fc_1","type":"function_call","call_id":"call_1"}}\n\n',
        'event: response.output_item.done\n',
        'data: {"type":"response.output_item.done","output_index":1,"item":{"id":"msg_1","type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":"call tool"}]}}\n\n',
        'event: response.completed\n',
        'data: {"type":"response.completed","response":{"id":"resp_ws_empty_output","model":"gpt-4.1","status":"completed","output":[],"usage":{"input_tokens":3,"output_tokens":1,"total_tokens":4}}}\n\n',
        'data: [DONE]\n\n',
      ]))
      .mockResolvedValueOnce(createSseResponse([
        'event: response.completed\n',
        'data: {"type":"response.completed","response":{"id":"resp_ws_followup","model":"gpt-4.1","status":"completed","output":[{"id":"msg_2","type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":"done"}]}],"usage":{"input_tokens":5,"output_tokens":1,"total_tokens":6}}}\n\n',
        'data: [DONE]\n\n',
      ]));

    const socket = createClientSocket(baseUrl);
    await waitForSocketOpen(socket);

    const firstResponsePromise = waitForSocketMessageMatching(
      socket,
      (message) => message?.type === 'response.completed',
    );
    socket.send(JSON.stringify({
      type: 'response.create',
      model: 'gpt-4.1',
      instructions: 'be helpful',
      input: [
        {
          id: 'msg_user_1',
          type: 'message',
          role: 'user',
          content: [{ type: 'input_text', text: 'call the tool' }],
        },
      ],
    }));
    await firstResponsePromise;

    const secondResponsePromise = waitForSocketMessageMatching(
      socket,
      (message) => message?.type === 'response.completed',
    );
    socket.send(JSON.stringify({
      type: 'response.create',
      model: 'gpt-4.1',
      instructions: 'be helpful',
      previous_response_id: 'resp_ws_empty_output',
      input: [
        {
          id: 'tool_out_1',
          type: 'function_call_output',
          call_id: 'call_1',
          output: 'tool result',
        },
      ],
    }));
    await secondResponsePromise;
    socket.close();

    expect(fetchMock).toHaveBeenCalledTimes(2);
    const secondBody = postedJson(1).body;

    const inputItems = jsonRecords.parse(secondBody.input);
    expect(inputItems).toHaveLength(4);
    expect(inputItems[1]).toMatchObject({
      id: 'fc_1',
      type: 'function_call',
      call_id: 'call_1',
    });
    expect(inputItems[2]).toEqual({
      id: 'msg_1',
      type: 'message',
      role: 'assistant',
      status: 'completed',
      content: [{ type: 'output_text', text: 'call tool' }],
    });
  });

  it('serializes websocket messages per connection so follow-up turns wait for the previous HTTP fallback to finish', async () => {
    const selectedChannel = createSelectedChannel({
      sitePlatform: 'openai',
      actualModel: 'gpt-4.1',
    });
    selectChannelMock.mockReturnValue(selectedChannel);
    previewSelectedChannelMock.mockResolvedValue(selectedChannel);
    const firstResponseGate = Promise.withResolvers<Response>();
    fetchMock
      .mockImplementationOnce(() => firstResponseGate.promise)
      .mockResolvedValueOnce(createSseResponse([
        'event: response.completed\n',
        'data: {"type":"response.completed","response":{"id":"resp_ws_2","model":"gpt-4.1","status":"completed","output":[{"id":"msg_2","type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":"done"}]}],"usage":{"input_tokens":5,"output_tokens":1,"total_tokens":6}}}\n\n',
        'data: [DONE]\n\n',
      ]));

    const socket = createClientSocket(baseUrl);
    await waitForSocketOpen(socket);

    socket.send(JSON.stringify({
      type: 'response.create',
      model: 'gpt-4.1',
      instructions: 'be helpful',
      input: [
        {
          id: 'msg_user_1',
          type: 'message',
          role: 'user',
          content: [{ type: 'input_text', text: 'call the tool' }],
        },
      ],
    }));

    await vi.waitFor(() => expect(fetchMock).toHaveBeenCalledOnce());

    socket.send(JSON.stringify({
      type: 'response.create',
      previous_response_id: 'resp_ws_1',
      input: [
        {
          id: 'tool_out_1',
          type: 'function_call_output',
          call_id: 'call_1',
          output: 'tool result',
        },
      ],
    }));

    // 收到 pong 时，服务端已经读到同一条连接中排在 ping 前面的第二轮请求。
    const pong = once(socket, 'pong');
    socket.ping();
    await pong;
    expect(fetchMock).toHaveBeenCalledOnce();

    const secondTurnPromise = waitForSocketMessageMatching(
      socket,
      (message) => message?.type === 'response.completed' && message?.response?.id === 'resp_ws_2',
    );
    firstResponseGate.resolve(createSseResponse([
      'event: response.output_item.done\n',
      'data: {"type":"response.output_item.done","output_index":0,"item":{"id":"fc_1","type":"function_call","call_id":"call_1"}}\n\n',
      'event: response.output_item.done\n',
      'data: {"type":"response.output_item.done","output_index":1,"item":{"id":"msg_1","type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":"call tool"}]}}\n\n',
      'event: response.completed\n',
      'data: {"type":"response.completed","response":{"id":"resp_ws_1","model":"gpt-4.1","status":"completed","output":[{"id":"fc_1","type":"function_call","call_id":"call_1"},{"id":"msg_1","type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":"call tool"}]}],"usage":{"input_tokens":3,"output_tokens":1,"total_tokens":4}}}\n\n',
      'data: [DONE]\n\n',
    ]));

    const secondTurnMessage = await secondTurnPromise;
    socket.close();

    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(secondTurnMessage).toMatchObject({
      type: 'response.completed',
      response: {
        id: 'resp_ws_2',
      },
    });
    const secondBody = postedJson(1).body;
    const inputItems = jsonRecords.parse(secondBody.input);
    expect(inputItems).toHaveLength(4);
    expect(inputItems[0]).toEqual({
      id: 'msg_user_1',
      type: 'message',
      role: 'user',
      content: [{ type: 'input_text', text: 'call the tool' }],
    });
    expect(inputItems[1]).toMatchObject({
      id: 'fc_1',
      type: 'function_call',
      call_id: 'call_1',
    });
    expect(inputItems[2]).toEqual({
      id: 'msg_1',
      type: 'message',
      role: 'assistant',
      status: 'completed',
      content: [{ type: 'output_text', text: 'call tool' }],
    });
    expect(inputItems[3]).toEqual({
      id: 'tool_out_1',
      type: 'function_call_output',
      call_id: 'call_1',
      output: 'tool result',
    });
  });

  describe('对话续接', () => {
    const model = 'gpt-5.4';
    const sessionKey = buildCodexSessionResponseStoreKey({ sessionId: 'ws-switch', siteId: 44, accountId: 33, channelId: 11 });
    const user = (text: string) => ({ type: 'message', role: 'user', content: [{ type: 'input_text', text }] });
    const answer = (text: string) => ({
      id: 'msg_' + text, type: 'message', role: 'assistant', status: 'completed', content: [{ type: 'output_text', text }],
    });
    const call = { id: 'fc_1', type: 'function_call', call_id: 'call_1', name: 'lookup', arguments: '{}', status: 'completed' };
    const toolResult = { type: 'function_call_output', call_id: 'call_1', output: 'result' };
    type Target = 'Codex' | '换站点' | '换账号' | '换通道' | 'HTTP' | '升级失败后 HTTP 换账号';
    let socket: WebSocket;
    beforeEach(async () => {
      socket = createClientSocket(baseUrl, { 'session-id': 'ws-switch' });
      await waitForSocketOpen(socket);
    });

    function sendTurn(body: Record<string, unknown>) {
      const terminal = waitForSocketMessageMatching(socket, isTurnTerminal);
      socket.send(JSON.stringify({ type: 'response.create', ...body }));
      return terminal;
    }

    async function turn(target: Target, index: number, input: unknown, output: unknown[], status = 'completed', useId = true) {
      const channel = target === 'HTTP'
        ? createSelectedChannel({ sitePlatform: 'openai', actualModel: model })
        : createSelectedChannel({ siteUrl: upstreamSiteUrl });
      if (target === '换站点') channel.site.id++;
      if (target === '换通道') channel.channel.id++;
      if (target === '换账号' || target === '升级失败后 HTTP 换账号') channel.account.id++;
      if (target === '升级失败后 HTTP 换账号') {
        selectChannelMock.mockReturnValueOnce(createSelectedChannel({ siteUrl: rejectedUpgradeSiteUrl }));
      }
      selectChannelMock.mockReturnValue(channel);
      const event = {
        type: 'response.' + status,
        response: { id: 'resp_' + index, model, status, output, usage: { input_tokens: 1, output_tokens: 1, total_tokens: 2 } },
      };
      upstreamMessageHandler = (upstream) => upstream.send(JSON.stringify(event));
      const http = target === 'HTTP' || target === '升级失败后 HTTP 换账号';
      if (http) {
        fetchMock.mockResolvedValueOnce(status === 'error'
          ? new Response('{"error":{"message":"forbidden"}}', { status: 403 })
          : createSseResponse(['data: ' + JSON.stringify(event) + '\n\n', 'data: [DONE]\n\n']));
      }
      const terminal = await sendTurn({
        input: [input],
        ...(index === 1 ? { model, instructions: 'remember' } : useId && { previous_response_id: 'resp_' + (index - 1) }),
      });
      expect(terminal.type).toBe(status === 'error' ? 'error' : event.type);
      expect(upstreamRequests.length + fetchMock.mock.calls.length).toBe(index);
      const request = http ? postedJson(-1).body : upstreamRequests.at(-1);
      assert(request);
      return request;
    }

    it.each([
      ['HTTP', 'Codex'], ['Codex', 'HTTP'], ['Codex', '换站点'], ['Codex', '换账号'], ['Codex', '换通道'],
      ['Codex', '升级失败后 HTTP 换账号'], ['Codex', 'Codex'],
    ] as const)('%s 到 %s 时只向原上游增量提交工具结果', async (from, to) => {
      await turn(from, 1, user('question'), [call]);
      const next = await turn(to, 2, toolResult, []);
      expect(next).toMatchObject({ model, instructions: 'remember' });
      expect(next.previous_response_id).toBe(from === to ? 'resp_1' : undefined);
      expect(next.input).toEqual(from === to ? [toolResult] : [user('question'), call, toolResult]);
    });

    it.each(['HTTP', '换通道'] as const)('连续增量后转到 %s 时完整重建历史', async (target) => {
      await turn('Codex', 1, user('one'), [answer('first')]);
      const second = await turn('Codex', 2, user('two'), [answer('second')]);
      const third = await turn('Codex', 3, user('three'), [answer('third')]);
      expect(second).toMatchObject({ previous_response_id: 'resp_1', input: [user('two')] });
      expect(third).toMatchObject({ previous_response_id: 'resp_2', input: [user('three')] });
      const next = await turn(target, 4, user('four'), []);
      expect(next.previous_response_id).toBeUndefined();
      expect(next.input).toEqual([user('one'), answer('first'), user('two'), answer('second'), user('three'), answer('third'), user('four')]);
    });

    function originalChannel(siteUrl: string) {
      const channel = createSelectedChannel({ siteUrl, extraConfig: '{"credentialMode":"apikey"}' });
      return { ...channel, site: { ...channel.site, preserveOriginalContent: true } };
    }

    async function sendOriginalTurn(events: unknown[]) {
      selectChannelMock.mockReturnValue(originalChannel(upstreamSiteUrl));
      upstreamMessageHandler = (upstream) => {
        for (const event of events) upstream.send(JSON.stringify(event));
      };
      const received = waitForSocketMessages(socket, events.length);
      socket.send(JSON.stringify({ type: 'response.create', model, input: [user('one')] }));
      expect(await received).toEqual(events);
    }

    async function sendTurnWithDeltas() {
      await sendOriginalTurn([
        ...['想', '想'].map(delta => ({ type: 'response.reasoning_summary_text.delta', output_index: 0, item_id: 'rs_1', delta })),
        { type: 'response.output_item.done', output_index: 0, item: { id: 'rs_1', type: 'reasoning', summary: [] } },
        { type: 'response.output_item.added', output_index: 1, item: {
          id: 'msg_1', type: 'message', role: 'assistant', status: 'in_progress', content: [],
        } },
        ...['<think>', '答', '答</think>'].map(delta => ({ type: 'response.output_text.delta', item_id: 'msg_1', delta })),
        { type: 'response.completed', response: { id: 'resp_1', status: 'completed', output: [] } },
      ]);
      return [
        user('one'),
        { type: 'reasoning', id: 'rs_1', summary: [{ type: 'summary_text', text: '想想' }] },
        { role: 'assistant', id: 'msg_1', status: 'completed', content: [{ type: 'output_text', text: '<think>答答</think>' }] },
      ];
    }

    async function captureTurnLogs() {
      const debug = await import('../../services/proxyDebugTraceRuntime.js');
      const trace = vi.spyOn(debug, 'startSurfaceProxyDebugTrace');
      const attempt = vi.spyOn(debug, 'safeInsertSurfaceProxyDebugAttempt');
      onTestFinished(() => {
        trace.mockRestore();
        attempt.mockRestore();
      });
      return () => JSON.stringify([logValues.mock.calls, debugValues.mock.calls, trace.mock.calls, attempt.mock.calls]);
    }

    it.each(['换通道', 'HTTP'] as const)('终帧输出为空时，%s 仍带上原样交付的思考和正文增量', async (target) => {
      const history = await sendTurnWithDeltas();
      const logs = await captureTurnLogs();
      const next = await turn(target, 2, user('two'), []);
      expect(next.previous_response_id).toBeUndefined();
      expect(next.input).toMatchObject([...history, user('two')]);
      expect(logs()).not.toMatch(/想想|答答/);
    });

    it.each(['换通道', 'HTTP'] as const)('快照省略工具输入和摘要时，%s 重建历史保留原始增量', async (target) => {
      const custom = target === '换通道';
      const item = custom
        ? { id: 'ct_1', type: 'custom_tool_call', call_id: 'call_1', name: 'patch', input: '', status: 'completed' }
        : call;
      const result = custom ? { ...toolResult, type: 'custom_tool_call_output' } : toolResult;
      const event = custom ? 'response.custom_tool_call_input' : 'response.function_call_arguments';
      const pieces = custom ? ['{}', ' 原文', ' 原文'] : ['{"q":"', '原文', '"}'];
      const reasoning = { type: 'reasoning', id: 'rs_a', summary: [{ type: 'summary_text', text: '' }] };
      await sendOriginalTurn([
        { type: 'response.reasoning_summary_text.delta', output_index: 0, item_id: reasoning.id, delta: '摘要片段' },
        { type: 'response.output_item.done', output_index: 0, item: reasoning },
        { type: 'response.output_item.added', output_index: 1, item: { ...item, status: 'in_progress' } },
        ...pieces.map(delta => ({ type: event + '.delta', item_id: item.id, delta })),
        { type: event + '.done', item_id: item.id },
        { type: 'response.output_item.done', output_index: 1, item },
        { type: 'response.completed', response: { id: 'resp_1', status: 'completed', output: custom ? [reasoning, item] : [] } },
      ]);
      const logs = await captureTurnLogs();
      const next = await turn(target, 2, result, []);
      expect(next.previous_response_id).toBeUndefined();
      expect(next.input).toMatchObject([
        user('one'), { ...reasoning, summary: [{ text: '摘要片段' }] },
        { ...item, [custom ? 'input' : 'arguments']: pieces.join('') }, result,
      ]);
      expect(logs()).not.toMatch(/摘要片段|原文/);
    });

    it('升级失败后以实际完成 HTTP 请求的 Codex 账号为续接来源', async () => {
      await turn('Codex', 1, user('one'), [answer('first')]);
      await turn('升级失败后 HTTP 换账号', 2, user('two'), [answer('second')]);
      const next = await turn('换账号', 3, user('three'), []);
      expect(next).toMatchObject({ previous_response_id: 'resp_2', input: [user('three')] });
    });

    describe('上游找不到上一轮响应', () => {
      const missing = {
        type: 'error', status: 400,
        error: { code: 'previous_response_not_found', type: 'invalid_request_error', message: 'Previous response not found' },
      };
      const completed = {
        type: 'response.completed',
        response: { id: 'resp_ok', model, status: 'completed', output: [answer('done')] },
      };
      describe('续接状态表', () => {
        type Path = 'WebSocket' | 'HTTP' | '非增量 HTTP';
        const initial = {
          type: 'response.completed',
          response: { id: 'resp_base', model, status: 'completed', output: [call] },
        };
        const prefix = [user('prefix'), call];
        const replay = [user('full'), call, toolResult];
        const rejected = { type: 'error', status: 400, error: { code: missing.error.code } };

        function bindChannel(
          channel = createSelectedChannel({ sitePlatform: 'openai', actualModel: model, siteUrl: upstreamSiteUrl }),
          downstreamApiKeyId?: number,
        ) {
          withConfig({ proxyStickySessionEnabled: true });
          selectChannelMock.mockReturnValue(channel);
          selectPreferredChannelMock.mockReturnValue(channel);
          const key = proxyChannelCoordinator.buildStickySessionKey({
            clientKind: 'codex', sessionId: 'ws-switch', requestedModel: model, downstreamPath: '/v1/responses', downstreamApiKeyId,
          });
          proxyChannelCoordinator.bindStickyChannel(key, channel.channel.id);
          onTestFinished(() => proxyChannelCoordinator.clearStickyChannel(key));
          return () => proxyChannelCoordinator.getStickyChannelId(key);
        }

        async function exchange(
          path: Path, id: number | '换账号', body: Record<string, unknown>,
          ...events: (Record<string, unknown> | (() => Record<string, unknown>))[]
        ) {
          const channel = path === '非增量 HTTP'
            ? createSelectedChannel({ sitePlatform: 'openai', actualModel: model, siteUrl: upstreamSiteUrl })
            : createSelectedChannel({ siteUrl: path === 'HTTP' ? rejectedUpgradeSiteUrl : upstreamSiteUrl });
          if (id === '换账号') channel.account.id++;
          else channel.channel.id = id;
          // 升级失败后才换到 HTTP 实际选中的通道，覆盖两次选择不一致的情况。
          if (path === 'HTTP') selectChannelMock.mockReturnValueOnce(createSelectedChannel({ siteUrl: rejectedUpgradeSiteUrl }));
          selectChannelMock.mockReturnValue(channel);
          const sent: Record<string, unknown>[] = [];
          function respond(request: Record<string, unknown>) {
            sent.push(request);
            const event = events[Math.min(sent.length, events.length) - 1] ?? completed;
            return typeof event === 'function' ? event() : event;
          }
          upstreamMessageHandler = (upstream, request) => upstream.send(JSON.stringify(respond(request)));
          fetchMock.mockImplementation(async (_, init) => {
            const event = respond(messageBody.parse(JSON.parse(init.body)));
            return event.type === 'error'
              ? Response.json(event, { status: Number(event.status) })
              : createSseResponse(['data: ' + JSON.stringify(event) + '\n\n', 'data: [DONE]\n\n']);
          });
          const beforeHttp = fetchMock.mock.calls.length;
          const beforeWs = upstreamRequests.length;
          const terminal = await sendTurn({ model, ...body });
          expect(fetchMock.mock.calls.length - beforeHttp).toBe(path === 'WebSocket' ? 0 : sent.length);
          expect(upstreamRequests.length - beforeWs).toBe(path === 'WebSocket' ? sent.length : 0);
          return { terminal, sent };
        }

        async function reopen() {
          socket.close();
          await waitForSocketClose(socket);
          socket = createClientSocket(baseUrl, { 'session-id': 'ws-switch' });
          await waitForSocketOpen(socket);
        }

        async function reconnect() {
          await exchange('WebSocket', 11, { input: [user('outside')] }, initial);
          await reopen();
        }

        async function begin(complete: boolean, waiting: boolean) {
          const start = await exchange('WebSocket', 11, {
            input: [user('prefix')], ...(!complete && { previous_response_id: 'resp_outside' }),
          }, initial);
          expect(start.terminal.type).toBe('response.completed');
          if (waiting) {
            const failed = await exchange('WebSocket', 11, { previous_response_id: 'resp_base', input: [user('reject')] }, missing);
            expect(failed.terminal).toMatchObject(rejected);
            expect(failed.sent).toHaveLength(complete ? 2 : 1);
          }
        }

        // 通过下一轮换通道观察历史是否完整，同时逐项核对顺序和次数。
        async function checkNext(history: unknown[] | null) {
          const probe = user('probe');
          const { terminal, sent } = await exchange('WebSocket', 13, { previous_response_id: 'resp_ok', input: [probe] });
          if (!history) {
            expect(terminal).toMatchObject(rejected);
            expect(sent).toHaveLength(0);
            return;
          }
          expect(terminal.type).toBe('response.completed');
          expect(sent).toHaveLength(1);
          expect(sent[0].previous_response_id).toBeUndefined();
          expect(sent[0].input).toEqual([...history, answer('done'), probe]);
        }

        it.each([
          ['WebSocket', '显式'], ['WebSocket', '缓存'], ['WebSocket', '无'],
          ['HTTP', '显式'], ['HTTP', '缓存'], ['HTTP', '无'],
          ['非增量 HTTP', '显式'], ['非增量 HTTP', '无'],
        ] as const)('首轮 %s，ID 来源为%s', async (path, source) => {
          if (source === '缓存') await reconnect();
          const input = source === '缓存' ? [toolResult] : [user('first')];
          const { terminal, sent } = await exchange(path, 11, {
            input, ...(source === '显式' && { previous_response_id: 'resp_base' }),
          });
          expect(terminal.type).toBe('response.completed');
          expect(sent).toHaveLength(1);
          expect(sent[0].input).toEqual(input);
          expect(sent[0].previous_response_id).toBe(source === '无' ? undefined : 'resp_base');
          await checkNext(source === '无' ? input : null);
        });

        it.each(['WebSocket', '非增量 HTTP', 'HTTP'] as const)('%s 首轮无前文，请求规则去掉续接 ID 后不能只发本轮输入', async (path) => {
          if (path === 'HTTP') await reconnect();
          withConfig({ payloadRules: {
            default: [], defaultRaw: [], override: [], overrideRaw: [],
            filter: [{ models: [{ name: model }], params: ['previous_response_id'] }],
          } });
          const { terminal, sent } = await exchange(path, 11, path === 'HTTP'
            ? { input: [toolResult] }
            : { previous_response_id: 'resp_outside', input: [user('delta')] });
          expect(terminal).toMatchObject(rejected);
          expect(sent).toHaveLength(0);
          expect(recordFailureMock).not.toHaveBeenCalled();
        });

        describe.each(['WebSocket', 'HTTP'] as const)('%s', (path) => {
          it('完成帧含上游错误时保留此前的成功续接记录', async () => {
            await begin(true, false);
            await exchange(path, 11, { previous_response_id: 'resp_base', input: [toolResult] }, {
              type: 'response.completed',
              response: { id: 'resp_bad', status: 'completed', error: { message: 'generation interrupted' } },
            });
            await vi.waitFor(() => expect(logValues).toHaveBeenCalledTimes(2));
            expect(logValues.mock.calls[1][0]).toMatchObject({ status: 'failed' });
            expect(getCodexSessionResponseId(sessionKey)).toBe('resp_base');
            await reopen();
            const next = await exchange('WebSocket', 11, { input: [toolResult] });
            expect(next.sent).toMatchObject([{ previous_response_id: 'resp_base' }]);
          });

          it.each(['残缺', '完整', '显式'] as const)('请求规则移除 ID（%s）时，只有推断的 ID 可改用完整前文', async (state) => {
            await begin(state !== '残缺', false);
            const params = ['input.1.id'];
            withConfig({ payloadRules: {
              default: [], defaultRaw: [], override: [], overrideRaw: [],
              filter: [{ models: [{ name: model }], params }],
            } });
            // 升级失败后才移除 ID，确保 HTTP 回退独立检查最终正文。
            const dropId = () => { params.push('previous_response_id'); };
            if (path === 'HTTP') {
              rejectedUpgradeServer.once('upgrade', dropId);
              onTestFinished(() => { rejectedUpgradeServer.off('upgrade', dropId); });
            } else dropId();
            const { terminal, sent } = await exchange(path, 11, {
              input: [toolResult], ...(state === '显式' && { previous_response_id: 'resp_base' }),
            });
            if (state === '完整') {
              const { id: _, ...filteredCall } = call;
              expect(terminal.type).toBe('response.completed');
              expect(sent).toMatchObject([{ model }]);
              expect(sent[0].previous_response_id).toBeUndefined();
              expect(sent[0].input).toEqual([user('prefix'), filteredCall, toolResult]);
            } else {
              expect(terminal).toMatchObject(rejected);
              expect(sent).toHaveLength(0);
            }
            expect(recordFailureMock).not.toHaveBeenCalled();
          });

          it('首轮字符串作为用户消息发送，换通道重建时保留该消息', async () => {
            const first = await exchange(path, 11, { input: 'first' });
            expect(first.sent).toMatchObject([{ input: [user('first')] }]);
            await checkNext([user('first')]);
          });

          it.each(['response.create', 'response.append'])('后续 %s 接受字符串并保留完整历史', async (type) => {
            await begin(true, false);
            const next = await exchange(path, 11, { type, input: 'follow' });
            expect(next.terminal.type).toBe('response.completed');
            expect(next.sent).toMatchObject([{ input: [...prefix, user('follow')] }]);
            await checkNext([...prefix, user('follow')]);
          });

          it.each([
            ['空', 11], ['空', 12], ['残缺', 11], ['残缺', 12], ['完整', 11], ['完整', 12],
          ] as const)('等待补发且历史为%s时，通道 %i 的无 ID append 不能代替补发', async (state, channel) => {
            if (state === '空') {
              const first = await exchange(path, 11, { input: [user('first')], previous_response_id: 'resp_outside' }, missing);
              expect(first.terminal).toMatchObject(rejected);
              expect(first.sent).toHaveLength(1);
            } else {
              await begin(state === '完整', true);
            }
            const append = await exchange(path, channel, { type: 'response.append', input: [user('delta')] });
            if (state === '完整') {
              expect(append.terminal.type).toBe('response.completed');
              expect(append.sent).toMatchObject([{ input: [...prefix, user('delta')] }]);
              expect(append.sent[0].previous_response_id).toBeUndefined();
            } else {
              expect(append.terminal).toMatchObject(rejected);
              expect(append.sent).toHaveLength(0);
            }
            expect(recordFailureMock).not.toHaveBeenCalled();
            const retried = await exchange(path, channel, { input: replay });
            expect(retried.terminal.type).toBe('response.completed');
            expect(retried.sent).toMatchObject([{ input: replay }]);
            expect(retried.sent[0].previous_response_id).toBeUndefined();
            await checkNext(replay);
          });

          it.each(['显式', '缓存', '失败帧'])('首轮%s ID 被拒后，新连接不再推断该 ID', async (source) => {
            await reconnect();
            const failed = await exchange(path, 11, {
              input: [toolResult], ...(source === '显式' && { previous_response_id: 'resp_base' }),
            }, source === '失败帧'
              ? { type: 'response.failed', response: { id: 'resp_failed', status: 'failed', error: missing.error } }
              : missing);
            expect(failed.sent).toMatchObject([{ previous_response_id: 'resp_base' }]);
            expect(failed.terminal).toMatchObject(rejected);
            await reopen();
            const next = await exchange(path, 11, { input: replay });
            expect(next.sent).toMatchObject([{ input: replay }]);
            expect(next.sent[0].previous_response_id).toBeUndefined();
          });

          it.each([true, false])('拒绝旧 ID 时保留并发写入的新 ID，本轮可恢复为 %s', async (paired) => {
            await reconnect();
            const input = paired ? replay : [toolResult];
            const failed = await exchange(path, 11, { input }, () => {
              setCodexSessionResponseId(sessionKey, 'resp_new');
              return missing;
            }, missing);
            expect(failed.terminal).toMatchObject(rejected);
            expect(failed.sent).toHaveLength(paired ? 2 : 1);
            expect(failed.sent[0]).toMatchObject({ previous_response_id: 'resp_base', input });
            if (paired) {
              expect(failed.sent[1].previous_response_id).toBeUndefined();
              expect(failed.sent[1].input).toEqual(input);
            }
            await reopen();
            const next = await exchange(path, 11, { input: [toolResult] });
            expect(next.sent).toMatchObject([{ previous_response_id: 'resp_new', input: [toolResult] }]);
          });

          describe.each([true, false])('本地历史完整为 %s', (complete) => {
            it.each([
              [false, true, '显式'], [false, true, '推断'], [false, true, '无'],
              [false, false, '显式'], [false, false, '无'],
              [true, true, '显式'], [true, true, '无'],
              [true, false, '显式'], [true, false, '无'],
            ] as const)('等待补发 %s，原通道 %s，ID 来源为%s', async (waiting, same, source) => {
              await begin(complete, waiting);
              const replace = waiting && source === '无';
              const input = replace ? replay : source === '推断' ? [toolResult] : [user('delta')];
              const { terminal, sent } = await exchange(path, same ? 11 : 12, {
                input, ...(source === '显式' && { previous_response_id: 'resp_base' }),
              });
              if (!complete && !same && !replace) {
                expect(terminal).toMatchObject(rejected);
                expect(sent).toHaveLength(0);
                const resumed = await exchange(path, 11, { previous_response_id: 'resp_base', input });
                expect(resumed.sent).toMatchObject([{ previous_response_id: 'resp_base', input }]);
                return;
              }
              const delta = same && !replace && (!complete || source !== '无');
              const history = replace ? input : [...prefix, ...input];
              expect(terminal.type).toBe('response.completed');
              expect(sent).toHaveLength(1);
              expect(sent[0].previous_response_id).toBe(delta ? 'resp_base' : undefined);
              expect(sent[0].input).toEqual(delta ? input : history);
              await checkNext(complete || replace ? history : null);
            });
          });

          it.each([true, false])('首轮缓存 ID 被拒绝，仅工具配对完整时重发，配对为 %s', async (paired) => {
            await reconnect();
            const input = paired ? replay : [toolResult];
            const { terminal, sent } = await exchange(path, 11, { input }, missing, completed);
            expect(sent).toHaveLength(paired ? 2 : 1);
            expect(sent[0]).toMatchObject({ previous_response_id: 'resp_base', input });
            if (paired) {
              expect(terminal.type).toBe('response.completed');
              expect(sent[1].input).toEqual(input);
              expect(sent[1].previous_response_id).toBeUndefined();
            } else {
              expect(terminal).toMatchObject(rejected);
              const retried = await exchange(path, 11, { input: replay });
              expect(retried.sent[0].input).toEqual(replay);
              expect(retried.sent[0].previous_response_id).toBeUndefined();
            }
            expect(recordFailureMock).not.toHaveBeenCalled();
            await checkNext(replay);
          });

          it.each([true, false])('首轮显式 ID 被拒时禁止无 ID 重发，输入自包含为 %s', async (paired) => {
            const body = { input: paired ? replay : [toolResult], previous_response_id: 'resp_outside' };
            const failed = await exchange(path, 11, body, missing);
            expect(failed.terminal).toMatchObject(rejected);
            expect(failed.sent).toMatchObject([body]);
            expect(recordFailureMock).not.toHaveBeenCalled();
            const retried = await exchange(path, 11, body);
            expect(retried.sent).toMatchObject([body]);
            await checkNext(null);
          });

          it.each([
            ['resp_base', '成功'], ['resp_base', '被拒'], ['resp_base', '换路'],
            ['resp_outside', '成功'], ['resp_outside', '被拒'], ['resp_outside', '换路'],
          ] as const)('最近响应为 resp_ok，显式续接 %s 时%s', async (id, outcome) => {
            await begin(true, false);
            const second = await exchange(path, 11, { previous_response_id: 'resp_base', input: [user('second')] });
            expect(second.terminal).toHaveProperty('response.id', 'resp_ok');
            const body = { previous_response_id: id, input: [user('branch')] };
            const { terminal, sent } = await exchange(path, outcome === '换路' ? 12 : 11, body,
              outcome === '被拒' ? missing : completed, completed);
            expect(sent).toMatchObject(outcome === '换路' ? [] : [body]);
            if (outcome === '成功') {
              expect(terminal.type).toBe('response.completed');
              const next = await exchange(path, 12, { input: [user('follow')] });
              expect(next.terminal).toMatchObject(rejected);
              expect(next.sent).toHaveLength(0);
            } else {
              expect(terminal).toMatchObject(rejected);
            }
            expect(recordFailureMock).not.toHaveBeenCalled();
            const retried = await exchange(path, 11, { input: replay });
            expect(retried.sent[0].input).toEqual(replay);
            expect(retried.sent[0].previous_response_id).toBeUndefined();
            await checkNext(replay);
          });

          const ordinaryError = { type: 'error', status: 403, error: { message: 'forbidden' } };
          const partial = {
            type: 'response.incomplete',
            response: { id: 'resp_partial', model, status: 'incomplete', output: [answer('unfinished')] },
          };

          describe.each(['显式', '缓存'] as const)('重连首轮用%s ID 续接成功', (source) => {
            describe.each(['response.create', 'response.append'])('无 ID 的 %s', (type) => {
              it.each(['原通道', '换通道', '换账号', '无输出失败', '部分输出失败', '缺少响应 ID', '上游拒绝'])(
                '%s 时不能发送残缺历史', async (scenario) => {
                  if (source === '缓存') await reconnect();
                  const first = source === '缓存' ? [toolResult] : [user('first')];
                  const start = await exchange(path, 11, {
                    input: first, ...(source === '显式' && { previous_response_id: 'resp_base' }),
                  }, scenario === '缺少响应 ID' ? { ...completed, response: { ...completed.response, id: undefined } } : completed);
                  expect(start.terminal.type).toBe('response.completed');
                  expect(start.sent).toMatchObject([{ previous_response_id: 'resp_base', input: first }]);

                  if (scenario === '无输出失败' || scenario === '部分输出失败') {
                    const body = { previous_response_id: 'resp_ok', input: [user('discard')] };
                    const event = scenario === '无输出失败' ? ordinaryError : partial;
                    const failed = await exchange(path, 11, body, event);
                    expect(failed.sent).toMatchObject([body]);
                    expect(failed.terminal.type).toBe(event.type);
                    await vi.waitFor(() => expect(logValues).toHaveBeenCalledTimes(source === '缓存' ? 3 : 2));
                    recordFailureMock.mockClear();
                  }

                  const target = scenario === '换账号' ? '换账号' : scenario === '换通道' ? 12 : 11;
                  const input = [user('next')];
                  const next = await exchange(path, target, { type, input }, scenario === '上游拒绝' ? missing : initial);
                  if (scenario === '原通道' || scenario === '上游拒绝') {
                    expect(next.sent).toMatchObject([{ previous_response_id: 'resp_ok', input }]);
                  } else {
                    expect(next.sent).toHaveLength(0);
                  }
                  if (scenario === '原通道') {
                    expect(next.terminal.type).toBe('response.completed');
                    const follow = await exchange(path, 11, { input: [user('follow')] });
                    expect(follow.sent).toMatchObject([{ previous_response_id: 'resp_base', input: [user('follow')] }]);
                    return;
                  }
                  expect(next.terminal).toMatchObject(rejected);
                  await vi.waitFor(() => expect(logValues.mock.calls.at(-1)?.[0]).toMatchObject({ status: 'failed', httpStatus: 400 }));
                  expect(recordFailureMock).not.toHaveBeenCalled();
                  const retried = await exchange(path, target, { input: replay });
                  expect(retried.terminal.type).toBe('response.completed');
                  expect(retried.sent).toMatchObject([{ input: replay }]);
                  expect(retried.sent[0].previous_response_id).toBeUndefined();
                  const follow = await exchange(path, target, { input: [user('follow')] });
                  expect(follow.sent).toMatchObject([{ input: [...replay, answer('done'), user('follow')] }]);
                  expect(follow.sent[0].previous_response_id).toBeUndefined();
                },
              );
            });
          });

          it.each([
            ['无输出', 11], ['无输出', 12], ['部分输出', 11], ['部分输出', 12],
          ] as const)('%s失败后向通道 %i 重试成功 ID 时只恢复到最近成功轮', async (failure, channel) => {
            await begin(true, false);
            const failed = await exchange(path, 11, { previous_response_id: 'resp_base', input: [user('discard')] },
              failure === '无输出' ? ordinaryError : partial);
            expect(failed.terminal.type).toBe(failure === '无输出' ? 'error' : 'response.incomplete');
            const retried = await exchange(path, channel, { previous_response_id: 'resp_base', input: [user('retry')] });
            expect(retried.sent).toHaveLength(1);
            expect(retried.sent[0].previous_response_id).toBeUndefined();
            expect(retried.sent[0].input).toEqual([...prefix, user('retry')]);
            await checkNext([...prefix, user('retry')]);
          });

          it.each(['显式', '缓存', '无'] as const)('首轮显式续接无输出失败后按新首轮处理，ID 来源为%s', async (source) => {
            if (source === '缓存') await reconnect();
            const failed = await exchange(path, 11, {
              previous_response_id: 'resp_outside', instructions: 'keep', input: [user('discard')],
            }, ordinaryError);
            expect(failed.terminal.type).toBe('error');
            const input = source === '缓存' ? [toolResult] : [user('retry')];
            const retried = await exchange(path, 11, { model: undefined, input,
              ...(source === '显式' && { previous_response_id: 'resp_outside' }) });
            expect(retried.sent).toMatchObject([{ model, instructions: 'keep', input }]);
            expect(retried.sent[0].previous_response_id)
              .toBe(source === '缓存' ? 'resp_base' : source === '显式' ? 'resp_outside' : undefined);
            await checkNext(source === '无' ? input : null);
          });

          it('首轮显式续接交付部分输出后，不能把已有片段当成完整历史', async () => {
            const failed = await exchange(path, 11, { previous_response_id: 'resp_outside', input: [user('partial')] }, partial);
            expect(failed.terminal.type).toBe('response.incomplete');
            const next = await exchange(path, 12, { previous_response_id: 'resp_partial', input: [user('next')] });
            expect(next.sent).toHaveLength(0);
            expect(next.terminal).toMatchObject(rejected);
          });

          it('首轮失败后省略模型重试，再遇到缺失响应时补发仍可沿用默认项', async () => {
            const body = { previous_response_id: 'resp_outside', input: [user('discard')] };
            await exchange(path, 11, { ...body, instructions: 'remember' }, ordinaryError);
            const missingTurn = await exchange(path, 11, { ...body, model: undefined }, missing);
            expect(missingTurn.terminal).toMatchObject(rejected);
            const retried = await exchange(path, 11, { input: replay, model: undefined });
            expect(retried.sent).toMatchObject([{ model, instructions: 'remember', input: replay }]);
            await checkNext(replay);
          });

          it.each(['error', 'incomplete'])('整段补发返回 %s 后仍可再次补发、增量续接和换路', async (status) => {
            await begin(false, true);
            const failed = await exchange(path, 11, { input: [user('discard')] }, status === 'error'
              ? { type: 'error', status: 403, error: { message: 'forbidden' } }
              : { type: 'response.incomplete', response: { id: 'resp_bad', status, model, output: [answer('partial')] } });
            expect(failed.terminal.type).toBe(status === 'error' ? 'error' : 'response.incomplete');
            expect(failed.sent[0].input).toEqual([user('discard')]);
            const retried = await exchange(path, 11, { input: replay }, initial);
            expect(retried.sent[0].previous_response_id).toBeUndefined();
            expect(retried.sent[0].input).toEqual(replay);
            const next = await exchange(path, 11, { previous_response_id: 'resp_base', input: [user('continue')] });
            expect(next.sent).toMatchObject([{ previous_response_id: 'resp_base', input: [user('continue')] }]);
            await checkNext([...replay, call, user('continue')]);
          });
        });

        it.each([true, false])('HTTP 兼容重试移除推断的 ID，本地历史完整为 %s 时不会单独发送本轮增量', async (complete) => {
          await begin(complete, false);
          selectChannelMock.mockReturnValue(createSelectedChannel({ siteUrl: rejectedUpgradeSiteUrl }));
          const withoutId: unknown[] = [];
          fetchMock.mockImplementation(async (_, init) => {
            const body = messageBody.parse(JSON.parse(init.body));
            if (!body.previous_response_id) withoutId.push(body.input);
            // 第一份完整正文也被拒绝，后续切换兼容请求头时仍要保留前文。
            if (withoutId.length < 2) {
              return Response.json({ error: { message: 'unsupported previous_response_id' } }, { status: 400 });
            }
            return createSseResponse(['data: ' + JSON.stringify(completed) + '\n\n']);
          });
          const terminal = await sendTurn({ input: [toolResult] });
          expect(fetchMock).toHaveBeenCalled();
          const full = [...prefix, toolResult];
          expect(withoutId).toEqual(complete ? [full, full] : []);
          expect(terminal).toMatchObject(complete ? { type: 'response.completed' } : rejected);
          expect(recordFailureMock).not.toHaveBeenCalled();
        });

        describe.each(['chat', 'messages'] as const)('HTTP 回退只有 %s 端点', (endpoint) => {
          it.each([true, false])('本地历史完整为 %s 时不能只转发带推断 ID 的增量', async (complete) => {
            await begin(complete, false);
            const endpoints = vi.spyOn(await import('../../services/upstreamEndpointDerivation.js'), 'resolveUpstreamEndpointCandidates')
              .mockResolvedValue([endpoint]);
            onTestFinished(() => endpoints.mockRestore());
            const { terminal, sent } = await exchange('HTTP', 11, { input: [toolResult] });
            expect(endpoints).toHaveBeenCalled();
            if (complete) {
              expect(sent).toHaveLength(1);
              expect(sent[0].previous_response_id).toBeUndefined();
              expect(JSON.stringify(sent[0].messages)).toMatch(/prefix.*lookup.*result/);
              expect(terminal.type).toBe('response.completed');
            } else {
              expect(terminal).toMatchObject(rejected);
              expect(sent).toHaveLength(0);
            }
            expect(recordFailureMock).not.toHaveBeenCalled();
          });
        });

        it.each(['WebSocket', '非增量 HTTP'] as const)('%s 首轮省略 input 时以空数组转发', async (path) => {
          const first = await exchange(path, 11, {});
          expect(first.terminal.type).toBe('response.completed');
          expect(first.sent).toMatchObject([{ input: [] }]);
        });

        const invalid = { type: 'error', status: 400, error: { type: 'invalid_request_error', message: expect.stringContaining('input') } };
        it('首轮 generate=true 可以省略 input，后续轮次仍需提供', async () => {
          const first = await exchange('WebSocket', 11, { generate: true });
          expect(first.sent).toMatchObject([{ input: [] }]);
          const next = await exchange('WebSocket', 11, {});
          expect(next.terminal).toMatchObject(invalid);
          expect(next.sent).toHaveLength(0);
        });

        it.each([{}, 42, null, false])('拒绝无效 input %j，首轮和后续均不派发', async (input) => {
          const first = await exchange('WebSocket', 11, { input });
          expect(first.terminal).toMatchObject(invalid);
          expect(first.sent).toHaveLength(0);
          await begin(true, false);
          const next = await exchange('WebSocket', 11, { input });
          expect(next.terminal).toMatchObject(invalid);
          expect(next.sent).toHaveLength(0);
        });

        it.each(['空回复', '关键词'])('真实的%s失败仍按上游故障处理', async (mode) => {
          withConfig({
            proxyEmptyContentFailEnabled: mode === '空回复',
            proxyErrorKeywords: mode === '关键词' ? ['blocked'] : [],
          });
          selectChannelMock.mockReturnValue(createSelectedChannel({ sitePlatform: 'openai', actualModel: model, siteUrl: upstreamSiteUrl }));
          fetchMock.mockImplementation(async () => Response.json({
            ...completed.response, output: mode === '空回复' ? [] : [answer('blocked')],
          }));
          expect(await sendTurn({ model, input: [user('first')] })).toMatchObject({ type: 'error', status: 502 });
          expect(recordFailureMock).toHaveBeenCalledTimes(1);
        });

        it('WebSocket 直连已输出后续接失败，只结算一次被替换的失败终帧用量', async () => {
          authorizeDownstreamTokenMock.mockResolvedValue({
            ok: true, source: 'managed', token: 'synthetic', key: { id: 99, name: 'managed' },
            policy: { supportedModels: [], allowedRouteIds: [], siteWeightMultipliers: {} },
          });
          await reopen();
          await begin(false, false);
          await vi.waitFor(() => expect(logValues).toHaveBeenCalledTimes(1));
          logValues.mockClear();
          resolveUsage.mockClear();
          recordSuccessMock.mockClear();
          recordManagedKeyCostUsageMock.mockClear();
          const stickyChannel = bindChannel(originalChannel(upstreamSiteUrl), 99);
          const price = vi.spyOn(await import('../../services/modelPricingService.js'), 'estimateProxyCost').mockResolvedValue(0.012);
          onTestFinished(() => price.mockRestore());
          const created = { type: 'response.created', response: { id: 'resp_new', status: 'in_progress' } };
          const usage = { input_tokens: 11, output_tokens: 3, total_tokens: 14 };
          upstreamMessageHandler = (upstream) => {
            upstream.send(JSON.stringify(created));
            upstream.send(JSON.stringify({
              type: 'response.failed', response: { id: 'resp_new', status: 'failed', error: missing.error, usage },
            }));
          };
          const frames = waitForSocketMessages(socket, 2);
          socket.send(JSON.stringify({ type: 'response.create', previous_response_id: 'resp_base', input: [user('delta')] }));
          expect(await frames).toMatchObject([created, rejected]);
          expect(upstreamRequests).toHaveLength(2);
          expect(fetchMock).not.toHaveBeenCalled();
          expect(logValues).toHaveBeenCalledTimes(1);
          const row = logValues.mock.calls[0][0];
          expect(row).toMatchObject({ status: 'failed', httpStatus: 400, promptTokens: 11, completionTokens: 3, totalTokens: 14 });
          expect(parseProxyLogMetadata(row.errorMessage ?? '').usageSource).toBe('upstream');
          expect(resolveUsage).toHaveBeenCalledTimes(1);
          expect(recordManagedKeyCostUsageMock).toHaveBeenCalledExactlyOnceWith(99, 0.012);
          expect(recordFailureMock).not.toHaveBeenCalled();
          expect(recordSuccessMock).not.toHaveBeenCalled();
          expect(stickyChannel()).toBe(11);
        });

        describe.each(['text/event-stream', 'text/plain'])('HTTP 回退返回 %s 的 SSE', (contentType) => {
          it.each(['缺失前文', '上游故障'])('%s 时按失败原因决定是否保留粘性绑定', async (reason) => {
            const continuation = reason === '缺失前文';
            const stickyChannel = bindChannel();
            const event = continuation ? missing : { type: 'error', status: 500, error: { code: 'server_error', message: 'upstream failed' } };
            fetchMock.mockResolvedValueOnce(new Response('event: error\ndata: ' + JSON.stringify(event) + '\n\n', {
              headers: { 'content-type': contentType },
            }));
            const terminal = await sendTurn({ model, previous_response_id: 'resp_outside', input: [user('delta')] });
            await vi.waitFor(() => expect(logValues).toHaveBeenCalledTimes(1));
            if (continuation) expect(terminal).toMatchObject(rejected);
            else expect(['response.failed', 'error']).toContain(terminal.type);
            expect(stickyChannel()).toBe(continuation ? 11 : null);
            expect(recordFailureMock).toHaveBeenCalledTimes(continuation ? 0 : 1);
            expect(recordSuccessMock).not.toHaveBeenCalled();
          });
        });

        describe.each([true, false])('WebSocket 内部 HTTP 请求 stream=%s', (stream) => {
          it.each(['关闭', '空回复', '关键词', '带用量', '零用量'])('上游 HTTP 200 返回续接错误（%s）时只记一次失败且不影响通道', async (mode) => {
            withConfig({
              proxyEmptyContentFailEnabled: mode === '空回复',
              proxyErrorKeywords: mode === '关键词' ? [missing.error.code] : [],
            });
            const stickyChannel = bindChannel();
            const recordCost = vi.spyOn(await import('../../services/downstreamPolicyService.js'), 'recordDownstreamCostUsage');
            onTestFinished(() => recordCost.mockRestore());
            const usage = mode === '带用量' ? { input_tokens: 11, output_tokens: 3, total_tokens: 14 }
              : mode === '零用量' ? { input_tokens: 0, output_tokens: 0, total_tokens: 0 } : undefined;
            fetchMock.mockImplementation(async () => Response.json({ ...missing, usage }));
            const body = { model, previous_response_id: 'resp_outside', input: [user('delta')] };
            if (stream) {
              expect(await sendTurn(body)).toMatchObject(rejected);
            } else {
              // 真实 WebSocket 固定请求流式输出，直接沿用内部回退上下文验证非流式入口。
              const lifecycle = createLogicalRequestLifecycle();
              lifecycle.websocketFallback = {
                clientBody: body, onDispatch: () => {},
                selectChannel: () => prepareWebsocketTurn({ type: 'response.create', ...body }, null, null),
              };
              try {
                const response = await runWithLogicalRequest(lifecycle, async () => app.inject({
                  method: 'POST', url: '/v1/responses', payload: { ...body, stream },
                  headers: { authorization: 'Bearer synthetic', 'session-id': 'ws-switch', 'x-metapi-responses-websocket-transport': '1' },
                }));
                expect(response.statusCode).toBe(400);
                expect(response.json().error.code).toBe(missing.error.code);
              } finally { lifecycle.release(); }
            }
            expect(logValues).toHaveBeenCalledTimes(1);
            const row = logValues.mock.calls[0][0];
            expect(row).toMatchObject({
              status: 'failed', httpStatus: 400, promptTokens: usage?.input_tokens ?? null,
              completionTokens: usage?.output_tokens ?? null, totalTokens: usage?.total_tokens ?? null,
            });
            expect(parseProxyLogMetadata(row.errorMessage ?? '').usageSource).toBe(usage ? 'upstream' : 'unknown');
            expect(resolveUsage).toHaveBeenCalledTimes(usage ? 1 : 0);
            expect(recordCost).toHaveBeenCalledTimes(usage ? 1 : 0);
            expect(stickyChannel()).toBe(11);
            expect(fetchMock).toHaveBeenCalledTimes(1);
            expect(recordFailureMock).not.toHaveBeenCalled();
            expect(recordSuccessMock).not.toHaveBeenCalled();
          });
        });

        it.each(['首轮', '补发'])('非增量 HTTP 从%s开始连续接受未配对工具结果后仍可正常追加', async (start) => {
          if (start === '补发') await begin(false, true);
          const history: unknown[] = [];
          for (let index = 0; index < 3; index++) {
            const input = [user('turn-' + index), { ...toolResult, call_id: 'unpaired-' + index }];
            const { terminal, sent } = await exchange('非增量 HTTP', 11, { input });
            expect(terminal.type).toBe('response.completed');
            expect(sent).toMatchObject([{ input: [...history, ...input] }]);
            expect(sent[0].previous_response_id).toBeUndefined();
            history.push(...input, answer('done'));
          }
          await checkNext(history.slice(0, -1));
        });

        it.each(['选通道换路', '选通道换路失败', '进入 HTTP 前重建', '拒绝后重建', '客户端原文'] as const)(
          '回退 HTTP %s 时，调试记录只保留客户端提供的正文', async (mode) => {
            await begin(true, false);
            withConfig({ proxyDebugTraceEnabled: true, proxyDebugCaptureBodies: true });
            const input = [user('delta')];
            const changed = mode.startsWith('选通道换路');
            const event = mode === '选通道换路失败'
              ? { type: 'error', status: 403, error: { message: 'forbidden' } }
              : mode === '拒绝后重建' ? missing : completed;
            const { sent } = await exchange('HTTP', changed ? 12 : 11, {
              input, ...(mode !== '进入 HTTP 前重建' && { previous_response_id: 'resp_base' }),
            }, event, completed);
            const restored = mode !== '客户端原文';
            expect(sent.at(-1)?.input).toEqual(restored ? [...prefix, ...input] : input);
            const rows = debugValues.mock.calls.map(([row]) => row).filter((row) => 'requestBodyJson' in row);
            expect(rows).toHaveLength(2);
            expect(JSON.parse(z.string().parse(rows[0].requestBodyJson)).input).toEqual(input);
            if (restored) expect(rows[1].requestBodyJson).toBeNull();
            else expect(JSON.parse(z.string().parse(rows[1].requestBodyJson)).input).toEqual(input);
            expect(JSON.stringify(rows)).not.toContain('prefix');
          },
        );

        it.each(['WebSocket 回退 HTTP', '普通 HTTP'])('%s 缺少本地文件时如实返回文件错误，停止派发并仅记一次失败', async (path) => {
          const fileId = 'file-metapi-deleted';
          const file = { type: 'input_file', file_id: fileId };
          const lookup = vi.spyOn(await import('../../services/proxyFileStore.js'), 'getProxyFileByPublicIdForOwner')
            .mockResolvedValue(null);
          onTestFinished(() => lookup.mockRestore());
          const payload = { error: { message: 'file not found: ' + fileId, type: 'not_found_error' } };
          if (path === 'WebSocket 回退 HTTP') {
            lookup.mockResolvedValueOnce({
              publicId: fileId, ownerType: 'global_proxy_token', ownerId: 'global', filename: 'sample.txt',
              mimeType: 'text/plain', purpose: null, contentBase64: 'eA==', byteSize: 1, sha256: '',
              createdAt: null, updatedAt: null, deletedAt: null,
            });
            const start = await exchange('HTTP', 11, { input: [user('read'), file] }, initial);
            expect(start.terminal.type).toBe('response.completed');
            expect(start.sent[0].input).toMatchObject([user('read'), { type: 'input_file', file_data: expect.any(String) }]);
            await vi.waitFor(() => expect(logValues).toHaveBeenCalledTimes(1));
            logValues.mockClear();
            fetchMock.mockReset().mockResolvedValueOnce(Response.json(missing, { status: 400 }));
            selectChannelMock.mockReturnValueOnce(createSelectedChannel({ siteUrl: rejectedUpgradeSiteUrl }))
              .mockImplementationOnce(() => {
                siteApiEndpointRows = [{ id: 901, siteId: 44, url: upstreamSiteUrl, enabled: true, sortOrder: 0 }];
                return createSelectedChannel({ siteUrl: upstreamSiteUrl });
              });
            expect(await sendTurn({ previous_response_id: 'resp_base', input: [toolResult] }))
              .toEqual({ type: 'error', status: 404, ...payload });
            expect(fetchMock).toHaveBeenCalledTimes(1);
          } else {
            const response = await app.inject({
              method: 'POST', url: '/v1/responses', headers: { authorization: 'Bearer sk-global-proxy-token' },
              payload: { model, input: [user('read'), file] },
            });
            expect(response.statusCode).toBe(404);
            expect(response.json()).toEqual(payload);
            expect(fetchMock).not.toHaveBeenCalled();
          }
          expect(logValues).toHaveBeenCalledTimes(1);
          expect(logValues.mock.calls[0][0]).toMatchObject({ status: 'failed', httpStatus: 404 });
          expect(endpointUpdate).not.toHaveBeenCalled();
          expect(recordFailureMock).not.toHaveBeenCalled();
          expect(selectNextChannelMock).not.toHaveBeenCalled();
        });
      });

      function rejectOnce(transport: 'WebSocket' | 'HTTP', preserveOriginalContent = false) {
        const http = transport === 'HTTP';
        const siteUrl = http ? rejectedUpgradeSiteUrl : upstreamSiteUrl;
        selectChannelMock.mockReturnValue(preserveOriginalContent ? originalChannel(siteUrl) : createSelectedChannel({ siteUrl }));
        const start = upstreamRequests.length;
        upstreamMessageHandler = (upstream, _, index) => upstream.send(JSON.stringify(index === start + 1 ? missing : completed));
        if (http) {
          fetchMock.mockResolvedValueOnce(Response.json(missing, { status: 400 }))
            .mockResolvedValueOnce(createSseResponse(['data: ' + JSON.stringify(completed) + '\n\n', 'data: [DONE]\n\n']));
        }
        return () => http
          ? fetchMock.mock.calls.map((_, index) => postedJson(index).body)
          : upstreamRequests.slice(start);
      }

      it.each(['WebSocket', 'HTTP'] as const)('%s 原样转发开启时，用终帧未列出的思考和正文恢复一次', async (transport) => {
        const history = await sendTurnWithDeltas();
        const logs = await captureTurnLogs();
        const requests = rejectOnce(transport, true);
        const terminal = await sendTurn({ previous_response_id: 'resp_1', input: [user('two')] });
        expect(terminal).toMatchObject({ type: 'response.completed', response: { id: 'resp_ok' } });
        const attempts = requests();
        expect(attempts).toHaveLength(2);
        expect(attempts[0]).toMatchObject({ previous_response_id: 'resp_1', input: [user('two')] });
        expect(attempts[1].previous_response_id).toBeUndefined();
        expect(attempts[1].input).toMatchObject([...history, user('two')]);
        expect(logs()).not.toMatch(/想想|答答/);
      });

      it.each([
        ['WebSocket', '推断 ID'], ['HTTP', '推断 ID'],
        ['WebSocket', '显式 ID'], ['HTTP', '显式 ID'],
      ] as const)('%s %s 仅重发一次，有本地历史时恢复工具调用', async (transport, mode) => {
        await turn('Codex', 1, { role: 'user', content: 'local question' }, [call]);
        withConfig({ payloadRules: {
          default: [], defaultRaw: [], override: [], overrideRaw: [],
          filter: [{ models: [{ name: model }], params: ['input.1.id'] }],
        } });
        const logs = await captureTurnLogs();
        const requests = rejectOnce(transport);
        const terminal = await sendTurn({
          model: model.toUpperCase(), input: [toolResult],
          ...(mode === '推断 ID' ? {} : { previous_response_id: 'resp_1' }),
        });
        expect(terminal).toMatchObject({ type: 'response.completed', response: { id: 'resp_ok' } });
        expect(requests()).toHaveLength(2);
        const [initial, retry] = requests();
        expect(initial).toMatchObject({ model, previous_response_id: 'resp_1', input: [toolResult] });
        expect(retry.previous_response_id).toBeUndefined();
        expect(retry.model).toBe(model);
        const { id: _, ...filteredCall } = call;
        expect(retry.input).toEqual([user('local question'), filteredCall, toolResult]);
        expect(JSON.stringify([terminal, logs()])).not.toContain('local question');
      });

      it.each(['换通道', 'HTTP 换账号', 'WebSocket', 'HTTP', 'WebSocket 已输出'] as const)(
        '重连后历史不全，%s 无法续接时保留原会话并仅记录失败', async (target) => {
          const original = createSelectedChannel({ siteUrl: upstreamSiteUrl });
          selectChannelMock.mockReturnValue(original);
          expect(await sendTurn({ model, previous_response_id: 'resp_before', input: [user('delta')] }))
            .toMatchObject({ type: 'response.completed', response: { id: 'resp_upstream_1' } });
          const switched = target === '换通道' || target === 'HTTP 换账号';
          if (switched) {
            const other = createSelectedChannel({ siteUrl: upstreamSiteUrl });
            if (target === '换通道') other.channel.id++;
            else {
              other.account.id++;
              selectChannelMock.mockReturnValueOnce(createSelectedChannel({ siteUrl: rejectedUpgradeSiteUrl }));
              fetchMock.mockResolvedValueOnce(Response.json(completed.response));
            }
            selectChannelMock.mockReturnValue(other);
          } else if (target === 'WebSocket 已输出') {
            upstreamMessageHandler = (upstream) => {
              upstream.send(JSON.stringify({ type: 'response.created', response: { id: 'resp_new', status: 'in_progress' } }));
              upstream.send(JSON.stringify(missing));
            };
          } else {
            rejectOnce(target);
          }
          const terminal = await sendTurn({ previous_response_id: 'resp_upstream_1', input: [user('not accepted')] });
          expect(terminal).toMatchObject({ type: 'error', status: 400, error: { code: missing.error.code } });
          expect(upstreamRequests.length + fetchMock.mock.calls.length).toBe(switched ? 1 : 2);
          await vi.waitFor(() => expect(logValues).toHaveBeenCalledTimes(2));
          expect(logValues.mock.calls[1][0]).toMatchObject({ status: 'failed', httpStatus: 400 });
          expect(recordFailureMock).not.toHaveBeenCalled();
          selectChannelMock.mockReturnValue(original);
          upstreamMessageHandler = (upstream) => upstream.send(JSON.stringify(completed));
          expect((await sendTurn({ previous_response_id: 'resp_upstream_1', input: [user('retry')] })).type)
            .toBe('response.completed');
          expect(upstreamRequests.at(-1)).toMatchObject({ previous_response_id: 'resp_upstream_1', input: [user('retry')] });
          expect((await sendTurn({ input: [user('next')] })).type).toBe('response.completed');
          expect(upstreamRequests.at(-1)).toMatchObject({ previous_response_id: 'resp_ok', input: [user('next')] });
        },
      );

      it.each(['WebSocket', 'HTTP'])('%s 已交付中间帧时不重发，缺失响应不影响通道健康', async (path) => {
        await turn('Codex', 1, user('question'), [call]);
        const delta = { type: 'response.output_text.delta', delta: 'partial' };
        if (path === 'WebSocket') {
          upstreamMessageHandler = (upstream) => {
            upstream.send(JSON.stringify(delta));
            upstream.send(JSON.stringify(missing));
          };
        } else {
          selectChannelMock.mockReturnValue(createSelectedChannel({ siteUrl: rejectedUpgradeSiteUrl }));
          fetchMock.mockResolvedValueOnce(createSseResponse([delta, missing].map((event) =>
            'event: ' + event.type + '\ndata: ' + JSON.stringify(event) + '\n\n')));
        }
        const terminal = await sendTurn({ input: [toolResult] });
        expect(terminal).toMatchObject(path === 'WebSocket' ? missing : { error: { code: missing.error.code } });
        expect(upstreamRequests.length + fetchMock.mock.calls.length).toBe(2);
        await vi.waitFor(() => expect(logValues).toHaveBeenCalledTimes(2));
        expect(recordFailureMock).not.toHaveBeenCalled();
        expect(getCodexSessionResponseId(sessionKey)).toBeNull();
        const next = await turn('Codex', 3, user('full'), [], 'completed', false);
        expect(next.input).toEqual([user('full')]);
      });
    });

    it('首轮未产生输出就失败时，下一轮沿用模型并透传客户端的续接 ID', async () => {
      await turn('HTTP', 1, user('one'), [], 'error');
      const next = await turn('Codex', 2, user('two'), []);
      expect(next.previous_response_id).toBe('resp_1');
      expect(next).toMatchObject({ model, input: [user('two')] });
    });

    it.each(['error', 'failed', 'incomplete'])('上一轮 %s 后无 ID 追加时已交付内容只保留一次', async (status) => {
      await turn('Codex', 1, user('one'), [answer('first')]);
      const output = status === 'error' ? [] : [{ ...answer('partial'), status: 'incomplete' }];
      await turn(status === 'error' ? 'HTTP' : '换账号', 2, user('two'), output, status);
      const next = await turn('换账号', 3, user('three'), [], 'completed', false);
      expect(next.previous_response_id).toBeUndefined();
      expect(next.input).toEqual([
        user('one'), answer('first'), ...(output.length ? [user('two'), ...output] : []), user('three'),
      ]);
    });
  });

  it('preserves incremental response.create payloads with previous_response_id for websocket-capable upstreams', async () => {
    const selectedChannel = createSelectedChannel({
      siteUrl: upstreamSiteUrl,
    });
    selectChannelMock.mockReturnValue(selectedChannel);
    previewSelectedChannelMock.mockResolvedValue(selectedChannel);
    upstreamMessageHandler = (socket, _parsed, requestIndex) => {
      if (requestIndex === 1) {
        socket.send(JSON.stringify({
          type: 'response.completed',
          response: {
            id: 'resp_ws_1',
            model: 'gpt-5.4',
            status: 'completed',
            output: [{
              id: 'msg_1',
              type: 'message',
              role: 'assistant',
              status: 'completed',
              content: [{ type: 'output_text', text: 'call tool' }],
            }],
            usage: {
              input_tokens: 3,
              output_tokens: 1,
              total_tokens: 4,
            },
          },
        }));
        return;
      }
      socket.send(JSON.stringify({
        type: 'response.completed',
        response: {
          id: 'resp_ws_2',
          model: 'gpt-5.4',
          status: 'completed',
          output: [{
            id: 'msg_2',
            type: 'message',
            role: 'assistant',
            status: 'completed',
            content: [{ type: 'output_text', text: 'done' }],
          }],
          usage: {
            input_tokens: 5,
            output_tokens: 1,
            total_tokens: 6,
          },
        },
      }));
    };

    const socket = createClientSocket(baseUrl);
    await waitForSocketOpen(socket);

    const firstResponsePromise = waitForSocketMessageMatching(
      socket,
      (message) => message?.type === 'response.completed',
    );
    socket.send(JSON.stringify({
      type: 'response.create',
      model: 'gpt-5.4',
      instructions: 'be helpful',
      input: [
        {
          id: 'msg_user_1',
          type: 'message',
          role: 'user',
          content: [{ type: 'input_text', text: 'call the tool' }],
        },
      ],
    }));
    await firstResponsePromise;

    const secondResponsePromise = waitForSocketMessageMatching(
      socket,
      (message) => message?.type === 'response.completed' && message?.response?.id === 'resp_ws_2',
    );
    socket.send(JSON.stringify({
      type: 'response.create',
      previous_response_id: 'resp_ws_1',
      input: [
        {
          id: 'tool_out_1',
          type: 'function_call_output',
          call_id: 'call_1',
          output: 'tool result',
        },
      ],
    }));
    const secondResponse = await secondResponsePromise;
    socket.close();

    expect(secondResponse).toMatchObject({
      type: 'response.completed',
      response: {
        id: 'resp_ws_2',
      },
    });
    expect(upstreamConnectionCount).toBe(1);
    expect(upstreamRequests).toHaveLength(2);
    expect(upstreamRequests[0]).toMatchObject({
      type: 'response.create',
      model: 'gpt-5.4',
      instructions: 'be helpful',
    });
    expect(upstreamRequests[1]).toMatchObject({
      type: 'response.create',
      previous_response_id: 'resp_ws_1',
      model: 'gpt-5.4',
      instructions: 'be helpful',
      input: [
        {
          id: 'tool_out_1',
          type: 'function_call_output',
          call_id: 'call_1',
          output: 'tool result',
        },
      ],
    });
  });

  it('falls back to the HTTP responses route when codex upstream websocket is globally disabled', async () => {
    config.codexUpstreamWebsocketEnabled = false;

    fetchMock
      .mockResolvedValueOnce(createSseResponse([
        'event: response.completed\n',
        'data: {"type":"response.completed","response":{"id":"resp_http_1","model":"gpt-5.4","status":"completed","output":[{"id":"msg_1","type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":"first"}]}],"usage":{"input_tokens":3,"output_tokens":1,"total_tokens":4}}}\n\n',
        'data: [DONE]\n\n',
      ]))
      .mockResolvedValueOnce(createSseResponse([
        'event: response.completed\n',
        'data: {"type":"response.completed","response":{"id":"resp_http_2","model":"gpt-5.4","status":"completed","output":[{"id":"msg_2","type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":"second"}]}],"usage":{"input_tokens":5,"output_tokens":1,"total_tokens":6}}}\n\n',
        'data: [DONE]\n\n',
      ]));

    const socket = createClientSocket(baseUrl);
    await waitForSocketOpen(socket);
    const firstResponsePromise = waitForSocketMessageMatching(
      socket,
      (message) => message?.type === 'response.completed' && message?.response?.id === 'resp_http_1',
    );

    socket.send(JSON.stringify({
      type: 'response.create',
      model: 'gpt-5.4',
      instructions: 'be helpful',
      input: [],
    }));

    const firstMessage = await firstResponsePromise;
    const secondResponsePromise = waitForSocketMessageMatching(
      socket,
      (message) => message?.type === 'response.completed' && message?.response?.id === 'resp_http_2',
    );
    socket.send(JSON.stringify({
      type: 'response.create',
      model: 'gpt-5.4',
      previous_response_id: 'resp_http_1',
      input: [
        {
          id: 'tool_out_1',
          type: 'function_call_output',
          call_id: 'call_1',
          output: 'tool result',
        },
      ],
    }));
    const secondMessage = await secondResponsePromise;
    socket.close();

    expect(firstMessage).toMatchObject({
      type: 'response.completed',
      response: {
        id: 'resp_http_1',
      },
    });
    expect(secondMessage).toMatchObject({
      type: 'response.completed',
      response: {
        id: 'resp_http_2',
      },
    });
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(fetchMock.mock.calls[0]?.[1]).toMatchObject({
      method: 'POST',
      body: JSON.stringify({
        model: 'gpt-5.4',
        instructions: 'be helpful',
        input: [],
        stream: true,
        store: false,
      }),
    });
    const secondBody = postedJson(1).body;
    expect(secondBody.previous_response_id).toBeUndefined();
    expect(secondBody.instructions).toBe('be helpful');
    expect(secondBody.stream).toBe(true);
    expect(secondBody.store).toBe(false);
    expect(secondBody.input).toEqual([
      {
        id: 'msg_1',
        type: 'message',
        role: 'assistant',
        status: 'completed',
        content: [{ type: 'output_text', text: 'first' }],
      },
      {
        id: 'tool_out_1',
        type: 'function_call_output',
        call_id: 'call_1',
        output: 'tool result',
      },
    ]);
  });

  it('disables codex websocket incremental transport when the selected account marks websockets as disabled', async () => {
    const selectedChannel = createSelectedChannel({
      extraConfig: {
        credentialMode: 'session',
        websockets: false,
        oauth: {
          provider: 'codex',
          accountId: 'chatgpt-account-123',
          email: 'codex-user@example.com',
        },
      },
    });
    selectChannelMock.mockReturnValue(selectedChannel);
    previewSelectedChannelMock.mockResolvedValue(selectedChannel);
    fetchMock
      .mockResolvedValueOnce(createSseResponse([
        'event: response.completed\n',
        'data: {"type":"response.completed","response":{"id":"resp_http_1","model":"gpt-5.4","status":"completed","output":[{"id":"msg_1","type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":"first"}]}],"usage":{"input_tokens":3,"output_tokens":1,"total_tokens":4}}}\n\n',
        'data: [DONE]\n\n',
      ]))
      .mockResolvedValueOnce(createSseResponse([
        'event: response.completed\n',
        'data: {"type":"response.completed","response":{"id":"resp_http_2","model":"gpt-5.4","status":"completed","output":[{"id":"msg_2","type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":"second"}]}],"usage":{"input_tokens":5,"output_tokens":1,"total_tokens":6}}}\n\n',
        'data: [DONE]\n\n',
      ]));

    const socket = createClientSocket(baseUrl);
    await waitForSocketOpen(socket);
    const firstResponsePromise = waitForSocketMessageMatching(
      socket,
      (message) => message?.type === 'response.completed' && message?.response?.id === 'resp_http_1',
    );

    socket.send(JSON.stringify({
      type: 'response.create',
      model: 'gpt-5.4',
      instructions: 'be helpful',
      input: [],
    }));

    const firstMessage = await firstResponsePromise;
    const secondResponsePromise = waitForSocketMessageMatching(
      socket,
      (message) => message?.type === 'response.completed' && message?.response?.id === 'resp_http_2',
    );
    socket.send(JSON.stringify({
      type: 'response.create',
      model: 'gpt-5.4',
      previous_response_id: 'resp_http_1',
      input: [
        {
          id: 'tool_out_1',
          type: 'function_call_output',
          call_id: 'call_1',
          output: 'tool result',
        },
      ],
    }));

    await secondResponsePromise;
    socket.close();

    expect(firstMessage?.type).toBe('response.completed');
    expect(upstreamConnectionCount).toBe(0);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    const secondBody = postedJson(1).body;
    expect(secondBody.previous_response_id).toBeUndefined();
    expect(secondBody.input).toEqual([
      {
        id: 'msg_1',
        type: 'message',
        role: 'assistant',
        status: 'completed',
        content: [{ type: 'output_text', text: 'first' }],
      },
      {
        id: 'tool_out_1',
        type: 'function_call_output',
        call_id: 'call_1',
        output: 'tool result',
      },
    ]);
  });

  it.each(['仅 HTTP', '首次升级被拒', '续接时升级被拒'])('%s，预热不调用 HTTP，下一轮只带真实输入', async (mode) => {
    const channel = mode === '仅 HTTP'
      ? createSelectedChannel({ sitePlatform: 'openai', actualModel: 'gpt-4.1' })
      : selectNativeChannel(mode === '首次升级被拒' ? rejectedUpgradeSiteUrl : upstreamSiteUrl);
    const model = channel.actualModel;
    selectChannelMock.mockReturnValue(channel);
    previewSelectedChannelMock.mockResolvedValue(channel);
    fetchMock.mockImplementation(async () => createSseResponse([
      'data: {"type":"response.completed","response":{"id":"resp_after_prewarm","status":"completed","output":[]}}\n\n',
    ]));
    const socket = createClientSocket(baseUrl);
    await waitForSocketOpen(socket);
    const continued = mode === '续接时升级被拒';
    if (continued) {
      expect((await sendResponseTurn(socket, model, 'one')).type).toBe('response.completed');
      selectNativeChannel(rejectedUpgradeSiteUrl);
    }
    const frames: string[] = [];
    socket.on('message', raw => frames.push(JSON.parse(String(raw)).type));
    const terminal = waitForSocketMessageMatching(socket, isTurnTerminal);
    socket.send(JSON.stringify(responsePreview(model)));
    const prewarm = await terminal;
    expect(fetchMock).not.toHaveBeenCalled();
    expect(frames).toEqual(['response.created', 'response.completed']);
    expect(logValues).toHaveBeenCalledTimes(Number(continued));
    const id = prewarm.response?.id;
    assert(typeof id === 'string' && id);
    expect((await sendResponseTurn(socket, model, 'two', id)).type).toBe('response.completed');
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const { body } = postedJson();
    expect(body).not.toHaveProperty('generate');
    expect(body).not.toHaveProperty('previous_response_id');
    expect(body.model).toBe(model);
    expect(body.input).toHaveLength(continued ? 2 : 1);
    expect(JSON.stringify(body.input)).toContain('two');
    if (continued) expect(JSON.stringify(body.input)).toContain('one');
  });

  it('forwards generate=false upstream for websocket-capable upstreams instead of synthesizing prewarm events', async () => {
    const selectedChannel = createSelectedChannel({
      siteUrl: upstreamSiteUrl,
    });
    selectChannelMock.mockReturnValue(selectedChannel);
    previewSelectedChannelMock.mockResolvedValue(selectedChannel);

    const socket = createClientSocket(baseUrl);
    await waitForSocketOpen(socket);
    const messagesPromise = waitForSocketMessages(socket, 1);

    socket.send(JSON.stringify(responsePreview('gpt-5.4')));

    const messages = await messagesPromise;
    socket.close();

    expect(messages.map((message) => message.type)).toEqual(['response.completed']);
    expect(fetchMock).toHaveBeenCalledTimes(0);
    expect(upstreamRequests[0]).toMatchObject({
      type: 'response.create',
      generate: false,
    });
  });

  it('emits websocket error when the upstream stream closes before a terminal responses event', async () => {
    const selectedChannel = createSelectedChannel({
      siteUrl: upstreamSiteUrl,
    });
    selectChannelMock.mockReturnValue(selectedChannel);
    previewSelectedChannelMock.mockResolvedValue(selectedChannel);
    upstreamMessageHandler = (socket) => {
      socket.send(JSON.stringify({
        type: 'response.created',
        response: {
          id: 'resp_incomplete',
          model: 'gpt-5.4',
          created_at: 1706000000,
          status: 'in_progress',
          output: [],
        },
      }));
      socket.send(JSON.stringify({
        type: 'response.output_text.delta',
        output_index: 0,
        item_id: 'msg_ws',
        delta: 'partial',
      }));
      socket.close();
    };

    const socket = createClientSocket(baseUrl);
    await waitForSocketOpen(socket);
    const messagesPromise = waitForSocketMessages(socket, 3, { signal: AbortSignal.timeout(400) });

    socket.send(JSON.stringify({
      type: 'response.create',
      model: 'gpt-5.4',
      input: [
        {
          type: 'message',
          role: 'user',
          content: [{ type: 'input_text', text: 'hello websocket' }],
        },
      ],
    }));

    const messages = await messagesPromise;
    socket.close();

    expect(messages.map((message) => message.type)).toEqual([
      'response.created',
      'response.output_text.delta',
      'error',
    ]);
    expect(messages[2]).toHaveProperty('error.message', expect.stringContaining('stream closed before response.completed'));
  });

  it('does not append websocket error after an upstream response.incomplete terminal event', async () => {
    const selectedChannel = createSelectedChannel({
      siteUrl: upstreamSiteUrl,
    });
    selectChannelMock.mockReturnValue(selectedChannel);
    previewSelectedChannelMock.mockResolvedValue(selectedChannel);
    upstreamMessageHandler = (socket) => {
      socket.send(JSON.stringify({
        type: 'response.incomplete',
        response: {
          id: 'resp_ws_incomplete',
          model: 'gpt-5.4',
          status: 'incomplete',
          output: [{
            id: 'msg_ws_incomplete',
            type: 'message',
            role: 'assistant',
            status: 'incomplete',
            content: [{ type: 'output_text', text: 'partial' }],
          }],
          incomplete_details: {
            reason: 'max_output_tokens',
          },
        },
      }));
      socket.close();
    };

    const socket = createClientSocket(baseUrl);
    await waitForSocketOpen(socket);
    const incompletePromise = waitForSocketMessageMatching(
      socket,
      (message) => message?.type === 'response.incomplete',
    );

    socket.send(JSON.stringify({
      type: 'response.create',
      model: 'gpt-5.4',
      input: [],
    }));

    const message = await incompletePromise;
    socket.close();

    expect(message?.type).toBe('response.incomplete');
    expect(message).toHaveProperty('response.incomplete_details.reason', 'max_output_tokens');
  });

  it('does not append websocket error after an upstream response.failed terminal event with output', async () => {
    const selectedChannel = createSelectedChannel({
      siteUrl: upstreamSiteUrl,
    });
    selectChannelMock.mockReturnValue(selectedChannel);
    previewSelectedChannelMock.mockResolvedValue(selectedChannel);
    upstreamMessageHandler = (socket) => {
      socket.send(JSON.stringify({
        type: 'response.failed',
        response: {
          id: 'resp_ws_failed',
          model: 'gpt-5.4',
          status: 'failed',
          output: [{
            id: 'msg_ws_failed',
            type: 'message',
            role: 'assistant',
            status: 'failed',
            content: [{ type: 'output_text', text: 'partial before failure' }],
          }],
          error: {
            message: 'tool crashed',
            type: 'server_error',
          },
        },
      }));
      socket.close();
    };

    const socket = createClientSocket(baseUrl);
    await waitForSocketOpen(socket);
    const failedPromise = waitForSocketMessageMatching(
      socket,
      (message) => message?.type === 'response.failed',
    );

    socket.send(JSON.stringify({
      type: 'response.create',
      model: 'gpt-5.4',
      input: [],
    }));

    const message = await failedPromise;
    socket.close();

    expect(message?.type).toBe('response.failed');
    expect(message).toHaveProperty('response.error.message', 'tool crashed');
    expect(message).toHaveProperty('response.output.0.content.0.text', 'partial before failure');
  });

  it('carries forward output from response.incomplete terminal payloads on non-incremental websocket turns', async () => {
    const selectedChannel = createSelectedChannel({
      sitePlatform: 'openai',
      actualModel: 'gpt-4.1',
    });
    selectChannelMock.mockReturnValue(selectedChannel);
    previewSelectedChannelMock.mockResolvedValue(selectedChannel);
    fetchMock
      .mockResolvedValueOnce(createSseResponse([
        'event: response.incomplete\n',
        'data: {"type":"response.incomplete","response":{"id":"resp_incomplete_followup","model":"gpt-5.4","status":"incomplete","output":[{"id":"msg_incomplete_followup","type":"message","role":"assistant","status":"incomplete","content":[{"type":"output_text","text":"partial"}]}],"output_text":"partial","incomplete_details":{"reason":"max_output_tokens"},"usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2}}}\n\n',
        'data: [DONE]\n\n',
      ]))
      .mockResolvedValueOnce(createSseResponse([
        'event: response.completed\n',
        'data: {"type":"response.completed","response":{"id":"resp_followup_done","model":"gpt-5.4","status":"completed","output":[],"usage":{"input_tokens":2,"output_tokens":1,"total_tokens":3}}}\n\n',
        'data: [DONE]\n\n',
      ]));

    const socket = createClientSocket(baseUrl);
    await waitForSocketOpen(socket);
    const firstMessagesPromise = waitForSocketMessageMatching(
      socket,
      (message) => message?.type === 'response.incomplete',
    );

    socket.send(JSON.stringify({
      type: 'response.create',
      model: 'gpt-5.4',
      input: [],
    }));

    const firstMessage = await firstMessagesPromise;
    const secondMessagesPromise = waitForSocketMessageMatching(
      socket,
      (message) => message?.type === 'response.completed' && message?.response?.id === 'resp_followup_done',
    );
    socket.send(JSON.stringify({
      type: 'response.create',
      model: 'gpt-5.4',
      previous_response_id: 'resp_incomplete_followup',
      input: [],
    }));

    await secondMessagesPromise;
    socket.close();

    expect(firstMessage?.response?.output).toEqual([
      {
        id: 'msg_incomplete_followup',
        type: 'message',
        role: 'assistant',
        status: 'incomplete',
        content: [{ type: 'output_text', text: 'partial' }],
      },
    ]);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    const secondBody = postedJson(1).body;
    const inputItems = jsonRecords.parse(secondBody.input);
    expect(inputItems).toHaveLength(1);
    expect(inputItems[0]).toMatchObject({
      type: 'message',
      role: 'assistant',
      status: 'incomplete',
      content: [{ type: 'output_text', text: 'partial' }],
    });
  });

  it('carries forward output from response.failed terminal payloads on non-incremental websocket turns', async () => {
    const selectedChannel = createSelectedChannel({
      sitePlatform: 'openai',
      actualModel: 'gpt-4.1',
    });
    selectChannelMock.mockReturnValue(selectedChannel);
    previewSelectedChannelMock.mockResolvedValue(selectedChannel);
    fetchMock
      .mockResolvedValueOnce(createSseResponse([
        'event: response.failed\n',
        'data: {"type":"response.failed","response":{"id":"resp_failed_followup","model":"gpt-4.1","status":"failed","output":[{"id":"msg_failed_followup","type":"message","role":"assistant","status":"failed","content":[{"type":"output_text","text":"partial failure"}]}],"error":{"message":"tool crashed","type":"server_error"},"usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2}}}\n\n',
        'data: [DONE]\n\n',
      ]))
      .mockResolvedValueOnce(createSseResponse([
        'event: response.completed\n',
        'data: {"type":"response.completed","response":{"id":"resp_failed_followup_done","model":"gpt-4.1","status":"completed","output":[],"usage":{"input_tokens":2,"output_tokens":1,"total_tokens":3}}}\n\n',
        'data: [DONE]\n\n',
      ]));

    const socket = createClientSocket(baseUrl);
    await waitForSocketOpen(socket);
    const firstMessagePromise = waitForSocketMessageMatching(
      socket,
      (message) => message?.type === 'response.failed',
    );

    socket.send(JSON.stringify({
      type: 'response.create',
      model: 'gpt-4.1',
      input: [],
    }));

    const firstMessage = await firstMessagePromise;
    const secondMessagePromise = waitForSocketMessageMatching(
      socket,
      (message) => message?.type === 'response.completed' && message?.response?.id === 'resp_failed_followup_done',
    );
    socket.send(JSON.stringify({
      type: 'response.create',
      model: 'gpt-4.1',
      previous_response_id: 'resp_failed_followup',
      input: [],
    }));

    await secondMessagePromise;
    socket.close();

    expect(firstMessage?.response?.output).toEqual([
      {
        id: 'msg_failed_followup',
        type: 'message',
        role: 'assistant',
        status: 'failed',
        content: [{ type: 'output_text', text: 'partial failure' }],
      },
    ]);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    const secondBody = postedJson(1).body;
    const inputItems = jsonRecords.parse(secondBody.input);
    expect(inputItems).toHaveLength(1);
    expect(inputItems[0]).toMatchObject({
      type: 'message',
      role: 'assistant',
      content: [{ type: 'output_text', text: 'partial failure' }],
    });
    expect(['failed', 'incomplete']).toContain(inputItems[0]?.status);
    expect(secondBody.previous_response_id).toBeUndefined();
  });
});
