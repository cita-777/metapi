import { EventEmitter } from 'node:events';
import { IncomingMessage } from 'node:http';
import { Socket } from 'node:net';
import Fastify from 'fastify';
import WebSocket from 'ws';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { withConfig } from '../../test-fixtures/withConfig.js';
import * as protocolSupport from '../../services/channelProtocolSupport.js';
import { EMPTY_DOWNSTREAM_ROUTING_POLICY } from '../../services/downstreamPolicyTypes.js';
import { createCodexWebsocketRuntime } from '../runtime/codexWebsocketRuntime.js';
import type { CodexWebsocketSession } from '../runtime/types.js';
import { createLogicalRequestLifecycle, getCurrentRequestLifecycle, registerLogicalRequestLifecycle } from '../logicalRequestLifecycle.js';
import { handleResponsesWebsocketConnection } from './responsesWebsocketSurface.js';

const mocks = vi.hoisted(() => ({
  authorize: vi.fn(), consume: vi.fn(), charge: vi.fn(), select: vi.fn(), success: vi.fn(), failure: vi.fn(), log: vi.fn(),
}));
vi.mock('../../db/index.js', () => ({ db: {}, schema: {} }));
vi.mock('../../services/tokenRouter.js', () => ({
  tokenRouter: { selectChannel: mocks.select, selectPreferredChannel: mocks.select, previewSelectedChannel: mocks.select,
    recordSuccess: mocks.success, recordFailure: mocks.failure },
}));
vi.mock('../../services/downstreamApiKeyService.js', () => ({
  authorizeDownstreamToken: mocks.authorize, consumeManagedKeyRequest: mocks.consume,
  recordManagedKeyCostUsage: mocks.charge, isModelAllowedByPolicyOrAllowedRoutes: () => true,
}));
vi.mock('../../services/upstreamRequestBuilder.js', () => ({
  buildUpstreamEndpointRequest: ({ openaiBody }: { openaiBody: Record<string, unknown> }) => ({
    path: '/responses', headers: {}, body: openaiBody,
  }),
}));
vi.mock('../../services/siteApiEndpointService.js', () => ({
  SiteApiEndpointRequestError: class extends Error {},
  runWithSiteApiEndpointPool: (_site: unknown, run: (target: { baseUrl: string }) => unknown) => run({ baseUrl: 'http://upstream.test' }),
}));
vi.mock('../../services/proxyUsageFallbackService.js', () => ({
  resolveProxyUsageWithSelfLogFallback: async ({ usage }: { usage: object }) => ({ ...usage, usageSource: 'upstream' }),
}));
vi.mock('../../services/proxyBilling.js', () => ({ resolveProxyLogBilling: async () => ({ estimatedCost: 0.25, billingDetails: null }) }));
vi.mock('../../services/proxyLogStore.js', () => ({ insertProxyLog: mocks.log }));
vi.mock('../../services/alertService.js', () => ({ reportProxyAllFailed: vi.fn(), reportTokenExpired: vi.fn() }));

class ControlledSocket extends EventEmitter {
  readyState: number = WebSocket.OPEN;
  isPaused = false;
  readonly sent: Record<string, unknown>[] = [];
  holdWrites = false;
  readonly pendingWrites: Array<() => void> = [];
  pause = vi.fn(() => { this.isPaused = true; });
  resume = vi.fn(() => { this.isPaused = false; });
  send(data: string, callback: () => void) {
    this.sent.push(JSON.parse(data));
    if (this.holdWrites) this.pendingWrites.push(callback);
    else callback();
  }
  close() {
    if (this.readyState === WebSocket.CLOSED) return;
    this.readyState = WebSocket.CLOSED;
    this.emit('close');
  }
  terminate() { this.close(); }
  receive(payload: object) { this.emit('message', Buffer.from(JSON.stringify(payload)), false); }
}

const selected = {
  site: { id: 8, name: 'Codex', platform: 'codex', url: 'http://upstream.test' },
  account: { id: 9, extraConfig: null }, channel: { id: 10, routeId: 11 },
  actualModel: 'test-model', tokenValue: 'upstream-key',
  sourceSnapshot: { version: 1, credentialType: 'oauth', accountId: 9, accountIdentityRevision: 7 },
};
const turn = { type: 'response.create', model: 'test-model', input: [] };
const usage = { input_tokens: 4, output_tokens: 2, total_tokens: 6 };

async function setup(platform = 'codex', afterHttpResponse?: Promise<void>, headers: Record<string, string> = {}) {
  withConfig({ proxyRequestTimeoutSec: 0, proxyGlobalConcurrencyLimit: 1, codexUpstreamWebsocketEnabled: true });
  const auth = { ok: true as const, token: 'managed-key', source: 'managed' as const, key: { id: 7, name: 'key' },
    policy: EMPTY_DOWNSTREAM_ROUTING_POLICY };
  mocks.authorize.mockResolvedValue(auth);
  mocks.select.mockResolvedValue({ ...selected, site: { ...selected.site, platform } });
  const downstream = new ControlledSocket();
  const upstream = new ControlledSocket();
  const app = Fastify();
  let httpTurns = 0;
  let forwardedHeaders: IncomingMessage['headers'] | undefined;
  registerLogicalRequestLifecycle(app);
  app.post('/v1/responses', async (request, reply) => {
    httpTurns++;
    forwardedHeaders = request.headers;
    expect(request.headers['x-metapi-responses-websocket-transport']).toBe('1');
    expect(request.headers['content-encoding']).toBeUndefined();
    expect(request.headers['content-length']).toBe(String(Buffer.byteLength(JSON.stringify(request.body))));
    expect(getCurrentRequestLifecycle()?.auth?.keyId).toBe(7);
    reply.hijack();
    reply.raw.setHeader('content-type', 'text/event-stream');
    reply.raw.write('data: {"type":"response.created"}\n\n');
    reply.raw.end('data: {"type":"response.completed","response":{"output":[]}}\n\n');
    await afterHttpResponse;
  });
  await app.ready();
  const session: CodexWebsocketSession = {
    sessionId: 'ws-test', credentialRevision: '7//', socket: upstream as unknown as WebSocket, socketUrl: 'ws://upstream.test/responses', queue: Promise.resolve(),
  };
  const runtime = createCodexWebsocketRuntime({ sessionStore: { getOrCreate: () => session, take: () => session, list: () => [session] } });
  const handshake = new IncomingMessage(new Socket());
  handshake.headers = { 'session-id': 'ws-test', 'content-encoding': 'gzip', 'content-length': '0', ...headers };
  const connected = handleResponsesWebsocketConnection(app, downstream as unknown as WebSocket, handshake,
    auth as Parameters<typeof handleResponsesWebsocketConnection>[3], runtime);
  return { downstream, upstream, httpHeaders: () => forwardedHeaders, httpTurns: () => httpTurns, close: async () => {
    downstream.close();
    handshake.socket.destroy();
    for (const complete of downstream.pendingWrites.splice(0)) complete();
    await connected;
    await app.close();
  } };
}

describe('Responses WebSocket 调度与背压', () => {
  afterEach(() => vi.clearAllMocks());

  it('Codex 预热、直连和下一轮首选通道共用每轮的 Responses 策略', async () => {
    const read = vi.spyOn(protocolSupport, 'readProtocolRoutingMode').mockReturnValue('strict');
    const { downstream, upstream, httpTurns, close } = await setup();
    try {
      downstream.receive({ ...turn, generate: false });
      await vi.waitFor(() => expect(upstream.sent).toHaveLength(1));
      upstream.receive({ type: 'response.completed', response: { id: 'prewarm', output: [] } });
      await vi.waitFor(() => expect(downstream.sent.at(-1)?.type).toBe('response.completed'));
      read.mockReturnValue('prefer');
      downstream.receive(turn);
      await vi.waitFor(() => expect(upstream.sent).toHaveLength(2));
      upstream.receive({ type: 'response.completed', response: { id: 'second', output: [], usage } });
      await vi.waitFor(() => expect(downstream.sent).toHaveLength(2));
      const strict = expect.objectContaining({ protocolRouting: { protocol: 'responses', mode: 'strict' } });
      expect(mocks.select).toHaveBeenNthCalledWith(1, 'test-model', strict);
      expect(mocks.select).toHaveBeenNthCalledWith(2, 'test-model', strict);
      expect(mocks.select).toHaveBeenNthCalledWith(3, 'test-model', 10,
        expect.objectContaining({ protocolRouting: { protocol: 'responses', mode: 'prefer' } }));
      expect(httpTurns()).toBe(0);
      expect(read).toHaveBeenCalledTimes(2);
    } finally {
      read.mockRestore();
      await close();
    }
  });

  it('WebSocket 转 HTTP 时只注入当前轮验证的身份', async () => {
    const { downstream, httpHeaders, close } = await setup('openai', undefined, {
      connection: 'Upgrade, Authorization', authorization: 'Bearer managed-key',
      'x-api-key': 'another-key', 'X-Goog-Api-Key': 'another-key',
    });
    try {
      downstream.receive(turn);
      await vi.waitFor(() => expect(downstream.sent.at(-1)?.type).toBe('response.completed'));
      expect(httpHeaders()?.authorization).toBe('Bearer managed-key');
      expect(httpHeaders()).not.toHaveProperty('x-api-key');
      expect(httpHeaders()).not.toHaveProperty('x-goog-api-key');
    } finally { await close(); }
  });

  it('WebSocket 转 HTTP 时先排除 Connection 指定的头，保留其余标识', async () => {
    const { downstream, httpHeaders, close } = await setup('openai', undefined, {
      connection: 'Upgrade, Thread-ID', upgrade: 'websocket', 'thread-id': 'one-hop',
    });
    try {
      downstream.receive(turn);
      await vi.waitFor(() => expect(downstream.sent.at(-1)?.type).toBe('response.completed'));
      expect(httpHeaders()).toMatchObject({ 'session-id': 'ws-test', 'x-metapi-responses-websocket-transport': '1' });
      expect(httpHeaders()).not.toHaveProperty('thread-id');
    } finally { await close(); }
  });

  it('转 HTTP 时不能把非本机握手的指定通道头变成本机测试请求', async () => {
    const { downstream, httpHeaders, close } = await setup('openai', undefined, {
      'x-metapi-tester-request': '1', 'x-metapi-tester-forced-channel-id': '88',
    });
    try {
      downstream.receive(turn);
      await vi.waitFor(() => expect(downstream.sent.at(-1)?.type).toBe('response.completed'));
      expect(httpHeaders()).not.toHaveProperty('x-metapi-tester-forced-channel-id');
      expect(httpHeaders()).not.toHaveProperty('x-metapi-tester-request');
    } finally { await close(); }
  });

  it('首个增量帧立即交付，慢读端阻止后续写入，终态只结算一次', async () => {
    const { downstream, upstream, httpTurns, close } = await setup();
    try {
      downstream.holdWrites = true;
      downstream.receive(turn);
      await vi.waitFor(() => expect(upstream.sent).toHaveLength(1));
      upstream.receive({ type: 'response.created' });
      await vi.waitFor(() => expect(downstream.sent).toHaveLength(1));
      upstream.receive({ type: 'response.output_text.delta', delta: 'a' });
      upstream.receive({ type: 'response.output_text.delta', delta: 'b' });
      upstream.receive({ type: 'response.completed', response: { id: 'test', output: [], usage } });
      expect(upstream.pause).toHaveBeenCalled();
      expect(downstream.sent.map((frame) => frame.type)).toEqual(['response.created']);
      expect(mocks.log).not.toHaveBeenCalled();
      downstream.holdWrites = false;
      downstream.pendingWrites.shift()!();
      await vi.waitFor(() => expect(mocks.log).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({
        status: 'success', terminationReason: 'completed', totalTokens: 6, estimatedCost: 0.25,
        sourceSnapshot: selected.sourceSnapshot, accessTypeSnapshot: 'oauth', downstreamApiKeyId: 7,
      })));
      expect(downstream.sent.map((frame) => frame.type)).toEqual([
        'response.created', 'response.output_text.delta', 'response.output_text.delta', 'response.completed',
      ]);
      expect(upstream.resume).toHaveBeenCalled();
      expect(mocks.consume).toHaveBeenCalledExactlyOnceWith(7);
      expect(mocks.charge).toHaveBeenCalledExactlyOnceWith(7, 0.25);
      expect(mocks.success).toHaveBeenCalledExactlyOnceWith(10, expect.any(Number), 0.25, 'test-model', 9, selected.sourceSnapshot);
      expect(httpTurns()).toBe(0);
    } finally { await close(); }
  });

  it('下游关闭会中止未完成的上游，保存已见用量并释放全局槽位', async () => {
    const { downstream, upstream, close, httpTurns } = await setup();
    try {
      downstream.receive(turn);
      await vi.waitFor(() => expect(upstream.sent).toHaveLength(1));
      upstream.receive({ type: 'response.in_progress', response: { usage } });
      await vi.waitFor(() => expect(downstream.sent).toHaveLength(1));
      downstream.close();
      await vi.waitFor(() => expect(mocks.log).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({
        status: 'failed', terminationReason: 'client_abort', totalTokens: 6,
      })));
      expect(mocks.charge).toHaveBeenCalledExactlyOnceWith(7, 0.25);
      expect(mocks.success).not.toHaveBeenCalled();
      expect(mocks.failure).not.toHaveBeenCalled();
      expect(upstream.readyState).toBe(WebSocket.CLOSED);
      expect(httpTurns()).toBe(0);
    } finally { await close(); }
    const next = createLogicalRequestLifecycle();
    try { expect(next.admitted).toBe(true); } finally { next.release(); }
  });

  it('HTTP fallback 复用已获准的 turn 并逐帧等待下游写完', async () => {
    const accounting = Promise.withResolvers<void>();
    const { downstream, httpTurns, close } = await setup('openai', accounting.promise);
    try {
      downstream.holdWrites = true;
      downstream.receive(turn);
      await vi.waitFor(() => expect(downstream.sent).toHaveLength(1));
      expect(downstream.sent[0].type).toBe('response.created');
      downstream.holdWrites = false;
      downstream.pendingWrites.shift()!();
      await vi.waitFor(() => expect(downstream.sent.map((frame) => frame.type)).toEqual(['response.created', 'response.completed']));
      expect(httpTurns()).toBe(1);
      expect(mocks.consume).toHaveBeenCalledExactlyOnceWith(7);
      expect(mocks.log).not.toHaveBeenCalled();
      const overlapping = createLogicalRequestLifecycle();
      try { expect(overlapping.admitted).toBe(false); } finally { overlapping.release(); }
    } finally {
      accounting.resolve();
      await close();
    }
  });
});
