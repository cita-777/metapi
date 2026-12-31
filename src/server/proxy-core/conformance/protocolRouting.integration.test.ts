import {
  downstreamFormats, responseText, streamedText, useProxyConformance, type ChannelSpec, type DownstreamFormat,
} from '../../test-fixtures/proxyConformance.js';
import { withConfig } from '../../test-fixtures/withConfig.js';
import { parseProxyLogMetadata } from '../../../shared/proxyLogMeta.js';
import { once } from 'node:events';
import type { ClientRequest, IncomingHttpHeaders, ServerResponse } from 'node:http';
import { eq } from 'drizzle-orm';
import Fastify from 'fastify';
import { afterAll, assert, beforeAll, beforeEach, describe, expect, it, onTestFinished, vi } from 'vitest';
import WebSocket from 'ws';
import { startMockUpstream } from '../../../../test/fixtures/upstream/mock-upstream.mjs';
import { createRouteApp } from '../../test-fixtures/tempDb.js';
import * as protocolSupport from '../../services/channelProtocolSupport.js';

const harness = useProxyConformance();
let upstream: Awaited<ReturnType<typeof startMockUpstream>>;
let adminUrl: string;
const bodies: string[] = [];
const upstreamTesterHeaders: string[] = [];
beforeAll(async () => {
  const { registerAdminRpc } = await import('../../trpc/index.js');
  const admin = await createRouteApp(registerAdminRpc);
  adminUrl = await admin.listen({ host: '127.0.0.1', port: 0 });
  upstream = await startMockUpstream({
    onJsonBody(text: string, headers: IncomingHttpHeaders) {
      bodies.push(text);
      upstreamTesterHeaders.push(...Object.keys(headers).filter((name) => name.startsWith('x-metapi-tester-')));
    },
  });
});
afterAll(() => upstream.close());
beforeEach(() => {
  upstream.requests.length = 0;
  bodies.length = 0;
  upstreamTesterHeaders.length = 0;
  withConfig({ protocolRoutingMode: 'default' });
});

function putMode(protocolRoutingMode: string) {
  return fetch(adminUrl + '/api/trpc/settings.save', {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ protocolRoutingMode }),
  });
}

async function saveMode(mode: string) {
  const result = await putMode(mode);
  expect(result.status, await result.clone().text()).toBe(200);
  expect(await result.json()).toMatchObject({ result: { data: { success: true, application: { restartRequired: false } } } });
  const view = await fetch(adminUrl + '/api/trpc/settings.read');
  expect(await view.json()).toMatchObject({ result: { data: { protocolRoutingMode: mode } } });
}

const same = { chat: 'gemini', messages: 'claude', responses: 'codex', gemini: 'gemini' };
const other = { chat: 'claude', messages: 'gemini', responses: 'claude', gemini: 'claude' };
const paths = {
  chat: '/v1beta/openai/chat/completions', messages: '/v1/messages',
  responses: '/responses', gemini: '/v1beta/models/native:generateContent',
};
type Scenario = 'mixed' | 'converted' | 'unknown' | 'cooldown' | 'disabled' | 'excluded';

async function setup(format: DownstreamFormat, scenario: Scenario) {
  const { db, schema } = await import('../../db/index.js');
  const channels: ChannelSpec[] = [{ sourceModel: 'first', url: upstream.url }];
  if (scenario !== 'converted' && scenario !== 'unknown') channels.push({ sourceModel: 'native', url: upstream.url, platform: same[format] });
  const result = await harness.fixture(scenario === 'unknown' ? 'new-api' : other[format], channels);
  if (channels.length > 1) {
    const site = (await db.select().from(schema.sites).all()).at(-1)!;
    if (scenario === 'excluded') {
      await db.update(schema.downstreamApiKeys).set({ excludedSiteIds: JSON.stringify([site.id]) })
        .where(eq(schema.downstreamApiKeys.id, result.key.id)).run();
    } else if (scenario === 'cooldown' || scenario === 'disabled') {
      await db.update(schema.routeChannels).set({
        enabled: scenario !== 'disabled', cooldownUntil: scenario === 'cooldown' ? new Date(Date.now() + 60_000).toISOString() : null,
      }).where(eq(schema.routeChannels.id, result.channelIds[1])).run();
    }
  }
  return result;
}

describe.each(downstreamFormats)('%s 下游', (format) => {
  it.each(['default', 'prefer', 'strict'])('%s 按资格和证据筛选，核对实际端点和发送数', async (mode) => {
    await saveMode(mode);
    for (const scenario of ['mixed', 'converted', 'unknown', 'cooldown', 'disabled', 'excluded'] as const) {
      upstream.requests.length = 0;
      const { model, key } = await setup(format, scenario);
      const response = await harness.send(format, model, key.key);
      const text = await response.text();
      if (mode === 'strict' && scenario !== 'mixed') {
        expect(response.status, scenario + text).toBe(503);
        expect(JSON.parse(text).error.message).toContain(format);
        expect(upstream.requests).toEqual([]);
        const { db, schema } = await import('../../db/index.js');
        const logs = await db.select().from(schema.proxyLogs).where(eq(schema.proxyLogs.downstreamApiKeyId, key.id)).all();
        expect(logs).toMatchObject([{ channelId: null, httpStatus: 503 }]);
        expect(parseProxyLogMetadata(logs[0].errorMessage!).protocol)
          .toMatchObject({ downstreamProtocol: format, dispatchCount: 0, upstreamProtocol: null });
        continue;
      }
      const native = scenario === 'mixed' && mode !== 'default';
      const path = native ? paths[format]
        : scenario === 'unknown' ? (format === 'gemini' || format === 'chat' ? '/v1/chat/completions' : '/v1/' + format)
          : format === 'messages' ? paths.chat : paths.messages;
      expect(response.status, scenario + text).toBe(200);
      expect(upstream.requests, scenario).toMatchObject([{ path, model: native ? 'native' : 'first' }]);
    }
  });
});

it('缺省和恢复默认时选路和请求字节相同，非法值不会改动已保存的模式', async () => {
  const { model, key, channelIds } = await setup('chat', 'mixed');
  const send = async () => {
    const response = await harness.send('chat', model, key.key);
    expect(response.status, await response.text()).toBe(200);
  };
  await send();
  expect(bodies[0]).toBe('{"model":"first","stream":false,"messages":[{"role":"user","content":[{"type":"text","text":"ping","cache_control":{"type":"ephemeral"}}]}],"max_tokens":32}');
  await saveMode('strict');
  expect((await putMode('other')).status).toBe(400);
  const view = await fetch(adminUrl + '/api/trpc/settings.read');
  expect(await view.json()).toMatchObject({ result: { data: { protocolRoutingMode: 'strict' } } });
  await send();
  await saveMode('default');
  await send();
  const pinned = await harness.send('chat', model, key.key, false, { headers: forcedHeaders(channelIds[0]) });
  expect(pinned.status, await pinned.text()).toBe(200);
  expect(upstream.requests.map(({ path }) => path)).toEqual([paths.messages, paths.chat, paths.messages, paths.messages]);
  expect(bodies[2]).toBe(bodies[0]);
  expect(bodies[3]).toBe(bodies[0]);
});

it('切换策略只影响新请求，已开始的换通道仍遵循原策略', async () => {
  const mock = Fastify({ forceCloseConnections: true });
  mock.post('/v1/messages', async (_request, reply) => {
    await saveMode('strict');
    return reply.code(500).send({ error: { message: 'unavailable' } });
  });
  const url = await mock.listen({ host: '127.0.0.1', port: 0 });
  onTestFinished(() => mock.close());
  const { model, key } = await harness.fixture('claude', [
    { url, sourceModel: 'first' }, { url: upstream.url, sourceModel: 'second' },
  ]);
  const first = await harness.send('chat', model, key.key);
  expect(first.status, await first.text()).toBe(200);
  const next = await harness.send('chat', model, key.key);
  expect(next.status, await next.text()).toBe(503);
  expect(upstream.requests).toMatchObject([{ path: paths.messages, model: 'second' }]);
});

it('复用路由缓存时解释和模拟跟随策略，通用快照与协议能力统计保持独立', async () => {
  const { db, schema } = await import('../../db/index.js');
  const { model, channelIds } = await setup('chat', 'mixed');
  const [route] = await db.select().from(schema.tokenRoutes).all();
  const channels = await db.select().from(schema.routeChannels).all();
  await db.insert(schema.modelAvailability).values({ accountId: channels[0].accountId, modelName: model, available: true }).run();
  const readCounts = async () => {
    const response = await fetch(adminUrl + '/api/trpc/catalog.models?input=%7B%7D');
    expect(response.status).toBe(200);
    const { models } = (await response.json()).result.data;
    return models.find((row: { name: string }) => row.name === model).protocolCounts;
  };
  const draft = {
    model, iterations: 10,
    route: {
      id: route.id, modelPattern: model, displayName: model, enabled: true,
      channels: channels.map(({ id, accountId, tokenId, sourceModel, priority, weight }) =>
        ({ id, accountId, tokenId, sourceModel, priority, weight, enabled: true })),
    },
  };
  const post = (path: string, payload: unknown) => fetch(adminUrl + '/api/trpc/routes.' + path, {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(payload),
  });
  const batch = await post('decisions', { routeIds: [route.id], persistSnapshots: true });
  const generic = (await batch.json()).result.data.decisions[route.id];
  const counts = await readCounts();
  expect(counts.chat).toEqual({ supported: 1, unknown: 0, unsupported: 1 });
  for (const mode of ['prefer', 'strict', 'default']) {
    await saveMode(mode);
    for (const routingStrategy of ['round_robin', 'stable_first', 'weighted']) {
      const preview = await post('preview', { ...draft, route: { ...draft.route, routingStrategy }, protocol: 'chat' });
      expect(preview.status, await preview.clone().text()).toBe(200);
      const simulated = (await preview.json()).result.data;
      if (mode !== 'default') expect(simulated.counts).toEqual({ [channelIds[1]]: 10 });
      const candidate = simulated.decision.candidates.find((item: { channelId: number }) => item.channelId === channelIds[0]);
      if (mode === 'default') {
        expect(candidate.eligible).toBe(true);
        expect(candidate.reason).not.toContain('协议');
      } else {
        expect(candidate).toMatchObject({
          eligible: mode === 'prefer', probability: 0, protocolDisposition: mode === 'prefer' ? 'deferred' : 'excluded',
          reason: expect.stringContaining(mode === 'prefer' ? '后移' : '已排除'),
        });
      }
    }
    expect(await readCounts()).toEqual(counts);
  }
  expect((await post('preview', { ...draft, protocol: 'invalid' })).status).toBe(400);
  const [stored] = await db.select().from(schema.tokenRoutes).all();
  expect(JSON.parse(stored.decisionSnapshot!)).toEqual(generic);
  expect(await db.select().from(schema.routeChannels).all()).toEqual(channels);
  expect(upstream.requests).toEqual([]);
});

it('WebSocket 指定通道预热只预览，不推进轮询或写入粘性绑定', async () => {
  withConfig({ protocolRoutingMode: 'prefer', proxyStickySessionEnabled: true });
  const { db, schema } = await import('../../db/index.js');
  const { proxyChannelCoordinator } = await import('../../services/proxyChannelCoordinator.js');
  const { model, key, channelIds, logs } = await setup('responses', 'mixed');
  await db.update(schema.tokenRoutes).set({ routingStrategy: 'round_robin' }).run();
  const bind = vi.spyOn(proxyChannelCoordinator, 'bindStickyChannel');
  onTestFinished(() => bind.mockRestore());
  const socket = new WebSocket(harness.address.replace(/^http/, 'ws') + '/v1/responses', {
    headers: { authorization: 'Bearer ' + key.key, 'session-id': 'preview', ...forcedHeaders(channelIds[0]) },
  });
  try {
    const events: string[] = [];
    socket.on('message', (data: Buffer) => events.push(JSON.parse(data.toString()).type));
    await once(socket, 'open');
    socket.send(JSON.stringify({ type: 'response.create', model, generate: false, input: [] }));
    await vi.waitFor(() => expect(events).toEqual(['response.created', 'response.completed']));
    expect(await db.select().from(schema.routeChannels).all()).toMatchObject([
      { lastSelectedAt: null, lastUsedAt: null }, { lastSelectedAt: null, lastUsedAt: null },
    ]);
    expect(bind).not.toHaveBeenCalled();
    expect(await logs()).toEqual([]);
    expect(upstream.requests).toEqual([]);
  } finally { socket.close(); }
});

it.each([false, true])('WebSocket 转 HTTP 和下一轮按当轮策略校验通道，指定通道=%s', async (forced) => {
  if (forced) await saveMode('prefer');
  const { model, key, channelIds } = await setup('responses', forced ? 'mixed' : 'converted');
  const socket = new WebSocket(harness.address.replace(/^http/, 'ws') + '/v1/responses', {
    headers: { authorization: 'Bearer ' + key.key, ...(forced ? forcedHeaders(channelIds[0]) : {}) },
  });
  try {
    await once(socket, 'open');
    const events: Array<{ type: string; status?: number }> = [];
    socket.on('message', (data: Buffer) => events.push(JSON.parse(data.toString())));
    const turn = () => socket.send(JSON.stringify({ type: 'response.create', model, input: [{ role: 'user', content: 'ping' }] }));
    turn();
    await vi.waitFor(() => expect(events.at(-1)?.type).toBe('response.completed'));
    await saveMode('strict');
    turn();
    await vi.waitFor(() => expect(events.at(-1)).toMatchObject({ type: 'error', status: 503 }));
    expect(upstream.requests).toMatchObject([{ path: paths.messages, model: 'first' }]);
  } finally { socket.close(); }
});

async function setupPreservation(model: string, preserveOriginalContent: boolean) {
  const nativeBodies: string[] = [];
  const native = await startMockUpstream({ onJsonBody(text: string) { nativeBodies.push(text); } });
  onTestFinished(() => native.close());
  const fixture = await harness.fixture('claude', [
    { sourceModel: 'backup', url: upstream.url, preserveOriginalContent: true },
    { sourceModel: model, url: native.url, platform: 'gemini', preserveOriginalContent },
  ], model);
  return { ...fixture, native, nativeBodies };
}

it.each(['default', 'prefer', 'strict'] as const)('%s 开启保留原文时只对同协议请求保留字节', async (mode) => {
  await saveMode(mode);
  const { key, channelIds, logs, native, nativeBodies } = await setupPreservation('native', true);
  const body = ' \n{ "model": "native", "messages": [{ "role": "user", "content": "ping" }], "max_tokens": 32 }\n';
  const send = (id: number) => fetch(harness.address + '/v1/chat/completions', {
    method: 'POST', headers: { 'content-type': 'application/json', authorization: 'Bearer ' + key.key, ...forcedHeaders(id) }, body,
  });
  const sameProtocol = await send(channelIds[1]);
  expect(sameProtocol.status, await sameProtocol.text()).toBe(200);
  const converted = await send(channelIds[0]);
  expect(converted.status, await converted.text()).toBe(mode === 'strict' ? 503 : 200);
  expect(native.requests).toMatchObject([{ path: paths.chat }]);
  expect(nativeBodies).toEqual([body]);
  if (mode === 'strict') {
    expect(upstream.requests).toEqual([]);
  } else {
    expect(upstream.requests).toMatchObject([{ path: paths.messages }]);
    expect(JSON.parse(bodies[0])).toMatchObject({
      model: 'backup', messages: [{ role: 'user', content: [{ type: 'text', text: 'ping' }] }],
    });
  }
  expect((await logs()).map((entry) => parseProxyLogMetadata(entry.errorMessage!).protocol?.dispatches?.[0]?.requestBody))
    .toEqual(mode === 'strict' ? ['original'] : ['original', 'protocol']);
});

it.each([
  ['prefer', false], ['prefer', true], ['strict', false], ['strict', true],
] as const)('%s 选中 Gemini 原生通道后按站点开关转发请求（保留原文=%s）', async (mode, preserveOriginalContent) => {
  await saveMode(mode);
  const { key, channelIds, logs, native, nativeBodies } = await setupPreservation('native', preserveOriginalContent);
  const contents = [{ role: 'user', parts: [{ text: '测试' }] }];
  const body = ' \n{ "extension": 1e0, "contents": ' + JSON.stringify(contents) + ' }\n';
  const response = await fetch(harness.address + paths.gemini, {
    method: 'POST', headers: { 'content-type': 'application/json', 'x-goog-api-key': key.key }, body,
  });
  expect(response.status, await response.text()).toBe(200);
  expect(upstream.requests).toEqual([]);
  expect(native.requests).toMatchObject([{ path: paths.gemini }]);
  expect(nativeBodies).toEqual([preserveOriginalContent ? body : JSON.stringify({ contents })]);
  const entries = await logs();
  expect(entries).toMatchObject([{ channelId: channelIds[1], status: 'success' }]);
  expect(parseProxyLogMetadata(entries[0].errorMessage!).protocol?.dispatches).toEqual([{
    endpoint: ':generateContent', transport: 'http', ...(preserveOriginalContent ? { requestBody: 'original' } : {}),
  }]);
});

it('优先同协议时首站原样发送，换到异协议通道后转换正文并分别记录', async () => {
  await saveMode('prefer');
  withConfig({ disableCrossProtocolFallback: true });
  const { key, channelIds, logs, native, nativeBodies } = await setupPreservation('mock-500', true);
  const body = ' \n{ "model": "mock-500", "messages": [{ "role": "user", "content": "ping" }], "max_tokens": 32 }\n';
  const response = await fetch(harness.address + '/v1/chat/completions', {
    method: 'POST', headers: { 'content-type': 'application/json', authorization: 'Bearer ' + key.key }, body,
  });
  expect(response.status, await response.text()).toBe(200);
  expect(native.requests).toMatchObject([{ path: paths.chat, status: 500 }]);
  expect(nativeBodies).toEqual([body]);
  expect(upstream.requests).toMatchObject([{ path: paths.messages, status: 200 }]);
  expect(JSON.parse(bodies[0])).toMatchObject({
    model: 'backup', messages: [{ role: 'user', content: [{ type: 'text', text: 'ping' }] }],
  });
  const entries = await logs();
  expect(entries).toMatchObject([
    { channelId: channelIds[1], status: 'failed' }, { channelId: channelIds[0], status: 'success' },
  ]);
  expect(entries.map((entry) => parseProxyLogMetadata(entry.errorMessage!).protocol)).toMatchObject([
    { upstreamProtocol: 'chat', dispatchCount: 1, dispatches: [{ endpoint: paths.chat, requestBody: 'original' }] },
    { upstreamProtocol: 'messages', dispatchCount: 1, dispatches: [{ endpoint: paths.messages, requestBody: 'protocol' }] },
  ]);
});

it('优先模式在换通道时逐档耗尽，禁跨协议回退仍可选异协议首端点', async () => {
  withConfig({ protocolRoutingMode: 'prefer', proxyMaxChannelAttempts: 4, disableCrossProtocolFallback: true });
  const { model, key } = await harness.fixture('claude', [
    { sourceModel: 'last', url: upstream.url },
    { sourceModel: 'mock-500', url: upstream.url, platform: 'new-api' },
    { sourceModel: 'mock-500', url: upstream.url, platform: 'gemini' },
    { sourceModel: 'mock-500', url: upstream.url + '/', platform: 'gemini' },
  ]);
  const response = await harness.send('chat', model, key.key);
  expect(response.status, await response.text()).toBe(200);
  expect(upstream.requests.map((r) => r.path)).toEqual([paths.chat, paths.chat, '/v1/chat/completions', paths.messages]);
});

it.each(['首段前断流', '首段后断流', '缺少结束标记'])('Gemini 优先模式仅在首段前逐档重试兼容网关的原生流（%s）', async (phase) => {
  await saveMode('prefer');
  withConfig({ proxyMaxChannelAttempts: 3, disableCrossProtocolFallback: true });
  const started = phase !== '首段前断流';
  const first = started ? 'data: {"candidates":[{"content":{"parts":[{"text":"partial"}]}}]}\n\n' : 'data: {';
  const app = Fastify({ forceCloseConnections: true });
  const requests: string[] = [];
  let source: ServerResponse;
  app.post('/*', (request, reply) => {
    requests.push(request.url.split('?')[0]);
    reply.hijack();
    source = reply.raw;
    source.writeHead(200, {
      'content-type': 'text/event-stream', connection: 'close',
      'content-length': Buffer.byteLength(first) + (phase === '缺少结束标记' ? 0 : 60),
    });
    if (phase === '首段后断流') source.write(first);
    else source.end(first);
  });
  const url = await app.listen({ host: '127.0.0.1', port: 0 });
  onTestFinished(() => app.close());
  // 故意将通道优先级与协议证据顺序反排。
  const { model, key, channelIds, logs } = await harness.fixture('new-api', [
    { sourceModel: 'last', url: upstream.url, platform: 'claude' },
    { sourceModel: 'mock-500', url: upstream.url },
    { sourceModel: 'native', url },
  ]);
  const pricing = await import('../../services/modelPricingService.js');
  const cached = vi.spyOn(pricing, 'getCachedModelEndpointTypes')
    .mockImplementation(({ modelName }) => modelName === 'native' ? ['gemini'] : undefined);
  onTestFinished(() => { cached.mockRestore(); });

  const response = await harness.send('gemini', model, key.key, true);
  expect(response.status).toBe(200);
  if (phase === '首段后断流') {
    const reader = response.body!.getReader();
    expect(new TextDecoder().decode((await reader.read()).value)).toBe(first);
    source!.end();
    await expect(reader.read()).rejects.toThrow();
  } else if (started) {
    expect(await response.text()).toBe(first);
  } else {
    expect(streamedText('gemini', await response.text())).toBe('ok last');
  }
  await vi.waitFor(async () => expect(await logs()).toHaveLength(started ? 1 : 3));
  expect(requests).toEqual(['/v1beta/models/native:streamGenerateContent']);
  expect(upstream.requests.map((r) => r.path)).toEqual(started ? [] : ['/v1/chat/completions', paths.messages]);
  const entries = await logs();
  expect(entries[0]).toMatchObject({
    channelId: channelIds[2], retryCount: 0, status: 'failed', httpStatus: 502, terminationReason: 'upstream_error',
  });
  if (!started) {
    expect(entries.slice(1)).toMatchObject([
      { channelId: channelIds[1], retryCount: 1, status: 'failed' },
      { channelId: channelIds[0], retryCount: 2, status: 'success' },
    ]);
  }
  expect(parseProxyLogMetadata(entries[0].errorMessage!).protocol).toMatchObject({
    upstreamProtocol: 'gemini', dispatchCount: 1, upstreamTransport: 'sse',
    downstreamTransport: started ? 'sse' : 'http', streamEndReason: started ? 'upstream_error' : null,
  });
});

function forcedHeaders(channelId: number) {
  return { 'x-metapi-tester-request': '1', 'x-metapi-tester-forced-channel-id': String(channelId) };
}

it.each(['HTTP', 'WebSocket'])('%s 仅本机直连测试可指定通道，带转发头时正常选路', async (transport) => {
  withConfig({ protocolRoutingMode: 'prefer' });
  const { model, key, channelIds } = await setup('responses', 'mixed');
  for (const forwarded of [false, true]) {
    const headers: Record<string, string> = forcedHeaders(channelIds[0]);
    if (forwarded) headers['X-Forwarded-For'] = '203.0.113.10';
    if (transport === 'HTTP') {
      const response = await harness.send('responses', model, key.key, false, { headers });
      expect(response.status, await response.text()).toBe(200);
      continue;
    }
    const socket = new WebSocket(harness.address.replace(/^http/, 'ws') + '/v1/responses', {
      headers: { authorization: 'Bearer ' + key.key, ...headers },
      finishRequest(request: ClientRequest) {
        // 即使转发头在本跳结束，判断请求来源时仍须看原始握手。
        if (forwarded) request.setHeader('Connection', 'Upgrade, X-Forwarded-For');
        request.end();
      },
    });
    try {
      const events: string[] = [];
      socket.on('message', (data: Buffer) => events.push(JSON.parse(data.toString()).type));
      await once(socket, 'open');
      socket.send(JSON.stringify({ type: 'response.create', model, input: [{ role: 'user', content: 'ping' }] }));
      await vi.waitFor(() => expect(events.at(-1)).toBe('response.completed'));
    } finally { socket.close(); }
  }
  expect(upstream.requests).toMatchObject([
    { path: paths.messages, model: 'first' }, { path: paths.responses, model: 'native' },
  ]);
  expect(upstreamTesterHeaders).toEqual([]);
});

function strictChannelError(channelId: number, protocol: DownstreamFormat) {
  return `指定通道 #${channelId} 当前不可用或未确认支持 ${protocol} 协议，固定通道模式不会自动切换其他通道`;
}

it.each(['default', 'prefer', 'strict'] as const)('%s 指定通道停用时不切换通道，不改动粘性绑定', async (mode) => {
  withConfig({ protocolRoutingMode: mode, proxyStickySessionEnabled: true });
  const { db, schema } = await import('../../db/index.js');
  const { model, key, channelIds } = await setup('chat', 'mixed');
  await db.update(schema.routeChannels).set({ enabled: false }).where(eq(schema.routeChannels.id, channelIds[0])).run();
  const { proxyChannelCoordinator } = await import('../../services/proxyChannelCoordinator.js');
  const stickyKey = proxyChannelCoordinator.buildStickySessionKey({
    downstreamApiKeyId: key.id, clientKind: 'codex', sessionId: 'sticky-test',
    requestedModel: model, downstreamPath: '/v1/chat/completions',
  });
  proxyChannelCoordinator.bindStickyChannel(stickyKey, channelIds[1]);
  const bind = vi.spyOn(proxyChannelCoordinator, 'bindStickyChannel');
  onTestFinished(() => bind.mockRestore());
  const response = await harness.send('chat', model, key.key, false, {
    headers: { 'session-id': 'sticky-test', ...forcedHeaders(channelIds[0]) },
  });
  const message = mode === 'strict' ? strictChannelError(channelIds[0], 'chat')
    : `指定通道 #${channelIds[0]} 当前不可用，固定通道模式不会自动切换其他通道`;
  expect(response.status, await response.clone().text()).toBe(503);
  expect(await response.json()).toEqual({ error: { type: 'server_error', message } });
  expect(upstream.requests).toHaveLength(0);
  expect(bind).not.toHaveBeenCalled();
  expect(proxyChannelCoordinator.getStickyChannelId(stickyKey)).toBe(channelIds[1]);
  const logs = await db.select().from(schema.proxyLogs).where(eq(schema.proxyLogs.downstreamApiKeyId, key.id)).all();
  expect(logs).toMatchObject([{ channelId: null, httpStatus: 503, errorMessage: expect.stringContaining(message) }]);
  expect(parseProxyLogMetadata(logs[0].errorMessage!).protocol?.dispatchCount).toBe(0);
});

it.each(['default', 'prefer', 'strict'] as const)('%s 指定通道上游返回 500 时不换通道重试', async (mode) => {
  withConfig({ protocolRoutingMode: mode });
  const { model, key, channelIds } = await harness.fixture('gemini', [
    { sourceModel: 'backup', url: upstream.url }, { sourceModel: 'mock-500', url: upstream.url + '/' },
  ]);
  const response = await harness.send('chat', model, key.key, false, { headers: forcedHeaders(channelIds[1]) });
  expect(response.status, await response.text()).toBe(500);
  expect(upstream.requests).toMatchObject([{ path: paths.chat, model: 'mock-500', status: 500 }]);
});

describe.each(downstreamFormats)('%s 指定通道', (format) => {
  it('优先同协议时只向指定的异协议通道发送转换后的请求', async () => {
    withConfig({ protocolRoutingMode: 'prefer' });
    const { model, key, channelIds } = await setup(format, 'mixed');
    const response = await harness.send(format, model, key.key, false, { headers: forcedHeaders(channelIds[0]) });
    const text = await response.text();
    expect(response.status, text).toBe(200);
    expect(responseText(format, text)).toBe('ok first');
    expect(upstream.requests).toMatchObject([{ path: format === 'messages' ? paths.chat : paths.messages, model: 'first' }]);
  });

  it('仅同协议时拒绝不支持或未知的通道，指定已确认支持的通道可用', async () => {
    withConfig({ protocolRoutingMode: 'strict' });
    for (const scenario of ['unknown', 'mixed'] as const) {
      const { model, key, channelIds } = await setup(format, scenario);
      const send = (id: number) => harness.send(format, model, key.key, false, { headers: forcedHeaders(id) });
      const rejected = await send(channelIds[0]);
      expect(rejected.status, await rejected.clone().text()).toBe(503);
      expect(await rejected.json()).toEqual({ error: { type: 'server_error', message: strictChannelError(channelIds[0], format) } });
      expect(upstream.requests).toHaveLength(0);
      if (scenario === 'mixed') {
        const accepted = await send(channelIds[1]);
        expect(accepted.status, await accepted.text()).toBe(200);
        expect(upstream.requests).toMatchObject([{ path: paths[format], model: 'native' }]);
      }
    }
  });
});

it.each([
  [true, false], [false, false], [true, true], [false, true],
])('严格模式约束 WebSocket 和内部 HTTP 转发 generate=%s 指定通道=%s', async (generate, forced) => {
  withConfig({ protocolRoutingMode: 'strict' });
  const { model, key, channelIds } = await setup('responses', forced ? 'mixed' : 'converted');
  const socket = new WebSocket(harness.address.replace(/^http/, 'ws') + '/v1/responses', {
    headers: { authorization: 'Bearer ' + key.key, ...(forced ? forcedHeaders(channelIds[0]) : {}) },
  });
  try {
    await once(socket, 'open');
    const received = once(socket, 'message');
    socket.send(JSON.stringify({ type: 'response.create', model, generate, input: [{ role: 'user', content: 'ping' }] }));
    const [message] = await received;
    expect(JSON.parse(message.toString())).toMatchObject({
      type: 'error', status: 503,
      error: { message: forced ? strictChannelError(channelIds[0], 'responses')
        : 'No available channels with confirmed support for the responses protocol' },
    });
    expect(upstream.requests).toEqual([]);
    const { db, schema } = await import('../../db/index.js');
    const [log] = await db.select().from(schema.proxyLogs).where(eq(schema.proxyLogs.downstreamApiKeyId, key.id)).all();
    assert(typeof log.errorMessage === 'string');
    expect(parseProxyLogMetadata(log.errorMessage).protocol).toMatchObject({
      downstreamTransport: 'websocket', downstreamProtocol: 'responses', dispatchCount: 0,
    });
  } finally {
    socket.close();
  }
});

it.each([
  ['messages', '/v1/messages/count_tokens'], ['gemini', '/v1beta/models/MODEL:countTokens'],
  ['responses', '/v1/responses/compact'],
] as const)('严格模式下 %s 的附属动作沿用所属协议', async (format, path) => {
  withConfig({ protocolRoutingMode: 'strict' });
  for (const forced of [false, true]) {
    const { model, key, channelIds } = await setup(format, forced ? 'mixed' : 'unknown');
    const response = await fetch(harness.address + path.replace('MODEL', model), {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer ' + key.key, ...(forced ? forcedHeaders(channelIds[0]) : {}) },
      body: JSON.stringify({ model, input: 'ping', messages: [{ role: 'user', content: 'ping' }], contents: [] }),
    });
    expect(response.status, await response.clone().text()).toBe(503);
    expect((await response.json()).error.message).toBe(forced ? strictChannelError(channelIds[0], format)
      : `No available channels with confirmed support for the ${format} protocol`);
    expect(upstream.requests).toEqual([]);
  }
});

describe('Gemini 混合列表', () => {
  async function mixedList(options: { shared?: boolean; denied?: boolean; spare?: boolean; failFirst?: boolean } = {}) {
    const { db, schema } = await import('../../db/index.js');
    const { insertAndGetById } = await import('../../db/insertHelpers.js');
    const firstModel = options.shared ? 'shared-model' : 'gpt-first';
    const nativeModel = options.shared ? firstModel : 'future-model';
    const item = {
      name: 'models/' + nativeModel, displayName: 'Native model',
      supportedGenerationMethods: ['generateContent', 'countTokens'], inputTokenLimit: 8192,
    };
    const seen: string[] = [];
    const app = Fastify({ forceCloseConnections: true });
    app.get<{ Params: { site: string } }>('/:site/v1beta/models', async ({ params }, reply) => {
      seen.push(params.site);
      if (options.failFirst && params.site === 'native') {
        return reply.code(503).send({ error: { message: 'unavailable' } });
      }
      return { models: [item] };
    });
    const url = await app.listen({ host: '127.0.0.1', port: 0 });
    onTestFinished(() => app.close());
    const channels: ChannelSpec[] = [
      { url: url + '/compat', sourceModel: firstModel },
      { url: url + '/native', platform: 'gemini', sourceModel: nativeModel },
    ];
    if (options.spare) channels.push({ url: url + '/spare', platform: 'gemini', sourceModel: nativeModel });
    const { key, channelIds } = await harness.fixture('openai', channels, firstModel);
    await db.update(schema.tokenRoutes).set({ routingStrategy: 'round_robin' }).run();
    if (!options.shared) {
      const route = await insertAndGetById({
        table: schema.tokenRoutes,
        values: { modelPattern: nativeModel, routingStrategy: 'round_robin' }, insertErrorMessage: '无法创建原生路由',
      });
      await db.update(schema.routeChannels).set({ routeId: route.id })
        .where(eq(schema.routeChannels.id, channelIds[1])).run();
      if (!options.denied) {
        await db.update(schema.downstreamApiKeys).set({ supportedModels: JSON.stringify([firstModel, nativeModel]) })
          .where(eq(schema.downstreamApiKeys.id, key.id)).run();
      }
    }
    const list = (query = '', headers = {}) => fetch(harness.address + '/v1beta/models' + query, {
      headers: { 'x-goog-api-key': key.key, ...headers },
    });
    const selectedIds = async () => (await db.select().from(schema.routeChannels).all())
      .filter((row) => row.lastSelectedAt).map((row) => row.id);
    return { list, seen, item, channelIds, selectedIds };
  }

  it.each([false, true])('GPT 在前时优先取得原生字段，只推进实际使用的通道，共用路由=%s', async (shared) => {
    const { list, seen, item, channelIds, selectedIds } = await mixedList({ shared });
    const response = await list();
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ models: [item] });
    expect(seen).toEqual(['native']);
    expect(await selectedIds()).toEqual([channelIds[1]]);
  });

  it('原生通道失败后才回退到兼容站点的本地目录', async () => {
    const { list, seen } = await mixedList({ failFirst: true });
    const response = await list();
    expect(seen).toEqual(['native']);
    expect(response.status).toBe(200);
    expect((await response.json()).models).toContainEqual({ name: 'models/gpt-first', displayName: 'gpt-first' });
  });

  it('同一路由内还有原生通道时，先重试原生列表', async () => {
    const { list, seen, item } = await mixedList({ shared: true, spare: true, failFirst: true });
    const response = await list();
    expect(seen).toEqual(['native', 'spare']);
    expect(await response.json()).toEqual({ models: [item] });
  });

  it('尝试上限耗尽后保留原生错误', async () => {
    withConfig({ proxyMaxChannelAttempts: 1 });
    const { list, seen } = await mixedList({ failFirst: true });
    const response = await list();
    expect(response.status).toBe(503);
    expect(seen).toEqual(['native']);
  });

  it('下游密钥无权使用原生路由时不访问该站点', async () => {
    const { list, seen, channelIds, selectedIds } = await mixedList({ denied: true });
    const response = await list();
    expect(await response.json()).toEqual({ models: [{ name: 'models/gpt-first', displayName: 'gpt-first' }] });
    expect(seen).toEqual([]);
    expect(await selectedIds()).toEqual([channelIds[0]]);
  });

  it('指定兼容通道及后续页都留在本地目录', async () => {
    const { list, seen, channelIds } = await mixedList();
    const first = await (await list('?pageSize=1', {
      'x-metapi-tester-request': '1', 'x-metapi-tester-forced-channel-id': String(channelIds[0]),
    })).json();
    expect(first.nextPageToken).toEqual(expect.any(String));
    const second = await (await list('?pageSize=1&pageToken=' + first.nextPageToken)).json();
    expect(second).toEqual({ models: [{ name: 'models/gpt-first', displayName: 'gpt-first' }] });
    expect(seen).toEqual([]);
  });

  it.each(['default', 'prefer', 'strict'] as const)('%s 列表只用指定通道，失败也不换到同路由的其他通道', async (mode) => {
    withConfig({ protocolRoutingMode: mode });
    const { list, seen, item, channelIds, selectedIds } = await mixedList({ shared: true, spare: true, failFirst: true });
    const compat = await list('', forcedHeaders(channelIds[0]));
    if (mode === 'strict') {
      expect(compat.status).toBe(503);
      expect((await compat.json()).error.message).toBe(strictChannelError(channelIds[0], 'gemini'));
      expect(await selectedIds()).toEqual([]);
    } else {
      expect(compat.status).toBe(200);
      expect(await compat.json()).toEqual({ models: [{ name: 'models/shared-model', displayName: 'shared-model' }] });
      expect(await selectedIds()).toEqual([channelIds[0]]);
    }
    expect(seen).toEqual([]);
    const failed = await list('', forcedHeaders(channelIds[1]));
    expect(failed.status).toBe(503);
    expect(seen).toEqual(['native']);
    const accepted = await list('', forcedHeaders(channelIds[2]));
    expect(await accepted.json()).toEqual({ models: [item] });
    expect(seen).toEqual(['native', 'spare']);
  });
});

it('Gemini 列表可用新模型发起，空页保留游标，翻页固定来源并复核通道', async () => {
  const seen: Array<{ source: number; size: string; token?: string; onlyUpstreamAuth: boolean }> = [];
  const servers = [0, 1].map((source) => {
    const app = Fastify({ forceCloseConnections: true });
    app.get<{ Querystring: Record<string, string> }>('/v1beta/models', async ({ query, headers }) => {
      seen.push({
        source, size: query.pageSize, token: query.pageToken,
        onlyUpstreamAuth: !('key' in query) && !headers.cookie && headers['x-goog-api-key'] === 'fake'
          && headers['x-api-key'] === 'gateway' && !headers.authorization,
      });
      return query.pageToken
        ? { models: [{ name: 'models/gemini-future' }, { name: 'models/other' }], nextPageToken: 'page-3' }
        : { models: [{ name: 'models/other' }], nextPageToken: 'page +/2' };
    });
    return app;
  });
  try {
    const urls = await Promise.all(servers.map((app) => app.listen({ host: '127.0.0.1', port: 0 })));
    const { db, schema } = await import('../../db/index.js');
    const { key, channelIds } = await harness.fixture('gemini',
      urls.map((url) => ({ url, sourceModel: 'gemini-future' })), 'gemini-future');
    await db.update(schema.sites).set({ customHeaders: '{"x-api-key":"gateway"}' }).run();
    const list = (token?: string, apiKey = key.key) => fetch(harness.address + '/v1beta/models?pageSize=2' +
      (token ? '&pageToken=' + encodeURIComponent(token) : ''), {
      headers: { 'x-goog-api-key': apiKey, cookie: 'private=synthetic' },
    });
    const first = await list();
    expect(first.status, await first.clone().text()).toBe(200);
    const page = await first.json();
    expect(page).toMatchObject({ models: [], nextPageToken: expect.any(String) });
    expect(page.nextPageToken).not.toBe('page +/2');
    await db.insert(schema.downstreamApiKeys).values({
      name: 'other', key: 'second-key', supportedModels: '["gemini-future"]',
    }).run();
    expect((await list(page.nextPageToken, 'second-key')).status).toBe(400);
    await db.update(schema.routeChannels).set({ priority: 5 }).where(eq(schema.routeChannels.id, channelIds[0])).run();
    const { invalidateTokenRouterCache } = await import('../../services/tokenRouter.js');
    invalidateTokenRouterCache();
    const second = await (await list(page.nextPageToken)).json();
    expect(second).toMatchObject({ models: [{ name: 'models/gemini-future' }], nextPageToken: expect.any(String) });
    await db.update(schema.routeChannels).set({ enabled: false }).where(eq(schema.routeChannels.id, channelIds[0])).run();
    invalidateTokenRouterCache();
    expect((await list(second.nextPageToken)).status).toBe(503);
    expect((await list('unknown-token')).status).toBe(400);
    expect(seen).toEqual([
      { source: 0, size: '2', onlyUpstreamAuth: true },
      { source: 0, size: '2', token: 'page +/2', onlyUpstreamAuth: true },
    ]);
  } finally {
    await Promise.all(servers.map((app) => app.close()));
  }
});

it('同一站点有多个 API 地址时，下一页仍发往签发游标的地址，地址停用后终止', async () => {
  const seen: number[] = [];
  const servers = [0, 1].map((index) => {
    const app = Fastify({ forceCloseConnections: true });
    app.get('/v1beta/models', async () => {
      seen.push(index);
      return { models: [{ name: 'models/only-new' }], nextPageToken: 'another-page' };
    });
    return app;
  });
  try {
    const urls = await Promise.all(servers.map((app) => app.listen({ host: '127.0.0.1', port: 0 })));
    const { db, schema } = await import('../../db/index.js');
    const { key } = await harness.fixture('gemini', [{ url: upstream.url, sourceModel: 'only-new' }], 'only-new');
    const [site] = await db.select().from(schema.sites).all();
    await db.insert(schema.siteApiEndpoints).values(urls.map((url) => ({ siteId: site.id, url, enabled: true }))).run();
    const list = (token = '') => fetch(harness.address + '/v1beta/models' + (token ? '?pageToken=' + token : ''), {
      headers: { 'x-goog-api-key': key.key },
    });
    const first = await (await list()).json();
    const second = await (await list(first.nextPageToken)).json();
    expect(second.models).toEqual(first.models);
    await db.update(schema.siteApiEndpoints).set({ enabled: false }).where(eq(schema.siteApiEndpoints.url, urls[0])).run();
    expect((await list(second.nextPageToken)).status).toBe(503);
    expect(seen).toEqual([0, 0]);
  } finally {
    await Promise.all(servers.map((app) => app.close()));
  }
});

it('兼容站以可用路由合成列表并分页，不要求发现记录', async () => {
  const { db, schema } = await import('../../db/index.js');
  const { key } = await harness.fixture('new-api', [{ url: upstream.url, sourceModel: 'new-one' }], 'new-one');
  const [account] = await db.select().from(schema.accounts).all();
  await db.insert(schema.tokenRoutes).values({ id: 500, modelPattern: 'new-two' }).run();
  await db.insert(schema.routeChannels).values({ accountId: account.id, routeId: 500 }).run();
  await db.update(schema.downstreamApiKeys).set({ supportedModels: '["new-*"]' }).where(eq(schema.downstreamApiKeys.id, key.id)).run();
  const list = (token = '') => fetch(harness.address + '/gemini/v1/models?pageSize=1' + (token ? '&pageToken=' + token : ''), {
    headers: { 'x-goog-api-key': key.key },
  });
  const first = await (await list()).json();
  expect(first).toMatchObject({ models: [{ name: 'models/new-one' }], nextPageToken: expect.any(String) });
  const second = await (await list(first.nextPageToken)).json();
  expect(second).toEqual({ models: [{ name: 'models/new-two', displayName: 'new-two' }] });
});

it('账户登录通道使用本地公开模型列表，不调用账户内部发现接口', async () => {
  const { db, schema } = await import('../../db/index.js');
  const app = Fastify({ forceCloseConnections: true });
  const requests: string[] = [];
  app.all('/*', async (request) => {
    requests.push(request.method);
    return { models: { internal: { quotaInfo: {} } } };
  });
  try {
    const url = await app.listen({ host: '127.0.0.1', port: 0 });
    const { key } = await harness.fixture('antigravity', [{ url, sourceModel: 'new-model' }], 'new-model');
    await db.update(schema.accounts).set({
      oauthProvider: 'antigravity',
      extraConfig: JSON.stringify({ credentialMode: 'session', oauth: { provider: 'antigravity' } }),
    }).run();
    const response = await fetch(harness.address + '/v1beta/models', { headers: { 'x-goog-api-key': key.key } });
    expect(requests).toEqual([]);
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ models: [{ name: 'models/new-model', displayName: 'new-model' }] });
  } finally { await app.close(); }
});

it('严格模式按缓存目录向支持 Gemini 的兼容站发送原生请求', async () => {
  withConfig({ protocolRoutingMode: 'strict' });
  const { model, key } = await setup('gemini', 'unknown');
  const pricing = await import('../../services/modelPricingService.js');
  const cached = vi.spyOn(pricing, 'getCachedModelEndpointTypes').mockReturnValue(['gemini']);
  try {
    const response = await harness.send('gemini', model, key.key);
    expect(response.status, await response.text()).toBe(200);
    expect(upstream.requests).toMatchObject([{ path: '/v1beta/models/first:generateContent', model: 'first' }]);
  } finally { cached.mockRestore(); }
});

it.each([
  ['default', false, ['/v1/messages']],
  ['prefer', false, ['/v1/chat/completions', '/v1/messages']],
  ['prefer', true, ['/v1/chat/completions']],
  ['strict', false, ['/v1/chat/completions']],
  ['strict', true, ['/v1/chat/completions']],
] as const)('%s 在历史偏好和端点回退下遵守首端点与禁回退开关 %s', async (mode, disabled, expected) => {
  await saveMode(mode);
  withConfig({ disableCrossProtocolFallback: disabled, proxyMaxChannelAttempts: 1 });
  const app = Fastify({ forceCloseConnections: true });
  const requests: string[] = [];
  app.post('/*', async (request, reply) => {
    requests.push(request.url);
    if (request.url !== '/v1/messages') return reply.code(404).send({ error: { message: '404 page not found' } });
    return { type: 'message', role: 'assistant', content: [{ type: 'text', text: 'ok' }], stop_reason: 'end_turn' };
  });
  try {
    const url = await app.listen({ host: '127.0.0.1', port: 0 });
    const sourceModel = 'actual';
    const { model, key } = await harness.fixture('new-api', [{ url, sourceModel }]);
    const { db, schema } = await import('../../db/index.js');
    const { recordUpstreamEndpointSuccess } = await import('../../services/upstreamEndpointRuntimeMemory.js');
    const [account] = await db.select().from(schema.accounts).all();
    for (const endpoint of ['chat', 'messages'] as const) {
      recordUpstreamEndpointSuccess({
        siteId: account.siteId, accountId: account.id, identityRevision: account.identityRevision,
        modelName: sourceModel, requestedModelHint: model, downstreamFormat: 'openai', endpoint,
      });
    }
    const response = await harness.send('chat', model, key.key);
    await response.text();
    expect(requests).toEqual(expected);
    expect(response.status).toBe(expected.at(-1) === '/v1/messages' ? 200 : 404);
  } finally { await app.close(); }
});

it('严格模式刷新 OAuth 后仍向同一个 Messages 端点发送，日志记录两次', async () => {
  withConfig({ protocolRoutingMode: 'strict' });
  const app = Fastify({ forceCloseConnections: true });
  const requests: string[] = [];
  app.post('/*', async (request, reply) => {
    requests.push(request.url);
    if (request.headers.authorization !== 'Bearer refreshed') return reply.code(401).send({ error: { message: 'expired' } });
    return {
      type: 'message', role: 'assistant', content: [{ type: 'text', text: 'ok' }],
      stop_reason: 'end_turn', usage: { input_tokens: 1, output_tokens: 1 },
    };
  });
  const oauth = await import('../../services/oauth/refreshSingleflight.js');
  const refresh = vi.spyOn(oauth, 'refreshOauthAccessTokenSingleflight');
  try {
    const url = await app.listen({ host: '127.0.0.1', port: 0 });
    const { model, key, logs } = await harness.fixture('claude', [{ url, sourceModel: 'actual', preserveOriginalContent: true }]);
    const { db, schema } = await import('../../db/index.js');
    const extraConfig = JSON.stringify({ credentialMode: 'session', oauth: { provider: 'claude', accountId: 'test' } });
    await db.update(schema.accounts).set({ extraConfig, oauthProvider: 'claude' }).run();
    const [account] = await db.select().from(schema.accounts).all();
    refresh.mockResolvedValue({
      accountId: account.id, identityRevision: account.identityRevision, accessToken: 'refreshed', accountKey: undefined, extraConfig,
    });
    const response = await harness.send('messages', model, key.key);
    expect(response.status, await response.text()).toBe(200);
    expect(requests.map((path) => path.split('?')[0])).toEqual(['/v1/messages', '/v1/messages']);
    expect(refresh).toHaveBeenCalledTimes(1);
    const [entry] = await logs();
    assert(typeof entry.errorMessage === 'string');
    expect(parseProxyLogMetadata(entry.errorMessage).protocol).toMatchObject({
      upstreamProtocol: 'messages', dispatchCount: 2, retryReasons: ['oauth_refresh'],
      dispatches: [{ requestBody: 'credentials' }, { retryReason: 'oauth_refresh', requestBody: 'credentials' }],
    });
  } finally {
    refresh.mockRestore();
    await app.close();
  }
});

it.each(['embeddings', 'images/generations', 'search', 'videos', 'completions'])('%s 不读取对话协议策略', async (path) => {
  const readMode = vi.spyOn(protocolSupport, 'readProtocolRoutingMode').mockReturnValue('strict');
  onTestFinished(() => readMode.mockRestore());
  withConfig({ proxyMaxChannelAttempts: 1 });
  const app = Fastify({ forceCloseConnections: true });
  const requests: string[] = [];
  app.post('/*', async (request, reply) => {
    requests.push(request.url);
    return reply.code(400).send({ error: { message: 'invalid input' } });
  });
  try {
    const url = await app.listen({ host: '127.0.0.1', port: 0 });
    const { model, key } = await harness.fixture('new-api', [{ url, sourceModel: 'actual' }]);
    const response = await fetch(harness.address + '/v1/' + path, {
      method: 'POST', headers: { authorization: 'Bearer ' + key.key, 'content-type': 'application/json' },
      body: JSON.stringify({ model, input: 'test', query: 'test', prompt: 'test' }),
    });
    await response.text();
    expect(requests).toEqual(['/v1/' + path]);
    expect(readMode).not.toHaveBeenCalled();
  } finally { await app.close(); }
});

it('Gemini CLI 的生成和计数都按 Gemini 选路', async () => {
  withConfig({ protocolRoutingMode: 'strict' });
  const { model, key } = await setup('gemini', 'converted');
  for (const action of ['generateContent', 'countTokens']) {
    const response = await fetch(harness.address + '/v1internal:' + action, {
      method: 'POST', headers: { 'content-type': 'application/json', authorization: 'Bearer ' + key.key },
      body: JSON.stringify({ model, request: { contents: [{ role: 'user', parts: [{ text: 'ping' }] }] } }),
    });
    expect(response.status).toBe(503);
    expect((await response.json()).error.message).toContain('gemini');
  }
  expect(upstream.requests).toEqual([]);
});

it('严格模式不把含工具历史的 Chat 改发到 Gemini 原生入口', async () => {
  withConfig({ protocolRoutingMode: 'strict' });
  const { model, key } = await setup('chat', 'mixed');
  const response = await harness.send('chat', model, key.key, false, {
    body: {
      messages: [
        { role: 'user', content: 'ping' },
        { role: 'assistant', content: null, tool_calls: [{ id: 'call', type: 'function', function: { name: 'test', arguments: '{}' } }] },
        { role: 'tool', tool_call_id: 'call', content: 'ok' },
      ],
    },
  });
  expect(response.status, await response.text()).toBe(503);
  expect(upstream.requests).toEqual([]);
});

it('严格模式无候选不触发模型发现或价格请求，已有粘性绑定保留', async () => {
  withConfig({ protocolRoutingMode: 'strict' });
  withConfig({ proxyStickySessionEnabled: true });
  const { proxyChannelCoordinator } = await import('../../services/proxyChannelCoordinator.js');
  const app = Fastify({ forceCloseConnections: true });
  const requests: string[] = [];
  app.all('/*', async (request) => { requests.push(request.url); return {}; });
  try {
    const url = await app.listen({ host: '127.0.0.1', port: 0 });
    const { model, key, channelIds } = await harness.fixture('new-api', [{ url, sourceModel: 'actual' }]);
    const stickyKey = proxyChannelCoordinator.buildStickySessionKey({
      downstreamApiKeyId: key.id, clientKind: 'codex', sessionId: 'preserve',
      requestedModel: model, downstreamPath: '/v1/chat/completions',
    });
    proxyChannelCoordinator.bindStickyChannel(stickyKey, channelIds[0]);
    const response = await harness.send('chat', model, key.key, false, { headers: { 'session-id': 'preserve' } });
    expect(response.status).toBe(503);
    expect(requests).toEqual([]);
    expect(proxyChannelCoordinator.getStickyChannelId(stickyKey)).toBe(channelIds[0]);
  } finally { await app.close(); }
});

it.each(['allowed-model', 'allowed-*'])('密钥只允许 %s 时，列表能通过配置了别名的路由选择来源', async (pattern) => {
  const { db, schema } = await import('../../db/index.js');
  const app = Fastify({ forceCloseConnections: true });
  app.get('/v1beta/models', async () => ({ models: [{ name: 'models/allowed-model' }] }));
  try {
    const url = await app.listen({ host: '127.0.0.1', port: 0 });
    const { key } = await harness.fixture('gemini', [{ url, sourceModel: 'allowed-model' }], 'allowed-model');
    await db.update(schema.tokenRoutes).set({ displayName: 'group' }).run();
    await db.update(schema.downstreamApiKeys).set({ supportedModels: JSON.stringify([pattern]) })
      .where(eq(schema.downstreamApiKeys.id, key.id)).run();
    const response = await fetch(harness.address + '/v1beta/models', { headers: { 'x-goog-api-key': key.key } });
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ models: [{ name: 'models/allowed-model' }] });
  } finally { await app.close(); }
});

it('优先模式使用支持协议的粘性通道，未知绑定让位于已确认的通道', async () => {
  withConfig({ protocolRoutingMode: 'prefer' });
  withConfig({ proxyStickySessionEnabled: true });
  const { model, key, channelIds } = await harness.fixture('gemini', [
    { url: upstream.url, sourceModel: 'primary' },
    { url: upstream.url + '/', sourceModel: 'sticky' },
    { url: upstream.url, sourceModel: 'unknown', platform: 'new-api' },
  ]);
  const { proxyChannelCoordinator } = await import('../../services/proxyChannelCoordinator.js');
  const stickyKey = proxyChannelCoordinator.buildStickySessionKey({
    downstreamApiKeyId: key.id, clientKind: 'codex', sessionId: 'prefer',
    requestedModel: model, downstreamPath: '/v1/chat/completions',
  });
  for (const index of [1, 2]) {
    proxyChannelCoordinator.bindStickyChannel(stickyKey, channelIds[index]);
    const response = await harness.send('chat', model, key.key, false, { headers: { 'session-id': 'prefer' } });
    expect(response.status, await response.text()).toBe(200);
  }
  expect(upstream.requests.map((r) => r.model)).toEqual(['sticky', 'primary']);
  expect(proxyChannelCoordinator.getStickyChannelId(stickyKey)).toBe(channelIds[0]);
});

it.each(['chat', 'messages'] as const)('WebSocket 只有 %s 端点时先要求补发，随后可以用本地历史重建', async (endpoint) => {
  withConfig({ proxyStickySessionEnabled: true });
  const { db, schema } = await import('../../db/index.js');
  const { proxyChannelCoordinator } = await import('../../services/proxyChannelCoordinator.js');
  const { model, key, channelIds, logs } = await harness.fixture(endpoint === 'chat' ? 'gemini' : 'claude', [
    { sourceModel: 'first', url: upstream.url },
  ]);
  const clear = vi.spyOn(proxyChannelCoordinator, 'clearStickyChannel');
  const bind = vi.spyOn(proxyChannelCoordinator, 'bindStickyChannel');
  onTestFinished(() => { clear.mockRestore(); bind.mockRestore(); });
  const socket = new WebSocket(harness.address.replace(/^http/, 'ws') + '/v1/responses', {
    headers: { authorization: 'Bearer ' + key.key, 'session-id': 'continue' },
  });
  const events: Array<{ type: string; response?: { id: string } }> = [];
  socket.on('message', (data: Buffer) => events.push(JSON.parse(data.toString())));
  const send = async (text: string, id?: string) => {
    events.length = 0;
    socket.send(JSON.stringify({
      type: 'response.create', model, previous_response_id: id, input: [{ role: 'user', content: text }],
    }));
    await vi.waitFor(() => expect(['response.completed', 'error', 'response.failed']).toContain(events.at(-1)?.type));
    return events.at(-1);
  };
  try {
    await once(socket, 'open');
    expect(await send('discard', 'resp_external')).toMatchObject({
      type: 'error', status: 400, error: { code: 'previous_response_not_found' },
    });
    expect(upstream.requests).toEqual([]);
    expect(clear).not.toHaveBeenCalled();
    expect(bind).not.toHaveBeenCalled();
    const entries = await logs();
    expect(entries).toMatchObject([{ channelId: channelIds[0], status: 'failed', httpStatus: 400 }]);
    expect(parseProxyLogMetadata(entries[0].errorMessage!).protocol).toMatchObject({ dispatchCount: 0 });
    expect(await db.select().from(schema.routeChannels).get()).toMatchObject({ failCount: 0, cooldownUntil: null });
    const replay = await send('full conversation');
    expect(replay?.type).toBe('response.completed');
    expect(replay?.response?.id).toBeTruthy();
    expect((await send('next', replay?.response?.id))?.type).toBe('response.completed');
    expect(upstream.requests.map((r) => r.path)).toEqual([paths[endpoint], paths[endpoint]]);
    expect(bodies[1]).toContain('full conversation');
    expect(bodies[1]).not.toMatch(/previous_response_id|discard/);
  } finally { socket.close(); }
});

it.each(['chat', 'messages'] as const)('WebSocket 显式续接跳过排在 Responses 之前的 %s 端点', async (first) => {
  const { model, key } = await setup('responses', 'unknown');
  const endpoints = vi.spyOn(await import('../../services/upstreamEndpointDerivation.js'), 'resolveUpstreamEndpointCandidates')
    .mockResolvedValue([first, 'responses']);
  onTestFinished(() => endpoints.mockRestore());
  const socket = new WebSocket(harness.address.replace(/^http/, 'ws') + '/v1/responses', {
    headers: { authorization: 'Bearer ' + key.key },
  });
  try {
    await once(socket, 'open');
    const events: string[] = [];
    socket.on('message', (data: Buffer) => events.push(JSON.parse(data.toString()).type));
    socket.send(JSON.stringify({
      type: 'response.create', model, previous_response_id: 'resp_external', input: [{ role: 'user', content: 'delta' }],
    }));
    await vi.waitFor(() => expect(events.at(-1)).toBe('response.completed'));
    expect(upstream.requests).toMatchObject([{ path: '/v1/responses' }]);
    expect(JSON.parse(bodies[0]).previous_response_id).toBe('resp_external');
  } finally { socket.close(); }
});

it('WebSocket 转内部 HTTP 使用同一轮策略快照', async () => {
  const readMode = vi.spyOn(protocolSupport, 'readProtocolRoutingMode').mockReturnValueOnce('default').mockReturnValue('strict');
  onTestFinished(() => readMode.mockRestore());
  const { model, key } = await setup('responses', 'converted');
  const socket = new WebSocket(harness.address.replace(/^http/, 'ws') + '/v1/responses', {
    headers: { authorization: 'Bearer ' + key.key },
  });
  try {
    const events: string[] = [];
    socket.on('message', (data: Buffer) => events.push(JSON.parse(data.toString()).type));
    await once(socket, 'open');
    socket.send(JSON.stringify({ type: 'response.create', model, input: [{ role: 'user', content: 'ping' }] }));
    await vi.waitFor(() => expect(['response.completed', 'error', 'response.failed']).toContain(events.at(-1)));
    expect(events.at(-1)).toBe('response.completed');
    expect(readMode).toHaveBeenCalledTimes(1);
    expect(upstream.requests).toMatchObject([{ path: '/v1/messages' }]);
  } finally { socket.close(); }
});
