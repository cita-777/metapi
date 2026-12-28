import { migrateTestDb } from './tempDb.js';
import { eq } from 'drizzle-orm';
import Fastify from 'fastify';
import { afterAll, beforeAll, expect, vi } from 'vitest';
import { parseProxyLogMessageMeta } from '../services/proxyLogMessage.js';

// 一致性矩阵与录制回放共用：真实代理路由、临时 SQLite、随机回环端口和真实 HTTP。
// tempDb 必须保持为第一个导入，测试文件也要先导入本模块。
export const downstreamFormats = ['chat', 'responses', 'messages', 'gemini'] as const;
export type DownstreamFormat = typeof downstreamFormats[number];
type RequestFormat = DownstreamFormat | 'completions' | 'embeddings' | 'rerank';

export interface ChannelSpec {
  url: string;
  sourceModel: string;
  managementOnly?: boolean;
  platform?: string;
  preserveOriginalContent?: boolean;
}

export interface ExpectedUsage {
  promptTokens: number;
  completionTokens: number;
  totalTokens: number;
}

export function downstreamPath(format: RequestFormat, model: string, stream: boolean) {
  if (format === 'gemini') return `/v1beta/models/${model}:${stream ? 'streamGenerateContent?alt=sse' : 'generateContent'}`;
  return '/v1/' + (format === 'chat' ? 'chat/completions' : format);
}

export function responseText(format: DownstreamFormat, raw: string): string {
  const json = JSON.parse(raw);
  switch (format) {
    case 'chat': return json.choices[0].message.content;
    case 'messages': return json.content[0].text;
    case 'responses': return json.output[0].content[0].text;
    case 'gemini': return json.candidates[0].content.parts[0].text;
  }
}

export function sseData(raw: string) {
  expect(raw.endsWith('\n\n')).toBe(true);
  return raw.split(/\r?\n/).filter((line) => line.startsWith('data:')).map((line) => {
    const payload = line.slice(5).trim();
    return payload === '[DONE]' ? payload : JSON.parse(payload);
  });
}

export function streamedText(format: DownstreamFormat, raw: string): string {
  const events = sseData(raw);
  switch (format) {
    case 'chat':
      expect(events.at(-1)).toBe('[DONE]');
      expect(events.some((e) => e.choices?.[0]?.finish_reason === 'stop')).toBe(true);
      return events.map((e) => e.choices?.[0]?.delta.content).join('');
    case 'responses':
      expect(events.some((e) => e.type === 'response.completed')).toBe(true);
      return events.filter((e) => e.type === 'response.output_text.delta').map((e) => e.delta).join('');
    case 'messages':
      expect(events.some((e) => e.type === 'message_stop')).toBe(true);
      return events.map((e) => e.delta?.text).join('');
    case 'gemini':
      expect(events.at(-1).candidates[0].finishReason).toBe('STOP');
      return events.flatMap((e) => e.candidates[0].content?.parts ?? []).map((p: { text: string }) => p.text).join('');
  }
}

// 携带已配对的调用历史，确保走 Gemini 原生端点。
export function geminiHistory(format: DownstreamFormat) {
  const user = { role: 'user', content: 'ping' };
  const tool = { type: 'tool_use', name: 'read', input: {} };
  const previous = { name: 'read', arguments: '{}' };
  if (format === 'responses') return { input: [user, { type: 'function_call', call_id: 'old', ...previous },
    { type: 'function_call_output', call_id: 'old', output: 'ok' }, user] };
  if (format === 'messages') return { messages: [user, { role: 'assistant', content: [{ ...tool, id: 'old' }] },
    { role: 'user', content: [{ type: 'tool_result', tool_use_id: 'old', content: 'ok' }] }, user] };
  return { messages: [user, { role: 'assistant', content: null, tool_calls: [{ type: 'function', id: 'old', function: previous }] },
    { role: 'tool', tool_call_id: 'old', content: 'ok' }, user] };
}

export function useProxyConformance() {
  const app = Fastify({ forceCloseConnections: true });
  let database: Awaited<ReturnType<typeof migrateTestDb>>;
  let address = '';
  let serial = 0;

  beforeAll(async () => {
    database = await migrateTestDb();
    const { config } = await import('../config.js');
    config.notifyEnabled = false;
    config.proxyMaxChannelAttempts = 2;
    config.proxyRequestTimeoutSec = 4;
    config.proxyFirstByteTimeoutSec = 0;
    await app.register((await import('../routes/proxy/router.js')).proxyRoutes);
    address = await app.listen({ host: '127.0.0.1', port: 0 });
  });
  afterAll(() => app.close());

  /** 每次重建路由：一个下游密钥、一条路由，按顺序为每个上游建站点、账户和通道。 */
  async function fixture(platform: string, channels: ChannelSpec[], requestedModel?: string) {
    const { db, schema } = database;
    const { insertAndGetById } = await import('../db/insertHelpers.js');
    // 走跨方言的插入辅助函数，与服务端代码遵守同一条 drift 规则。
    type Table = 'downstreamApiKeys' | 'tokenRoutes' | 'sites' | 'accounts' | 'routeChannels';
    const insert = <T extends { id: number }>(table: Table, values: Record<string, unknown>) => (
      insertAndGetById<T>({
        table: schema[table], idColumn: schema[table].id, values, insertErrorMessage: `无法创建测试数据：${table}`,
      })
    );
    await db.delete(schema.tokenRoutes).run();
    await db.delete(schema.sites).run();
    const fixtureId = 'matrix-' + ++serial;
    const model = requestedModel ?? fixtureId;
    const key = await insert<{ id: number; key: string }>('downstreamApiKeys', {
      key: 'fixture-' + fixtureId, name: model, supportedModels: JSON.stringify([model]),
    });
    const route = await insert<{ id: number }>('tokenRoutes', { modelPattern: model, displayName: model });
    const channelIds: number[] = [];
    for (const [priority, channel] of channels.entries()) {
      const { url, sourceModel, managementOnly, platform: sitePlatform = platform, preserveOriginalContent } = channel;
      const site = await insert<{ id: number }>('sites', {
        name: model + '-' + priority, url, platform: sitePlatform, preserveOriginalContent,
      });
      const account = await insert<{ id: number }>('accounts', {
        siteId: site.id,
        accessToken: managementOnly ? 'fake-management' : sitePlatform === 'openrouter' ? '' : 'fake',
        apiToken: managementOnly ? null : 'fake',
        extraConfig: JSON.stringify({ credentialMode: managementOnly ? 'session' : 'apikey' }),
      });
      channelIds.push((await insert<{ id: number }>('routeChannels', {
        accountId: account.id, routeId: route.id, sourceModel, priority,
      })).id);
    }
    (await import('../services/siteConfigurationService.js')).invalidateSiteCaches();
    return {
      key,
      model,
      channelIds,
      logs: () => db.select().from(schema.proxyLogs).where(eq(schema.proxyLogs.routeId, route.id))
        .orderBy(schema.proxyLogs.id).all(),
    };
  }

  function send(
    format: RequestFormat, model: string, token: string, stream = false,
    options: {
      signal?: AbortSignal;
      body?: Record<string, unknown>;
      headers?: Record<string, string>;
      encode?: (text: string) => { encoding: string; data: Buffer<ArrayBuffer> };
    } = {},
  ) {
    const headers = new Headers({ 'content-type': 'application/json', ...options.headers });
    if (token) {
      if (format === 'messages') headers.set('x-api-key', token);
      else if (format === 'gemini') headers.set('x-goog-api-key', token);
      else headers.set('authorization', 'Bearer ' + token);
    }
    const body = format === 'gemini' ? { contents: [{ role: 'user', parts: [{ text: 'ping' }] }] }
      : format === 'completions' ? { model, stream, prompt: 'ping' }
      : format === 'embeddings' ? { model, input: 'ping' }
      : format === 'rerank' ? { model, query: 'ping', documents: ['pong'] }
      : format === 'responses' ? { model, stream, input: 'ping' }
      : { model, stream, max_tokens: 32, messages: [{ role: 'user', content: 'ping' }] };
    const json = JSON.stringify({ ...body, ...options.body });
    const encoded = options.encode?.(json);
    if (encoded) headers.set('content-encoding', encoded.encoding);
    return fetch(address + downstreamPath(format, model, stream), {
      method: 'POST', headers, signal: options.signal, body: encoded?.data ?? json,
    });
  }

  /** 等待恰好一条成功日志，并核对用量来源、费用明细和下游密钥累计。 */
  async function expectBilledOnce(
    { key, logs }: Awaited<ReturnType<typeof fixture>>,
    { channelId, stream, usage, cost = 0.000008 }: { channelId: number; stream: boolean; usage: ExpectedUsage; cost?: number },
  ) {
    const { db, schema } = database;
    await vi.waitFor(async () => {
      const attempts = await logs();
      expect(attempts).toMatchObject([{
        downstreamApiKeyId: key.id, channelId, status: 'success', terminationReason: 'completed',
        isStream: stream, ...usage,
      }]);
      const log = attempts[0];
      expect(parseProxyLogMessageMeta(log.errorMessage ?? '').usageSource).toBe('upstream');
      expect(log.estimatedCost).toBeCloseTo(cost, 10);
      expect(JSON.parse(log.billingDetails)).toMatchObject({
        usage, breakdown: { totalCost: log.estimatedCost },
      });
      const saved = await db.select().from(schema.downstreamApiKeys).where(eq(schema.downstreamApiKeys.id, key.id)).get();
      expect(saved).toMatchObject({ usedRequests: 1, usedCost: log.estimatedCost });
    }, { interval: 10 });
  }

  /** 用指定的线上协议帧驱动真实路由。保留备用通道，验证流中断后没有重放。 */
  async function replay(input: {
    downstream: DownstreamFormat;
    platform: string;
    stream: boolean;
    body?: Record<string, unknown>;
    upstream: Record<string, unknown> | unknown[];
    disconnect?: boolean;
    expectedStatus?: number;
    encodeSse?: (frames: unknown[]) => string;
  }) {
    const upstream = Fastify({ forceCloseConnections: true });
    const paths: string[] = [];
    const sourceModel = 'matrix-answer';
    upstream.get('/api/pricing', async () => ({ data: [{ model_name: sourceModel, model_ratio: 1, completion_ratio: 1 }] }));
    upstream.post('/*', async (request, reply) => {
      paths.push(request.url.split('?')[0]);
      if (!Array.isArray(input.upstream)) return input.upstream;
      const text = input.encodeSse?.(input.upstream) ?? input.upstream.map((payload) =>
        'data: ' + (payload === '[DONE]' ? payload : JSON.stringify(payload)) + '\n\n').join('');
      if (!input.disconnect) return reply.type('text/event-stream').send(text);
      // 完整 SSE 事件已发送，但 HTTP 正文还差一个字节就断开。
      reply.hijack();
      reply.raw.writeHead(200, {
        'Content-Type': 'text/event-stream', 'Content-Length': Buffer.byteLength(text) + 1, Connection: 'close',
      });
      reply.raw.end(text);
    });
    const address = await upstream.listen({ host: '127.0.0.1', port: 0 });
    // 原生 Gemini 要求 HTTPS，仅将本次回环地址转到实际监听的 HTTP 端口。
    const url = input.platform === 'gemini' ? address.replace('http:', 'https:') : address;
    try {
      const created = await fixture(input.platform, [{ url, sourceModel }, { url: url + '/backup', sourceModel }]);
      const response = await send(input.downstream, created.model, created.key.key, input.stream, { body: input.body });
      let raw = '';
      if (input.disconnect && input.downstream === 'gemini') {
        // Gemini 已开始写入时通过断连表达读取失败，保留终止前到达的帧供断言。
        const decoder = new TextDecoder();
        const reader = response.body!.getReader();
        await expect((async () => {
          while (true) {
            const chunk = await reader.read();
            if (chunk.done) break;
            raw += decoder.decode(chunk.value, { stream: true });
          }
        })()).rejects.toThrow('terminated');
      } else {
        raw = await response.text();
      }
      expect(response.status, raw).toBe(input.expectedStatus ?? 200);
      const logs = await vi.waitFor(async () => {
        const entries = await created.logs();
        expect(entries).toHaveLength(1);
        const { db, schema } = database;
        const saved = await db.select().from(schema.downstreamApiKeys).where(eq(schema.downstreamApiKeys.id, created.key.id)).get();
        expect(saved).toMatchObject({ usedRequests: 1, usedCost: entries[0].estimatedCost ?? 0 });
        return entries;
      }, { interval: 10 });
      return { raw, paths, log: logs[0] };
    } finally {
      await upstream.close();
    }
  }

  return { fixture, send, replay, expectBilledOnce, get address() { return address; } };
}
