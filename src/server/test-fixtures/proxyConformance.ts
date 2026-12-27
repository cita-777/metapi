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

  return { fixture, send, expectBilledOnce, get address() { return address; } };
}
