import Fastify, { type FastifyInstance } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { config } from '../../config.js';
import { defaultRedactionSettings, forget } from '../../shared/redaction/index.js';
import { resetUpstreamEndpointRuntimeState } from '../../services/upstreamEndpointRuntimeMemory.js';

const fetchMock = vi.fn();
const selectChannelMock = vi.fn();
const selectNextChannelMock = vi.fn();
const recordSuccessMock = vi.fn();
const recordFailureMock = vi.fn();
const refreshModelsAndRebuildRoutesMock = vi.fn();
const reportProxyAllFailedMock = vi.fn();
const reportTokenExpiredMock = vi.fn();
const resetTokenExpiredSightingsMock = vi.fn();
const estimateProxyCostMock = vi.fn(async (_arg?: any) => 0);
const buildProxyBillingDetailsMock = vi.fn(async (_arg?: any) => null);
const fetchModelPricingCatalogMock = vi.fn(async (_arg?: any): Promise<any> => null);
const resolveProxyUsageWithSelfLogFallbackMock = vi.fn(async ({ usage }: any) => ({
  ...usage,
  estimatedCostFromQuota: 0,
  recoveredFromSelfLog: false,
}));
const insertProxyLogMock = vi.fn();

vi.mock('undici', async () => {
  const actual = await vi.importActual<typeof import('undici')>('undici');
  return {
    ...actual,
    fetch: (...args: unknown[]) => fetchMock(...args),
  };
});

vi.mock('../../services/tokenRouter.js', () => ({
  tokenRouter: {
    selectChannel: (...args: unknown[]) => selectChannelMock(...args),
    selectNextChannel: (...args: unknown[]) => selectNextChannelMock(...args),
    selectPreferredChannel: (...args: unknown[]) => selectChannelMock(...args),
    listChannelIdsForSite: async () => [],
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
  resetTokenExpiredSightings: (...args: unknown[]) => resetTokenExpiredSightingsMock(...args),
}));

vi.mock('../../services/alertRules.js', () => ({
  isTokenExpiredError: () => false,
}));

vi.mock('../../services/modelPricingService.js', () => ({
  estimateProxyCost: (arg: any) => estimateProxyCostMock(arg),
  buildProxyBillingDetails: (arg: any) => buildProxyBillingDetailsMock(arg),
  fetchModelPricingCatalog: (arg: any) => fetchModelPricingCatalogMock(arg),
}));

vi.mock('../../services/proxyRetryPolicy.js', () => ({
  resolveFailoverBackoffMs: () => 0,
  sleepMs: async () => undefined,
  shouldGraceRetryInPlaceOnce: () => false,
  shouldInPlaceRetryEmptyContentOnce: () => false,
  canRetryInPlaceForRecoveringFailure: () => false,
  isRecoveringTransientFailure: () => false,
  shouldRetryProxyRequest: () => false,
  shouldAbortSameSiteEndpointFallback: () => false,
  RETRYABLE_TIMEOUT_PATTERNS: [/(request timed out|connection timed out|read timeout|\btimed out\b)/i],
}));

vi.mock('../../services/proxyUsageFallbackService.js', () => ({
  resolveProxyUsageWithSelfLogFallback: (arg: any) => resolveProxyUsageWithSelfLogFallbackMock(arg),
}));

vi.mock('../../services/proxyLogStore.js', () => ({
  insertProxyLog: (...args: unknown[]) => insertProxyLogMock(...args),
}));

type DbModule = typeof import('../../db/index.js');

const KEY = 'sk-proj-abcdEFGH1234ijklMNOP5678qrst';
const PLACEHOLDER = /\{\{API_KEY_[a-z2-7]{8}\}\}/;

function upstreamBody(url: string, content: string): Response {
  const json = (value: unknown) => new Response(JSON.stringify(value), {
    status: 200,
    headers: { 'content-type': 'application/json' },
  });
  if (url.endsWith('/v1/messages')) {
    return json({
      id: 'msg_1', type: 'message', role: 'assistant', model: 'gpt-4o-mini',
      content: [{ type: 'text', text: content }],
      stop_reason: 'end_turn', usage: { input_tokens: 1, output_tokens: 1 },
    });
  }
  if (url.endsWith('/v1/responses')) {
    return json({
      id: 'resp_1', object: 'response', created_at: 1, status: 'completed', model: 'gpt-4o-mini',
      output: [{ type: 'message', id: 'msg_1', role: 'assistant', content: [{ type: 'output_text', text: content }] }],
      usage: { input_tokens: 1, output_tokens: 1, total_tokens: 2 },
    });
  }
  return json({
    id: 'chatcmpl-1', object: 'chat.completion', created: 1, model: 'gpt-4o-mini',
    choices: [{ index: 0, message: { role: 'assistant', content }, finish_reason: 'stop' }],
    usage: { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 },
  });
}

describe('privacy masking at the chat/messages proxy', () => {
  let app: FastifyInstance;
  let db: DbModule['db'];
  let schema: DbModule['schema'];
  let dataDir = '';
  let site: any;

  beforeAll(async () => {
    dataDir = mkdtempSync(join(tmpdir(), 'metapi-chat-redaction-'));
    process.env.DATA_DIR = dataDir;

    await import('../../db/migrate.js');
    const dbModule = await import('../../db/index.js');
    const routesModule = await import('./chat.js');
    db = dbModule.db;
    schema = dbModule.schema;

    app = Fastify();
    await app.register(routesModule.chatProxyRoute);
    await app.register(routesModule.claudeMessagesProxyRoute);
  });

  beforeEach(async () => {
    fetchMock.mockReset();
    selectChannelMock.mockReset();
    selectNextChannelMock.mockReset();
    recordSuccessMock.mockReset();
    recordFailureMock.mockReset();
    refreshModelsAndRebuildRoutesMock.mockReset();
    reportProxyAllFailedMock.mockReset();
    reportTokenExpiredMock.mockReset();
    resetTokenExpiredSightingsMock.mockReset();
    estimateProxyCostMock.mockClear();
    buildProxyBillingDetailsMock.mockClear();
    fetchModelPricingCatalogMock.mockReset();
    resolveProxyUsageWithSelfLogFallbackMock.mockClear();
    insertProxyLogMock.mockReset();
    resetUpstreamEndpointRuntimeState();
    forget();
    config.redaction = defaultRedactionSettings();

    await db.delete(schema.proxyLogs).run();
    await db.delete(schema.routeChannels).run();
    await db.delete(schema.tokenRoutes).run();
    await db.delete(schema.tokenModelAvailability).run();
    await db.delete(schema.modelAvailability).run();
    await db.delete(schema.accountTokens).run();
    await db.delete(schema.accounts).run();
    await db.delete(schema.siteApiEndpoints).run();
    await db.delete(schema.sites).run();

    fetchModelPricingCatalogMock.mockResolvedValue(null);
    (config as any).codexHeaderDefaults = { userAgent: '', betaFeatures: '' };
    (config as any).payloadRules = { default: [], defaultRaw: [], override: [], overrideRaw: [], filter: [] };
    (config as any).disableCrossProtocolFallback = true;
    config.proxyEmptyContentFailEnabled = false;
    config.proxyErrorKeywords = [];

    site = await db.insert(schema.sites).values({
      name: 'redaction-site',
      // unique per test: a reused worker process may still hold a row from a
      // sibling redaction file, and sites are unique on (platform, url)
      url: `https://redaction-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}.example.com`,
      platform: 'openai',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'redaction-user',
      accessToken: '',
      apiToken: 'sk-nihao',
      status: 'active',
      checkinEnabled: false,
      extraConfig: JSON.stringify({ credentialMode: 'apikey' }),
    }).returning().get();

    selectChannelMock.mockReturnValue({
      channel: { id: 11, routeId: 22 },
      site,
      account,
      tokenName: 'default',
      tokenValue: 'sk-nihao',
      actualModel: 'gpt-4o-mini',
    });
    selectNextChannelMock.mockReturnValue(null);
  });

  afterAll(async () => {
    if (app) await app.close();
    config.redaction = defaultRedactionSettings();
    delete process.env.DATA_DIR;
  });

  async function send(url = '/v1/chat/completions'): Promise<{ status: number; body: string }> {
    const messagesBody = { model: 'gpt-4o-mini', messages: [{ role: 'user', content: `my key is ${KEY}` }] };
    const payload = url.startsWith('/v1/messages')
      ? { model: 'gpt-4o-mini', system: '', max_tokens: 16, messages: messagesBody.messages }
      : messagesBody;
    const res = await app.inject({ method: 'POST', url, payload });
    return { status: res.statusCode, body: res.body };
  }

  it('masks and restores on the Anthropic messages face too', async () => {
    config.redaction = { ...defaultRedactionSettings(), enabled: true, redact: true };
    let sentBody = '';
    fetchMock.mockImplementation((url: string) => {
      const call = fetchMock.mock.calls[fetchMock.mock.calls.length - 1];
      sentBody = String((call?.[1] as RequestInit | undefined)?.body ?? '');
      const placeholder = (sentBody.match(PLACEHOLDER) ?? [''])[0] || 'no-placeholder';
      return Promise.resolve(upstreamBody(String(url), `your key is ${placeholder}`));
    });
    const res = await send('/v1/messages');
    expect(res.status).toBe(200);
    expect(sentBody).toContain('{{API_KEY_');
    expect(sentBody).not.toContain(KEY);
    expect(res.body).toContain(KEY);
    expect(res.body).not.toMatch(PLACEHOLDER);
  });

  it('sends placeholders upstream and puts the values back downstream', async () => {
    config.redaction = { ...defaultRedactionSettings(), enabled: true, redact: true };
    let sentBody = '';
    fetchMock.mockImplementation((url: string) => {
      const call = fetchMock.mock.calls[fetchMock.mock.calls.length - 1];
      sentBody = String((call?.[1] as RequestInit | undefined)?.body ?? '');
      const placeholder = (sentBody.match(PLACEHOLDER) ?? [''])[0] || 'no-placeholder';
      return Promise.resolve(upstreamBody(String(url), `your key is ${placeholder}`));
    });

    const res = await send();
    expect(res.status).toBe(200);
    expect(sentBody).not.toContain(KEY);
    expect(sentBody).toMatch(PLACEHOLDER);
    expect(res.body).toContain(KEY);
    expect(res.body).not.toMatch(PLACEHOLDER);
  });

  it('holds the request back with 503 when a kind is set to block', async () => {
    config.redaction = { ...defaultRedactionSettings(), enabled: true, redact: true, redactActions: { API_KEY: 'block' } };
    const res = await send();
    expect(res.status).toBe(503);
    expect(res.body).toContain('privacy_masking_blocked');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('does not mask or restore for a site marked never-mask', async () => {
    await db.update(schema.sites).set({ unredacted: true });
    site.unredacted = true; // the channel selection mock hands back this row
    config.redaction = { ...defaultRedactionSettings(), enabled: true, redact: true };
    let sentBody = '';
    fetchMock.mockImplementation((url: string) => {
      const call = fetchMock.mock.calls[fetchMock.mock.calls.length - 1];
      sentBody = String((call?.[1] as RequestInit | undefined)?.body ?? '');
      return Promise.resolve(upstreamBody(String(url), `your key is ${KEY}`));
    });
    const res = await send();
    expect(res.status).toBe(200);
    expect(sentBody).toContain(KEY);
    expect(sentBody).not.toMatch(PLACEHOLDER);
    expect(res.body).toContain(KEY);
  });

  it('changes nothing while masking is off', async () => {
    fetchMock.mockImplementation((url: string) => {
      const call = fetchMock.mock.calls[fetchMock.mock.calls.length - 1];
      const body = String((call?.[1] as RequestInit | undefined)?.body ?? '');
      expect(body).toContain(KEY);
      return Promise.resolve(upstreamBody(String(url), 'ok'));
    });
    const res = await send();
    expect(res.status).toBe(200);
    expect(res.body).toContain('ok');
  });
});
