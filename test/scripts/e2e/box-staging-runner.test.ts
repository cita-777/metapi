import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { chatStreamChunks } from '../../fixtures/upstream/mock-upstream.mjs';
import { buildReport, executeCases, loadCases, selectCases } from './box-staging-runner.mjs';

const logResponse = (data: object) => Response.json({ result: { data } });

const catalog = loadCases(new URL('../../fixtures/e2e/cases.json', import.meta.url));

describe('box staging e2e runner', () => {
  it('默认用例都有独立的报告标识和标签，四种协议都覆盖流式请求', () => {
    const ids = catalog.cases.map((item: { id: string }) => item.id);
    expect(new Set(ids).size).toBe(ids.length);
    expect(catalog.cases.every((item: { id: string; tags: string[] }) => item.id && item.tags.length > 0)).toBe(true);
    const proxy = selectCases(catalog.cases, ['proxy']);
    const streams = selectCases(proxy, ['stream']);
    expect(streams.map((item: { id: string }) => item.id)).toEqual(expect.arrayContaining([
      'proxy-stream', 'proxy-responses-stream-billing-log',
      'proxy-messages-stream-billing-log', 'proxy-gemini-stream-billing-log',
    ]));
  });

  it('runs a tagged subset and does not print tokens', async () => {
    const token = 'admin-token-should-not-appear';
    const proxyToken = 'proxy-token-should-not-appear';
    const seen: string[] = [];
    const cases = [
      { id: 'anonymous', path: '/api/sites', tags: ['auth'], expect: { status: 401 } },
      { id: 'authorized', path: '/api/sites', auth: 'admin', tags: ['auth'], expect: { status: 200 } },
      { id: 'unrelated', path: '/', tags: ['smoke'] },
    ];
    const results = await executeCases(selectCases(cases, ['auth']), {
      base: 'http://127.0.0.1', billingWaitMs: 0,
      env: { AUTH_TOKEN: token, PROXY_TOKEN: proxyToken },
      fetchImpl: async (_url: string, init: { headers?: Record<string, string> }) => {
        seen.push(init.headers?.authorization || '');
        const authorized = init.headers?.authorization === `Bearer ${token}`;
        return {
          status: authorized ? 200 : 401,
          text: async () => authorized ? 'ok' : token,
        };
      },
    });
    expect(results.map((result: { id: string; ok: boolean }) => [result.id, result.ok])).toEqual([
      ['anonymous', true],
      ['authorized', true],
    ]);
    expect(JSON.stringify(results)).not.toContain(token);
    expect(seen).toEqual(['', `Bearer ${token}`]);
  });

  it('rejects a non-loopback base before any request', async () => {
    let calls = 0;
    await expect(executeCases(selectCases(catalog.cases, ['auth']), {
      base: 'https://example.com',
      env: { AUTH_TOKEN: 'admin-token-should-not-appear', PROXY_TOKEN: 'proxy-token-should-not-appear' },
      fetchImpl: async () => {
        calls += 1;
        return { status: 200, text: async () => 'ok' };
      },
    })).rejects.toThrow(/loopback --base/);
    expect(calls).toBe(0);
  });

  it('accepts localhost and ::1 bases', async () => {
    for (const base of ['http://localhost:9', 'http://[::1]:9']) {
      const results = await executeCases([{ id: 'ping', auth: 'none', method: 'GET', path: '/', expect: { status: 200 } }], {
        base,
        env: {},
        fetchImpl: async (url: string) => {
          expect(url.startsWith(base)).toBe(true);
          return { status: 200, text: async () => 'ok' };
        },
      });
      expect(results).toMatchObject([{ id: 'ping', ok: true, detail: '' }]);
    }
  });

  it('回放视频样本时由 fetch 生成表单边界，保留 SDK 字段', async () => {
    let sent: Request | undefined;
    const [result] = await executeCases([{ id: 'video', sample: 'videos', model: 'local', expect: { status: 200 } }], {
      base: 'http://127.0.0.1',
      fetchImpl: async (url: string, init: RequestInit) => {
        sent = new Request(url, init);
        return Response.json({});
      },
    });
    expect(result.ok).toBe(true);
    expect(sent?.headers.get('content-type')).toMatch(/^multipart\/form-data; boundary=/);
    const form = await sent?.formData();
    expect(form?.get('model')).toBe('local');
    expect(form?.get('prompt')).toBeTruthy();
    expect(sent?.url).toBe('http://127.0.0.1/v1/videos');
  });

  it('keeps headers, bodies and environment values out of results even on transport errors', async () => {
    const env = { AUTH_TOKEN: 'fixture-admin', PROXY_TOKEN: 'fixture-proxy', OTHER: 'private-env' };
    const results = await executeCases([
      { id: 'ok', auth: 'admin', path: '/', tags: ['smoke'], expect: { status: 200 } },
      { id: 'err', auth: 'proxy', path: '/', tags: ['proxy'] },
    ], {
      base: 'http://127.0.0.1', env,
      fetchImpl: async (_url: string, init: RequestInit) => {
        if (new Headers(init.headers).get('authorization') === 'Bearer fixture-admin') {
          return new Response(JSON.stringify(env));
        }
        throw new Error(JSON.stringify({ ...init, env }));
      },
    });
    const report = buildReport(results, 'start', 'end');
    expect(report.summary).toEqual({ total: 2, passed: 1, failed: 1 });
    expect(report.cases).toMatchObject([
      { id: 'ok', tags: ['smoke'], status: 'passed', failureReason: null },
      { id: 'err', tags: ['proxy'], status: 'failed', failureReason: 'request failed' },
    ]);
    expect(JSON.stringify({ results, report })).not.toMatch(/authorization|Bearer|fixture-admin|fixture-proxy|private-env|AUTH_TOKEN|PROXY_TOKEN/);
  });

  it.each([
    ['a valid SSE stream', 'text/event-stream; charset=utf-8', chatStreamChunks(), true],
    ['plain status 200', 'application/json', JSON.stringify({ content: 'ok' }), false],
    ['a truncated SSE stream', 'text/event-stream', chatStreamChunks().replace('data: [DONE]\n\n', ''), false],
    ['an unterminated SSE frame', 'text/event-stream', chatStreamChunks().trimEnd(), false],
    ['a terminal marker without chunks', 'text/event-stream', 'data: [DONE]\n\n', false],
  ])('checks stream framing and payload for %s', async (_name, type, body, ok) => {
    const cases = catalog.cases.filter((item: { id: string }) => item.id === 'proxy-stream');
    const results = await executeCases(cases, {
      base: 'http://127.0.0.1', billingWaitMs: 0,
      env: { PROXY_TOKEN: 'mock' },
      fetchImpl: async () => new Response(body, { headers: { 'content-type': type } }),
    });
    expect(results[0]).toMatchObject({ id: 'proxy-stream', ok });
  });

  it.each(['matching', 'empty', 'unrelated', 'bad usage', 'bad cost', 'duplicate', 'bad reply usage'])(
    'requires this request to record matching billing data (%s)',
    async (scenario) => {
      const cases = catalog.cases.filter((item: { id: string }) => item.id === 'proxy-billing-log');
      let clientId = '';
      const calls: string[] = [];
      const results = await executeCases(cases, {
        base: 'http://127.0.0.1', billingWaitMs: 0,
        env: { AUTH_TOKEN: 'mock-admin', PROXY_TOKEN: 'mock-proxy' },
        fetchImpl: async (target: string, init: RequestInit) => {
          const url = new URL(target);
          calls.push(url.pathname);
          if (new Headers(init.headers).has('x-openai-client-user-agent')) {
            clientId = new Headers(init.headers).get('x-openai-client-user-agent') ?? '';
            expect(clientId).toMatch(/^metapi-staging-/);
            return Response.json({
              usage: { prompt_tokens: 3, completion_tokens: 1, total_tokens: scenario === 'bad reply usage' ? 0 : 4 },
            });
          }
          expect(url.pathname).toBe('/api/trpc/usage.page');
          expect(init.method).toBe('POST');
          expect(JSON.parse(String(init.body))).toMatchObject({ clientAppId: clientId });
          const row = {
            clientAppId: scenario === 'unrelated' ? 'metapi-staging-other-request' : clientId,
            modelRequested: 'mock-chat',
            status: 'success',
            httpStatus: 200,
            isStream: false,
            promptTokens: 3,
            completionTokens: 1,
            totalTokens: scenario === 'bad usage' ? 0 : 4,
            estimatedCost: scenario === 'bad cost' ? 0 : 0.000008,
            usageSource: 'upstream',
          };
          const items = scenario === 'empty' ? [] : scenario === 'duplicate' ? [row, row] : [row];
          return logResponse({ items });
        },
      });
      expect(calls).toHaveLength(scenario === 'bad reply usage' ? 1 : 2);
      expect(results[0]).toMatchObject({ id: 'proxy-billing-log', ok: scenario === 'matching' });
    },
  );

  it('waits for an asynchronously persisted billing row without retrying the proxy request', async () => {
    let clientId = ''; let polls = 0; let proxyRequests = 0;
    const cases = catalog.cases.filter((item: { id: string }) => item.id === 'proxy-billing-log');
    const result = await executeCases(cases, { base: 'http://127.0.0.1', billingWaitMs: 1000, billingPollMs: 1,
      env: { AUTH_TOKEN: 'fixture-admin', PROXY_TOKEN: 'fixture-proxy' },
      fetchImpl: async (_url: string, init: RequestInit) => {
        if (new Headers(init.headers).has('x-openai-client-user-agent')) {
          proxyRequests++; clientId = new Headers(init.headers).get('x-openai-client-user-agent')!;
          return Response.json({ usage: { prompt_tokens: 3, completion_tokens: 1, total_tokens: 4 } });
        }
        polls++;
        return logResponse({ items: polls < 3 ? [] : [{ clientAppId: clientId, modelRequested: 'mock-chat', status: 'success', httpStatus: 200, isStream: false, promptTokens: 3, completionTokens: 1, totalTokens: 4, estimatedCost: 0.000008, usageSource: 'upstream' }] });
      },
    });
    expect(result[0].ok).toBe(true); expect(polls).toBe(3); expect(proxyRequests).toBe(1);
  });

  it('校验最近一条失败日志保留主端点 503 而不是回退 404', async () => {
    let clientId = '';
    const cases = catalog.cases.filter((item: { id: string }) => item.id === 'proxy-fallback-preserves-primary-error');
    const results = await executeCases(cases, {
      base: 'http://127.0.0.1',
      billingWaitMs: 0,
      env: { AUTH_TOKEN: 'fixture-admin', PROXY_TOKEN: 'fixture-proxy' },
      fetchImpl: async (target: string, init: RequestInit) => {
        const url = new URL(target);
        if (new Headers(init.headers).has('x-openai-client-user-agent')) {
          clientId = new Headers(init.headers).get('x-openai-client-user-agent') ?? '';
          return Response.json(
            { error: { message: '[upstream:/v1/responses] Upstream returned HTTP 503: 当前分组上游负载已饱和', type: 'upstream_error' } },
            { status: 503 },
          );
        }
        expect(url.pathname).toBe('/api/trpc/usage.page');
          expect(init.method).toBe('POST');
          expect(JSON.parse(String(init.body))).toMatchObject({ clientAppId: clientId });
        return logResponse({
          items: [
            { id: 10, clientAppId: clientId, modelRequested: 'mock-503-fallback-404', status: 'failed', httpStatus: 503, errorMessage: '[upstream:/v1/responses] 当前分组上游负载已饱和' },
            { id: 11, clientAppId: clientId, modelRequested: 'mock-503-fallback-404', status: 'failed', httpStatus: 404, errorMessage: '[upstream:/v1/chat/completions] 404 page not found' },
            { id: 12, clientAppId: clientId, modelRequested: 'mock-503-fallback-404', status: 'failed', httpStatus: 503, errorMessage: '[upstream:/v1/responses] Upstream returned HTTP 503: 当前分组上游负载已饱和' },
          ],
        });
      },
    });
    expect(results[0]).toMatchObject({ id: 'proxy-fallback-preserves-primary-error', ok: true, detail: '' });
  });

  it('writes a filtered report on CLI failure without request data', () => {
    const dir = mkdtempSync(join(tmpdir(), 'runner-report-'));
    try {
      const cases = join(dir, 'cases.json');
      const report = join(dir, 'output', 'report.json');
      writeFileSync(cases, JSON.stringify({ cases: [
        { id: 'bad', tags: ['proxy'], auth: 'proxy', path: '/', body: 'sensitive-body' },
        { id: 'ignored', tags: ['other'] },
      ] }));
      const script = fileURLToPath(new URL('./box-staging-runner.mjs', import.meta.url));
      const result = spawnSync(process.execPath, [script, '--base', 'http://127.0.0.1:9', '--tag', 'proxy', '--cases', cases, '--report', report], {
        encoding: 'utf8', env: { PROXY_TOKEN: 'fixture-proxy', AUTH_TOKEN: 'fixture-admin' },
      });
      expect(result.status).toBe(1);
      const raw = readFileSync(report, 'utf8');
      expect(raw + result.stdout + result.stderr).not.toMatch(/fixture-|authorization|sensitive-body|Bearer/i);
      const data = JSON.parse(raw);
      expect(data.runnerSha256).toMatch(/^[a-f0-9]{64}$/);
      expect(Date.parse(data.finishedAt)).toBeGreaterThanOrEqual(Date.parse(data.startedAt));
      expect(data.summary).toEqual({ total: 1, passed: 0, failed: 1 });
      expect(data.cases).toEqual([{ id: 'bad', tags: ['proxy'], status: 'failed', durationMs: expect.any(Number), failureReason: 'request failed' }]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('returns a nonzero CLI exit when an unknown tag selects no cases', () => {
    const script = fileURLToPath(new URL('./box-staging-runner.mjs', import.meta.url));
    const result = spawnSync(process.execPath, [script, '--base', 'http://127.0.0.1:9', '--tag', 'typo-no-case'], {
      encoding: 'utf8',
    });
    expect(result.status).toBe(1);
    expect(result.stderr).toContain('no e2e cases selected');
  });

  it('校验无可用通道 503 失败日志的零费用与错误消息断言', async () => {
    const cases = catalog.cases.filter((item: { id: string }) => item.id === 'proxy-no-channel-log');
    let clientId = '';
    const results = await executeCases(cases, {
      base: 'http://127.0.0.1',
      billingWaitMs: 0,
      env: { AUTH_TOKEN: 'mock-admin', PROXY_TOKEN: 'mock-proxy' },
      fetchImpl: async (_target: string, init: RequestInit) => {
        if (new Headers(init.headers).has('x-openai-client-user-agent')) {
          clientId = new Headers(init.headers).get('x-openai-client-user-agent') ?? '';
          return Response.json(
            { error: { message: 'No available channels for this model', type: 'server_error' } },
            { status: 503 },
          );
        }
        return logResponse({
          items: [{
            clientAppId: clientId,
            modelRequested: 'missing-model-no-channel',
            modelActual: null,
            routeId: null,
            channelId: null,
            accountId: null,
            siteId: null,
            siteName: null,
            status: 'failed',
            httpStatus: 503,
            isStream: false,
            promptTokens: 0,
            completionTokens: 0,
            totalTokens: 0,
            estimatedCost: 0,
            errorMessage: '[downstream:/v1/chat/completions] No available channels for this model',
          }],
        });
      },
    });
    expect(results[0]).toMatchObject({ id: 'proxy-no-channel-log', ok: true, detail: '' });
  });
});
