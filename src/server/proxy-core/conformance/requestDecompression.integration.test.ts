import { responseText, useProxyConformance } from '../../test-fixtures/proxyConformance.js';
import { withConfig } from '../../test-fixtures/withConfig.js';
import type { IncomingHttpHeaders } from 'node:http';
import { gzipSync, zstdCompressSync } from 'node:zlib';
import { eq } from 'drizzle-orm';
import { afterAll, assert, beforeAll, expect, it } from 'vitest';
import { startMockUpstream } from '../../../../test/fixtures/upstream/mock-upstream.mjs';

const harness = useProxyConformance();
const sourceModel = 'matrix-answer';
const responsesIdentity = {
  'session-id': 'session', 'thread-id': 'thread', 'x-client-request-id': 'request',
  'x-codex-window-id': 'window', 'x-codex-parent-thread-id': 'parent', 'x-openai-subagent': 'review',
};
const messagesIdentity = { 'user-agent': 'claude-cli/9.9.9 (external, cli)', 'x-app': 'fixture-cli' };
const identityNames = Object.keys({ ...responsesIdentity, ...messagesIdentity });
const captured: { text: string; encoding?: string; length?: string; hasPrivateHeaders: boolean; identity: IncomingHttpHeaders }[] = [];
let upstream: Awaited<ReturnType<typeof startMockUpstream>>;

beforeAll(async () => {
  upstream = await startMockUpstream({
    models: [sourceModel],
    onJsonBody(text: string, headers: IncomingHttpHeaders) {
      const hasPrivateHeaders = Object.entries(headers).some(([name, value]) =>
        name === 'cookie' || name.startsWith('x-metapi-') || String(value).includes('fixture-matrix-'));
      const identity = Object.fromEntries(identityNames.map((name) => [name, headers[name]]));
      captured.push({ text, encoding: headers['content-encoding'], length: headers['content-length'], hasPrivateHeaders, identity });
    },
  });
});
afterAll(async () => upstream?.close());

it.each([
  ['responses', 'openai', 'zstd'], ['messages', 'claude', 'gzip'],
  ['chat', 'new-api', 'gzip'], ['gemini', 'gemini', 'zstd'],
] as const)('%s 经 %s 转发明文和 %s 时上游 JSON 相同，各结算一次', async (format, platform, encoding) => {
  const { db, schema } = await import('../../db/index.js');
  withConfig({ proxyDebugTraceEnabled: true, proxyDebugCaptureHeaders: true, proxyGlobalConcurrencyLimit: 1 });
  const identity: Record<string, string> = format === 'responses' ? responsesIdentity : format === 'messages' ? messagesIdentity : {};
  captured.length = 0;
  for (const compressed of [false, true]) {
    const created = await harness.fixture(platform, [{ url: upstream.url, sourceModel }]);
    let decodedLength = 0;
    const result = await harness.send(format, created.model, created.key.key, false, {
      headers: { ...identity, cookie: 'fixture=cookie', 'x-metapi-internal': 'fixture-internal' },
      encode: compressed ? (text) => {
        decodedLength = Buffer.byteLength(text);
        return { encoding, data: encoding === 'gzip' ? gzipSync(text) : zstdCompressSync(text) };
      } : undefined,
    });
    const raw = await result.text();
    expect(result.status, raw).toBe(200);
    expect(responseText(format, raw)).toBe('ok ' + sourceModel);
    await harness.expectBilledOnce(created, {
      channelId: created.channelIds[0], stream: false, usage: { promptTokens: 3, completionTokens: 1, totalTokens: 4 },
    });
    if (compressed) {
      const trace = await db.select().from(schema.proxyDebugTraces)
        .where(eq(schema.proxyDebugTraces.requestedModel, created.model)).get();
      assert(trace);
      const recorded = JSON.parse(trace.requestHeadersJson ?? 'null');
      expect(recorded['content-length']).toBe(String(decodedLength));
      const attempts = await db.select().from(schema.proxyDebugAttempts)
        .where(eq(schema.proxyDebugAttempts.traceId, trace.id)).all();
      expect(attempts).toHaveLength(1);
      const upstreamHeaders = new Headers(JSON.parse(attempts[0].requestHeadersJson ?? '{}'));
      expect(upstreamHeaders.get('content-type')).toContain('application/json');
      for (const [name, value] of Object.entries(identity)) {
        expect(recorded[name]).toBe(value);
        expect(upstreamHeaders.get(name)).toBe(value);
      }
      for (const name of ['content-encoding', 'authorization', 'x-api-key', 'x-goog-api-key', 'cookie', 'x-metapi-internal']) {
        expect(recorded).not.toHaveProperty(name);
        expect(upstreamHeaders.has(name)).toBe(false);
      }
      if (format === 'gemini') expect(new URL(attempts[0].targetUrl).searchParams.has('key')).toBe(false);
    }
  }
  expect(captured).toHaveLength(2);
  expect(captured[0].identity).toMatchObject(identity);
  const expected = {
    text: captured[0].text, encoding: undefined, length: String(Buffer.byteLength(captured[0].text)), hasPrivateHeaders: false,
    identity: captured[0].identity,
  };
  expect(captured).toEqual([expected, expected]);
});

it('编码异常不发往上游，不计请求、费用、日志或通道失败', async () => {
  const { db, schema } = await import('../../db/index.js');
  const created = await harness.fixture('openai', [{ url: upstream.url, sourceModel }]);
  captured.length = 0;
  const cases = [
    ['gzip', Buffer.from('bad'), 400],
    ['zstd', zstdCompressSync('not json'), 400],
    ['gzip', gzipSync('x'.repeat(1024 * 1024 + 1)), 413],
    ['unknown', Buffer.from('{}'), 415],
  ] as const;
  for (const [encoding, data, status] of cases) {
    const result = await harness.send('responses', created.model, created.key.key, false, { encode: () => ({ encoding, data }) });
    expect(result.status, await result.text()).toBe(status);
  }
  expect(captured).toHaveLength(0);
  expect(await created.logs()).toHaveLength(0);
  expect(await db.select().from(schema.routeChannels).all()).toMatchObject([{ successCount: 0, failCount: 0, totalCost: 0 }]);
  const key = await db.select().from(schema.downstreamApiKeys).where(eq(schema.downstreamApiKeys.id, created.key.id)).get();
  expect(key).toMatchObject({ usedRequests: 0, usedCost: 0 });
});
