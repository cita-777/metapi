import {
  downstreamFormats, downstreamPath, responseText, sseData, streamedText, useProxyConformance,
  type DownstreamFormat,
} from '../../test-fixtures/proxyConformance.js';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { startMockUpstream } from '../../../../test/fixtures/upstream/mock-upstream.mjs';

const matrix = downstreamFormats.flatMap((downstream) => [
  // 普通文本在 Gemini 站点走 OpenAI 兼容 Chat，原生下游才直连 generateContent。
  { downstream, platform: downstream === 'gemini' ? 'new-api' : 'gemini', upstream: 'chat' },
  { downstream, platform: 'openai', upstream: 'responses' },
  { downstream, platform: 'claude', upstream: 'messages' },
  ...(downstream === 'gemini' ? [{ downstream, platform: 'gemini', upstream: 'gemini' }] : []),
]);
const gateways = [
  'one-api', 'one-hub', 'done-hub', 'veloera', 'sub2api', 'cliproxyapi',
  'orcarouter', 'cheaperinference', 'anyrouter',
].map((platform) => ({ downstream: 'chat' as const, platform, upstream: platform === 'anyrouter' ? 'messages' : 'chat' }));
const NOT_COVERED = {
  codex: '需要 OAuth 账户与 Codex 专用 Responses 传输、会话和令牌刷新。',
  'gemini-cli': '需要 Google OAuth、项目 ID 与 v1internal 请求封装。',
  antigravity: '需要 Google OAuth、项目绑定及 Cloud Code 内部端点。',
};

it('accounts for every registered adapter exactly once', async () => {
  const { listRegisteredPlatforms } = await import('../../services/platforms/index.js');
  const covered = new Set([...matrix, ...gateways].map(({ platform }) => platform));
  expect([...covered, ...Object.keys(NOT_COVERED)].sort()).toEqual(listRegisteredPlatforms().sort());
  for (const reason of Object.values(NOT_COVERED)) expect(reason.trim()).not.toBe('');
});

const harness = useProxyConformance();
type Fake = Awaited<ReturnType<typeof startMockUpstream>>;
let primary: Fake;
let backup: Fake;

beforeAll(async () => {
  primary = await startMockUpstream({ delayMs: 100, models: ['matrix-answer'] });
  backup = await startMockUpstream();
});
afterAll(async () => {
  await primary?.close();
  await backup?.close();
});

async function fixture(platform: string, sourceModel: string, failover = false) {
  primary.requests.length = backup.requests.length = 0;
  const created = await harness.fixture(platform, [
    { url: primary.url, sourceModel },
    ...(failover ? [{ url: backup.url, sourceModel: 'recovered' }] : []),
  ]);
  const [first, second] = created.channelIds;
  return { ...created, first, second };
}

const send = harness.send;

type Combination = typeof matrix[number];

function expectedRequest({ platform, upstream }: Combination, model: string, stream: boolean, status = 200) {
  const path = platform === 'gemini' && upstream === 'chat'
    ? '/v1beta/openai/chat/completions'
    : downstreamPath(upstream as DownstreamFormat, model, stream).split('?')[0];
  return { path, model, stream, status };
}

async function checkSuccess(row: Combination, stream: boolean) {
  const created = await fixture(row.platform, 'matrix-answer');
  const response = await send(row.downstream, created.model, created.key.key, stream);
  const raw = await response.text();
  expect(response.status, raw).toBe(200);
  expect(primary.requests).toMatchObject([expectedRequest(row, 'matrix-answer', stream)]);
  expect(response.headers.get('content-type')).toContain(stream ? 'text/event-stream' : 'application/json');
  expect((stream ? streamedText : responseText)(row.downstream, raw), raw).toBe('ok matrix-answer');
  await harness.expectBilledOnce(created, {
    channelId: created.first, stream, usage: { promptTokens: 3, completionTokens: 1, totalTokens: 4 },
  });
}

it.each(gateways)('routes chat through $platform to $upstream', (row) => checkSuccess(row, false));

describe.each(matrix)('$downstream via $platform to $upstream', (row) => {
  it.each([false, true])('returns content and bills once (stream=%s)', (stream) => checkSuccess(row, stream));

  it('propagates a client abort to the upstream socket', async () => {
    const { model, key, first, logs } = await fixture(row.platform, 'mock-slow');
    const controller = new AbortController();
    const response = await send(row.downstream, model, key.key, true, controller.signal);
    expect(response.status).toBe(200);
    const reader = response.body!.getReader();
    expect((await reader.read()).done).toBe(false);
    controller.abort();
    await reader.cancel().catch(() => {});
    reader.releaseLock();
    await vi.waitFor(async () => {
      expect(primary.requests).toMatchObject([{
        ...expectedRequest(row, 'mock-slow', true), aborted: true,
      }]);
      expect(await logs()).toMatchObject([{ channelId: first, status: 'failed', terminationReason: 'client_abort' }]);
    }, { interval: 10, timeout: 2000 });
  });

  it.each([429, 500])('switches to a second channel after HTTP %i', async (status) => {
    const source = 'mock-' + status;
    const { model, key, first, second, logs } = await fixture(row.platform, source, true);
    const response = await send(row.downstream, model, key.key);
    const raw = await response.text();
    expect(response.status, raw).toBe(200);
    expect(responseText(row.downstream, raw)).toBe('ok recovered');
    // 500 可能先在同站降级；429 则直接换通道。
    const paths = status === 500 && row.platform === 'openai'
      ? ['/v1/responses', '/v1/chat/completions', '/v1/messages']
      : status === 500 && row.platform === 'new-api'
        ? ['/v1/chat/completions', '/v1/messages', '/v1/responses']
        : [expectedRequest(row, source, false).path];
    expect(primary.requests).toMatchObject(paths.map((path) => ({ path, model: source, status, stream: false })));
    expect(backup.requests).toMatchObject([expectedRequest(row, 'recovered', false)]);
    await vi.waitFor(async () => {
      expect(await logs()).toMatchObject([
        // Gemini 汇总同站端点尝试，其余协议逐端点落库。
        ...(row.downstream === 'gemini' ? [source] : paths).map(() => ({
          channelId: first, httpStatus: status, terminationReason: 'upstream_error', retryCount: 0,
        })),
        { channelId: second, httpStatus: 200, status: 'success', retryCount: 1 },
      ]);
    }, { interval: 10 });
  });

  it('terminates an interrupted stream with an error', async () => {
    const { model, key, logs } = await fixture(row.platform, 'mock-500-midstream');
    const response = await send(row.downstream, model, key.key, true);
    const raw = await response.text();
    expect(response.status, raw).toBe(200);
    expect(primary.requests).toMatchObject([expectedRequest(row, 'mock-500-midstream', true)]);
    expect(raw).toContain('partial');
    const events = sseData(raw);
    const last = events.filter((event) => event !== '[DONE]').at(-1);
    if (row.downstream === 'chat') {
      // 现有 Chat 兼容契约把 response.failed 映射成 stop；仍须记失败日志。
      expect(events.at(-1)).toBe('[DONE]');
      expect(last.choices[0].finish_reason).toBe(row.upstream === 'responses' ? 'stop' : 'error');
    } else if (row.downstream === 'responses') {
      expect(last.type).toBe('response.failed');
      expect(raw).not.toContain('response.completed');
    } else {
      expect(last.error.message).toContain('mock stream interrupted');
      if (row.downstream === 'messages') expect(last.type).toBe('error');
      expect(raw).not.toMatch(/message_stop|"finishReason":"STOP"/);
    }
    await vi.waitFor(async () => {
      expect(await logs()).toMatchObject([{ status: 'failed', terminationReason: 'upstream_error' }]);
    }, { interval: 10 });
  });

  it.each(['', 'invalid'])('rejects token "%s" before dispatch', async (token) => {
    const { model, logs } = await fixture(row.platform, 'matrix-answer');
    const response = await send(row.downstream, model, token);
    expect(response.status, await response.text()).toBe(401);
    expect(primary.requests).toEqual([]);
    expect(backup.requests).toEqual([]);
    expect(await logs()).toEqual([]);
  });
});
