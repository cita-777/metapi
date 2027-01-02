import { sseData, streamedText, useProxyConformance } from '../../test-fixtures/proxyConformance.js';
import { fileURLToPath } from 'node:url';
import { afterEach, assert, expect, it, vi } from 'vitest';
import { assertReplayComplete, loadCassette, requestKey } from '../../../../test/fixtures/upstream/cassette.mjs';
import { startMockUpstream } from '../../../../test/fixtures/upstream/mock-upstream.mjs';
import { clientRequest } from '../../../../test/fixtures/clients/index.mjs';

// 录制的合成样例经由真实 metapi 路由回放：内容、用量、计费和回放报告都要对得上。
const harness = useProxyConformance();
const usage = { promptTokens: 3, completionTokens: 1, totalTokens: 4 };
let upstream: Awaited<ReturnType<typeof startMockUpstream>> | undefined;

afterEach(async () => {
  await upstream?.close();
  upstream = undefined;
});

async function replay(name: string, platform: string) {
  const file = fileURLToPath(new URL(`../../../../test/fixtures/upstream/cassettes/${name}.jsonl`, import.meta.url));
  const exchanges = loadCassette(file);
  const sourceModel = requestKey(exchanges[0].request).model;
  assert(typeof sourceModel === 'string', '录制的首条请求必须带有模型名');
  const started = await startMockUpstream({ replay: exchanges });
  upstream = started;
  const created = await harness.fixture(platform, [{ url: started.url, sourceModel }]);
  function report() {
    const result = started.replayReport();
    assert.isDefined(result);
    return result;
  }
  return { ...created, channelId: created.channelIds[0], report };
}

it('replays an OpenAI chat stream with content, usage and billing', async () => {
  const created = await replay('openai-chat--stream-text', 'new-api');
  const response = await harness.send('chat', created.model, created.key.key, true, {
    body: clientRequest('chatUsage', created.model).body,
  });
  const raw = await response.text();
  expect(response.status, raw).toBe(200);
  expect(streamedText('chat', raw)).toBe('ok cassette-chat');
  await harness.expectBilledOnce(created, { channelId: created.channelId, stream: true, usage });
  assertReplayComplete(created.report());
});

it('replays an Anthropic messages stream with content, usage and billing', async () => {
  const created = await replay('anthropic-messages--stream-text', 'claude');
  const response = await harness.send('messages', created.model, created.key.key, true);
  const raw = await response.text();
  expect(response.status, raw).toBe(200);
  expect(streamedText('messages', raw)).toBe('ok cassette-messages');
  await harness.expectBilledOnce(created, { channelId: created.channelId, stream: true, usage });
  assertReplayComplete(created.report());
});

it('replays an upstream error in the middle of a stream as a failed request', async () => {
  const created = await replay('openai-chat--stream-midstream-error', 'new-api');
  const response = await harness.send('chat', created.model, created.key.key, true);
  const raw = await response.text();
  expect(response.status, raw).toBe(200);
  expect(raw).toContain('partial');
  const events = sseData(raw);
  expect(events.at(-1)).toBe('[DONE]');
  expect(events.filter((event) => event !== '[DONE]').at(-1).choices[0].finish_reason).toBe('error');
  await vi.waitFor(async () => {
    expect(await created.logs()).toMatchObject([
      { channelId: created.channelId, status: 'failed', terminationReason: 'upstream_error' },
    ]);
  }, { interval: 10 });
  assertReplayComplete(created.report());
});

it('reports a request that the cassette does not contain', async () => {
  const created = await replay('openai-chat--stream-text', 'new-api');
  await (await harness.send('chat', created.model, created.key.key, true)).text();
  await (await harness.send('chat', created.model, created.key.key, false)).text();
  const report = created.report();
  expect(report.unconsumed).toEqual([]);
  expect(report.unmatched[0]).toMatchObject({
    request: { path: '/v1/chat/completions', model: 'cassette-chat', stream: false }, expected: null,
  });
  expect(() => assertReplayComplete(report)).toThrow(/unmatched request/);
});
