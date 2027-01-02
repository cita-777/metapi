import { clientRequest, sendClient } from '../../fixtures/clients/index.mjs';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer, type IncomingHttpHeaders } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { assertReplayComplete, checkCassette, loadCassette } from '../../fixtures/upstream/cassette.mjs';
import { startMockUpstream } from '../../fixtures/upstream/mock-upstream.mjs';
import { KEY_ENV, parseOptions, prepareRecorderEnvironment, startRecorder, writeCassette } from './record-upstream.mjs';

// 合成凭据在运行时拼出：KEY 是录制器转发给上游的显式 key，CLIENT 是客户端发给录制器的凭据。
const KEY = ['recorder', 'Zt4Qw8Ln2Vb6Xc0M'].join('-');
const CLIENT = ['client', 'credential', '42'].join('-');
const SCRIPT = fileURLToPath(new URL('./record-upstream.mjs', import.meta.url));

let directory: string;
let fake: Awaited<ReturnType<typeof startMockUpstream>>;
const cleanup: Array<() => Promise<void> | void> = [];
beforeAll(async () => {
  directory = mkdtempSync(join(tmpdir(), 'metapi-recorder-test-'));
  fake = await startMockUpstream({ delayMs: 1000 });
});
afterEach(async () => {
  while (cleanup.length) await cleanup.pop()?.();
});
afterAll(async () => {
  await fake?.close();
  rmSync(directory, { recursive: true, force: true });
});

async function recorder(options: Partial<Parameters<typeof startRecorder>[0]> = {}) {
  const started = await startRecorder({ upstream: fake.url, key: KEY, ...options });
  cleanup.push(() => started.close());
  return started;
}

function chat(base: string, body: Record<string, unknown>, headers: Record<string, string> = { authorization: `Bearer ${CLIENT}` }) {
  return fetch(`${base}/v1/chat/completions`, {
    method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(body),
  });
}

function prompt(text: string, model = 'cassette-chat', stream = true) {
  const { body } = clientRequest(stream ? 'chatStream' : 'chat', model);
  body.messages[0].content = text;
  return body;
}

describe('environment and options', () => {
  it('reads only the named key and keeps an allowlisted environment with a temporary HOME', () => {
    const env = {
      PATH: '/usr/bin', HOME: '/tmp/fixture-home', LANG: 'C', HTTPS_PROXY: 'http://127.0.0.1:9',
      OPENAI_API_KEY: 'unrelated-provider-key', ANTHROPIC_BASE_URL: 'http://127.0.0.1:1', [KEY_ENV]: ` ${KEY} `,
    };
    const before = { ...env };
    expect(prepareRecorderEnvironment(env, { home: '/tmp/recorder-home' })).toEqual({
      key: KEY, env: { PATH: '/usr/bin', LANG: 'C', HTTPS_PROXY: 'http://127.0.0.1:9', HOME: '/tmp/recorder-home' },
    });
    expect(env).toEqual(before);
    expect(prepareRecorderEnvironment({ OTHER_KEY: KEY }, { keyEnv: 'OTHER_KEY', home: '/h' }).key).toBe(KEY);
    expect(() => prepareRecorderEnvironment({ OPENAI_API_KEY: KEY }, { home: '/h' })).toThrow(`set ${KEY_ENV}`);
    expect(() => prepareRecorderEnvironment({ [KEY_ENV]: 'short' }, { home: '/h' })).toThrow(/at least 8/);
  });

  it('accepts loopback upstreams unless remote recording is requested explicitly', () => {
    expect(parseOptions(['--upstream', 'http://127.0.0.1:9', '--out', 'x.jsonl', '--max-exchanges', '2'])).toMatchObject({
      upstream: 'http://127.0.0.1:9', keyEnv: KEY_ENV, port: 0, maxExchanges: 2, allowRemoteUpstream: false,
    });
    // 192.0.2.0/24 是文档保留地址，这里只做参数校验，不会建立连接。
    expect(() => parseOptions(['--upstream', 'http://192.0.2.1', '--out', 'x.jsonl'])).toThrow(/--allow-remote-upstream/);
    expect(parseOptions(['--upstream', 'http://192.0.2.1', '--out', 'x.jsonl', '--allow-remote-upstream']).allowRemoteUpstream).toBe(true);
    expect(() => parseOptions(['--upstream', 'http://127.0.0.1:9?key=x', '--out', 'x.jsonl'])).toThrow(/--key-env/);
    expect(() => parseOptions(['--upstream', 'http://127.0.0.1:9', '--out', 'x.json'])).toThrow(/\.jsonl/);
    expect(() => parseOptions(['--upstream', 'http://127.0.0.1:9', '--out', 'x.jsonl', '--port', '70000'])).toThrow(/--port/);
    expect(() => parseOptions(['--upstream', 'http://127.0.0.1:9', '--out', 'x.jsonl', '--key-env', 'lower'])).toThrow(/--key-env/);
    expect(() => parseOptions(['--out', 'x.jsonl'])).toThrow(/usage/);
  });
});

describe('recording proxy', () => {
  it('forwards the explicit key in the client credential slot and nothing else', async () => {
    const seen: Array<{ url: string; headers: IncomingHttpHeaders }> = [];
    const capture = createServer((request, response) => {
      seen.push({ url: request.url ?? '', headers: request.headers });
      request.resume().on('end', () => response.writeHead(200, { 'content-type': 'application/json' }).end('{"ok":true}'));
    });
    await new Promise<void>((listening) => capture.listen(0, '127.0.0.1', listening));
    cleanup.push(() => new Promise<void>((closed) => capture.close(() => closed())));
    const address = capture.address();
    const started = await recorder({ upstream: `http://127.0.0.1:${typeof address === 'object' && address ? address.port : 0}` });

    await chat(started.url, prompt('hi', 'cassette-chat', false), { authorization: `Bearer ${CLIENT}`, cookie: `s=${CLIENT}`, 'x-trace': 'abc' });
    const messages = clientRequest('messages', 'cassette-messages');
    await fetch(started.url + messages.path, {
      method: messages.method, headers: { ...messages.headers, 'x-api-key': CLIENT, 'anthropic-version': '2023-06-01' },
      body: JSON.stringify(messages.body),
    });
    const gemini = clientRequest('gemini', 'gemini-x', CLIENT);
    // 额外带旧版查询凭据，验证两个位置的替换。
    await fetch(started.url + gemini.path + '?key=' + CLIENT, {
      method: gemini.method, headers: gemini.headers, body: JSON.stringify(gemini.body),
    });
    expect(seen).toHaveLength(3);
    expect(seen[0].headers).toMatchObject({ authorization: `Bearer ${KEY}`, 'accept-encoding': 'identity' });
    expect(seen[0].headers).not.toHaveProperty('cookie');
    expect(seen[0].headers).not.toHaveProperty('x-trace');
    expect(seen[1].headers).toMatchObject({ 'x-api-key': KEY, 'anthropic-version': '2023-06-01' });
    expect(seen[2]).toMatchObject({ url: `/v1beta/models/gemini-x:generateContent?key=${KEY}`, headers: { 'x-goog-api-key': KEY } });
    expect(JSON.stringify(seen)).not.toContain(CLIENT);
    expect(started.secrets()).toEqual([KEY, CLIENT]);
  });

  it('records a stream and a JSON exchange that replay through the Fake upstream', async () => {
    const started = await recorder();
    const live = await chat(started.url, prompt('Reply with one short greeting.'));
    const text = await live.text();
    expect(live.headers.get('content-type')).toContain('text/event-stream');
    expect(text).toContain('"content":"cassette-chat"');
    expect(text.trimEnd().endsWith('data: [DONE]')).toBe(true);
    const messages = clientRequest('messages', 'cassette-messages', CLIENT);
    const json = await sendClient(started.url, messages);
    const message = await json.json();
    expect(message).toMatchObject({ content: [{ text: 'ok cassette-messages' }] });
    expect(started.exchanges).toHaveLength(2);

    const out = join(directory, 'openai-chat--round-trip.jsonl');
    expect(writeCassette(out, started.exchanges, { secrets: started.secrets() })).toEqual({ ok: true, path: out, exchanges: 2 });
    const written = readFileSync(out, 'utf8');
    for (const value of [KEY, CLIENT, 'Reply with one short greeting.', 'Reply only OK']) expect(written).not.toContain(value);
    const cassette = loadCassette(out);
    expect(checkCassette(cassette, { secrets: [KEY, CLIENT], text: written })).toEqual([]);
    const frames = cassette[0].response.stream;
    expect(frames.at(-1)).toMatchObject({ data: '[DONE]' });
    expect(frames.every((frame: { t: number }, index: number) => Number.isInteger(frame.t) && frame.t >= (frames[index - 1]?.t ?? 0))).toBe(true);
    expect(cassette[1].response.body).toMatchObject({ id: 'msg_cassette2', content: [{ text: 'ok cassette-messages' }] });

    const replay = await startMockUpstream({ replay: cassette });
    cleanup.push(() => replay.close());
    const replayed = await chat(replay.url, prompt('A different synthetic prompt.'));
    expect(await replayed.text()).toBe(text.replaceAll('chatcmpl-mock', 'chatcmpl-cassette1'));
    const again = await fetch(replay.url + messages.path, {
      method: messages.method, headers: messages.headers,
      body: JSON.stringify({ ...messages.body, max_tokens: 8 }),
    });
    expect(await again.json()).toEqual({ ...message, id: 'msg_cassette2' });
    assertReplayComplete(replay.replayReport());
  });

  it('writes only a .failed report when the key survives redaction', async () => {
    const started = await recorder();
    // openai-beta 在请求头白名单里，model 会被 Fake 回显到响应正文：两处都会保留原值。
    await (await chat(started.url, prompt('hi', KEY), { authorization: `Bearer ${CLIENT}`, 'openai-beta': KEY })).text();
    const out = join(directory, 'openai-chat--leaky.jsonl');
    const result = writeCassette(out, started.exchanges, { secrets: started.secrets() });
    expect(result.ok).toBe(false);
    expect(existsSync(out)).toBe(false);
    const report = readFileSync(`${out}.failed`, 'utf8');
    for (let index = 0; index + 8 <= KEY.length; index += 1) expect(report).not.toContain(KEY.slice(index, index + 8));
    expect(JSON.parse(report)).toMatchObject({ status: 'failed', target: 'openai-chat--leaky.jsonl' });
    expect(result.findings).toEqual(expect.arrayContaining([
      { rule: 'secret:exact', path: '$[0].request.headers["openai-beta"]' },
      { rule: 'secret:exact', path: '$[0].request.body.model' },
      { rule: 'secret:exact', path: '$[0].response.stream[0].data.model' },
      { rule: 'secret:exact', path: '$[0].response.stream[2].data.choices[0].delta.content' },
    ]));

    // 改用干净的录制写同一目标后，过期的 .failed 被清掉。
    const clean = await recorder();
    await (await chat(clean.url, prompt('hi'))).text();
    expect(writeCassette(out, clean.exchanges, { secrets: clean.secrets() }).ok).toBe(true);
    expect(existsSync(`${out}.failed`)).toBe(false);
  });

  it('drops aborted exchanges and does not record other methods', async () => {
    const started = await recorder({ maxExchanges: 1 });
    const slow = await chat(started.url, prompt('hi', 'mock-slow'));
    const reader = slow.body!.getReader();
    expect((await reader.read()).done).toBe(false);
    await reader.cancel();
    await vi.waitFor(() => expect(started.stats.aborted).toBe(1));
    const models = await fetch(`${started.url}/v1/models`, { headers: { authorization: `Bearer ${CLIENT}` } });
    expect(models.status).toBe(200);
    expect(started.stats).toEqual({ skipped: 1, aborted: 1, failed: 0 });
    expect(started.exchanges).toEqual([]);
    await (await chat(started.url, prompt('hi'))).text();
    await expect(started.done).resolves.toBeUndefined();
    expect(started.exchanges).toHaveLength(1);
    expect(() => writeCassette(join(directory, 'x--empty.jsonl'), [], { secrets: [KEY] })).toThrow(/no exchanges/);
  });
});

describe('command line', () => {
  function run(args: string[], env: Record<string, string>) {
    const child = spawn(process.execPath, [SCRIPT, ...args], {
      env: { PATH: process.env.PATH ?? '', TMPDIR: directory, OPENAI_API_KEY: 'unrelated-provider-key', ...env },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    cleanup.push(() => {
      if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
    });
    let stdout = '';
    let stderr = '';
    const { promise: firstLine, resolve: gotLine } = Promise.withResolvers<string>();
    child.stdout.setEncoding('utf8').on('data', (chunk: string) => {
      stdout += chunk;
      if (stdout.includes('\n')) gotLine(stdout.slice(0, stdout.indexOf('\n')));
    });
    child.stderr.setEncoding('utf8').on('data', (chunk: string) => { stderr += chunk; });
    // close 在标准输出读完之后才触发，退出码和全部输出一起拿到。
    const exited = once(child, 'close').then(([code]) => {
      gotLine('');
      return { code, stdout, stderr };
    });
    return { child, firstLine, exited };
  }

  it('records until --max-exchanges and never prints the key', async () => {
    const out = join(directory, 'openai-chat--cli.jsonl');
    const { firstLine, exited } = run(['--upstream', fake.url, '--out', out, '--max-exchanges', '1'], { [KEY_ENV]: KEY });
    const url = (await firstLine).replace(/^recording on /, '');
    expect(url).toMatch(/^http:\/\/127\.0\.0\.1:\d+$/);
    await (await chat(url, prompt('hi'))).text();
    const result = await exited;
    expect(result.code, result.stderr).toBe(0);
    expect(result.stdout).toContain(`wrote 1 exchange(s) to ${out}`);
    expect(result.stdout + result.stderr).not.toContain(KEY);
    expect(checkCassette(loadCassette(out), { secrets: [KEY, CLIENT] })).toEqual([]);
  });

  it('refuses to start without an explicit key or with a remote upstream', async () => {
    const missing = await run(['--upstream', fake.url, '--out', join(directory, 'a--b.jsonl')], {}).exited;
    expect(missing).toMatchObject({ code: 1, stderr: expect.stringContaining(`set ${KEY_ENV}`) });
    const remote = await run(['--upstream', 'http://192.0.2.1', '--out', join(directory, 'a--b.jsonl')], { [KEY_ENV]: KEY }).exited;
    expect(remote).toMatchObject({ code: 1, stderr: expect.stringContaining('--allow-remote-upstream') });
  });

  it('fails without writing when stopped before any exchange', async () => {
    const out = join(directory, 'openai-chat--nothing.jsonl');
    const { child, firstLine, exited } = run(['--upstream', fake.url, '--out', out], { [KEY_ENV]: KEY });
    expect(await firstLine).toMatch(/^recording on /);
    child.kill('SIGTERM');
    expect(await exited).toMatchObject({ code: 1, stderr: expect.stringContaining('no exchanges were recorded') });
    expect(existsSync(out)).toBe(false);
  });
});
