// 本地录制代理：只监听回环，把请求转发到参数指定的上游，写入前脱敏并做泄漏断言。零依赖。
// 用法见 test/fixtures/upstream/cassettes/README.md；只用合成提示词录制。
import { mkdirSync, mkdtempSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import {
  checkCassette, createSseCollector, credentialValues, findLeaks, isSecretParam, parseCassette, queryObject,
  redactExchanges, REQUEST_HEADERS, RESPONSE_HEADERS, serializeCassette,
} from '../../fixtures/upstream/cassette.mjs';
import { assertLoopbackUrl } from '../loopback-url.mjs';

const HOST = '127.0.0.1';
export const KEY_ENV = 'RECORD_UPSTREAM_KEY';
const MIN_KEY_LENGTH = 8;
const KEY_HEADERS = ['x-api-key', 'x-goog-api-key', 'api-key'];
// 录制进程只保留运行所需的变量；代理和 CA 变量留给需要经代理访问上游的维护者。
const KEEP_ENV = new Set([
  'PATH', 'LANG', 'LC_ALL', 'LC_CTYPE', 'TZ', 'TMPDIR', 'TMP', 'TEMP', 'SYSTEMROOT',
  'HTTP_PROXY', 'HTTPS_PROXY', 'NO_PROXY', 'http_proxy', 'https_proxy', 'no_proxy',
  'NODE_USE_ENV_PROXY', 'NODE_EXTRA_CA_CERTS',
]);
const REMOTE_MESSAGE = 'upstream must be a loopback URL; pass --allow-remote-upstream to record a remote upstream on purpose';
const USAGE = 'usage: record-upstream.mjs --upstream <base-url> --out <file.jsonl> '
  + '[--key-env NAME] [--port N] [--max-exchanges N] [--allow-remote-upstream]';

/**
 * 只从显式命名的变量读上游 key，返回只含白名单变量和临时 HOME 的新环境。
 * 不修改传入对象；CLI 用返回值替换自己的 process.env。
 */
export function prepareRecorderEnvironment(env, { keyEnv = KEY_ENV, home }) {
  const key = env[keyEnv]?.trim();
  if (!key) throw new Error(`set ${keyEnv} to the upstream key for this recording`);
  if (key.length < MIN_KEY_LENGTH) {
    throw new Error(`${keyEnv} must be at least ${MIN_KEY_LENGTH} characters so the leak check can find it`);
  }
  const clean = Object.fromEntries(Object.entries(env).filter(([name, value]) => KEEP_ENV.has(name) && value !== undefined));
  return { key, env: { ...clean, HOME: home } };
}

function integerFlag(value, flag, min, max = Number.MAX_SAFE_INTEGER) {
  const number = Number(value);
  if (!/^\d+$/.test(value) || number < min || number > max) throw new Error(`${flag} must be an integer from ${min} to ${max}`);
  return number;
}

function upstreamBase(value, allowRemoteUpstream) {
  const url = allowRemoteUpstream ? new URL(value) : assertLoopbackUrl(value, REMOTE_MESSAGE);
  if (url.protocol !== 'http:' && url.protocol !== 'https:') throw new Error('upstream must be an http or https URL');
  if (url.username || url.password || url.search || url.hash) {
    throw new Error('upstream must not carry credentials, a query or a fragment; pass the key through --key-env');
  }
  return url;
}

export function parseOptions(args) {
  const { values } = parseArgs({
    args,
    options: {
      upstream: { type: 'string' },
      out: { type: 'string' },
      'key-env': { type: 'string', default: KEY_ENV },
      port: { type: 'string', default: '0' },
      'max-exchanges': { type: 'string' },
      'allow-remote-upstream': { type: 'boolean', default: false },
    },
  });
  if (!values.upstream || !values.out) throw new Error(USAGE);
  if (!values.out.endsWith('.jsonl')) throw new Error('--out must name a .jsonl file');
  if (!/^[A-Z_][A-Z0-9_]*$/.test(values['key-env'])) throw new Error('--key-env must be an environment variable name');
  const port = integerFlag(values.port, '--port', 0, 65535);
  const allowRemoteUpstream = values['allow-remote-upstream'];
  upstreamBase(values.upstream, allowRemoteUpstream);
  return {
    upstream: values.upstream,
    out: resolve(values.out),
    keyEnv: values['key-env'],
    port,
    maxExchanges: values['max-exchanges'] === undefined ? Infinity : integerFlag(values['max-exchanges'], '--max-exchanges', 1),
    allowRemoteUpstream,
  };
}

/** 客户端用哪种方式带凭据，就用同一种方式把显式 key 带给上游；客户端自己的凭据和其他请求头从不转发。 */
function forwardHeaders(headers, key) {
  const forwarded = new Headers({ 'accept-encoding': 'identity' });
  for (const name of REQUEST_HEADERS) if (typeof headers[name] === 'string') forwarded.set(name, headers[name]);
  if (/^\s*bearer\s/i.test(headers.authorization ?? '')) forwarded.set('authorization', `Bearer ${key}`);
  for (const name of KEY_HEADERS) if (headers[name] !== undefined) forwarded.set(name, key);
  return forwarded;
}

function parseBody(text) {
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

async function readBody(request) {
  const chunks = [];
  for await (const chunk of request) chunks.push(chunk);
  return Buffer.concat(chunks);
}

/**
 * 启动录制代理。只录 POST（推理请求）；其他方法照常转发但不录，回放时由 Fake 内置处理。
 * 客户端中途断开或上游中断的交换直接丢弃，只计数。
 */
export function startRecorder({ upstream, key, port = 0, maxExchanges = Infinity, allowRemoteUpstream = false }) {
  if (typeof key !== 'string' || key.length < MIN_KEY_LENGTH) {
    throw new Error(`the upstream key must be at least ${MIN_KEY_LENGTH} characters`);
  }
  const base = upstreamBase(upstream, allowRemoteUpstream);
  const prefix = base.pathname.replace(/\/+$/, '');
  const exchanges = [];
  const secrets = new Set([key]);
  const stats = { skipped: 0, aborted: 0, failed: 0 };
  const { promise: done, resolve: finish } = Promise.withResolvers();

  async function relay(request, response) {
    const url = new URL(request.url || '/', `http://${HOST}`);
    for (const value of credentialValues(request.headers, url.searchParams)) secrets.add(value);
    const controller = new AbortController();
    response.once('close', () => {
      if (!response.writableFinished) controller.abort();
    });
    const raw = await readBody(request);
    const target = new URL(`${base.origin}${prefix}${url.pathname}`);
    for (const [name, value] of url.searchParams) target.searchParams.append(name, isSecretParam(name) ? key : value);

    let upstreamResponse;
    try {
      upstreamResponse = await fetch(target, {
        method: request.method,
        headers: forwardHeaders(request.headers, key),
        body: request.method === 'GET' || request.method === 'HEAD' || !raw.length ? undefined : raw,
        redirect: 'manual',
        signal: controller.signal,
      });
    } catch {
      if (controller.signal.aborted) {
        stats.aborted += 1;
        return;
      }
      stats.failed += 1;
      response.writeHead(502, { 'content-type': 'application/json; charset=utf-8' });
      response.end(JSON.stringify({ error: { type: 'recorder_upstream_error', message: 'the recorder could not reach the upstream' } }));
      return;
    }

    const headers = {};
    for (const name of RESPONSE_HEADERS) {
      const value = upstreamResponse.headers.get(name);
      if (value !== null) headers[name] = value;
    }
    response.writeHead(upstreamResponse.status, headers);
    const started = performance.now();
    const elapsed = () => Math.round(performance.now() - started);
    const collector = /^text\/event-stream\b/i.test(headers['content-type'] ?? '') ? createSseCollector() : undefined;
    const decoder = new TextDecoder();
    let text = '';
    try {
      for await (const bytes of upstreamResponse.body ?? []) {
        if (!response.destroyed) response.write(bytes);
        const piece = decoder.decode(bytes, { stream: true });
        if (collector) collector.push(piece, elapsed());
        else text += piece;
      }
      const rest = decoder.decode();
      if (collector) collector.push(rest, elapsed());
      else text += rest;
    } catch {
      if (controller.signal.aborted) stats.aborted += 1;
      else stats.failed += 1;
      response.destroy();
      return;
    }

    if (request.method !== 'POST') {
      stats.skipped += 1;
    } else {
      exchanges.push({
        request: {
          method: request.method, path: url.pathname, query: queryObject(url.searchParams),
          headers: request.headers, body: parseBody(raw.toString('utf8')),
        },
        response: collector
          ? { status: upstreamResponse.status, headers, stream: collector.finish(elapsed()) }
          : { status: upstreamResponse.status, headers, body: parseBody(text) },
      });
    }
    // 等响应完全交给系统后再报告完成，CLI 随后关闭连接时不会截断最后一帧。
    response.end(() => {
      if (exchanges.length >= maxExchanges) finish();
    });
  }

  const server = createServer((request, response) => {
    relay(request, response).catch(() => {
      // 客户端上传途中断开等异常：不录，不让单个请求拖垮录制进程。
      stats.failed += 1;
      response.destroy();
    });
  });

  return new Promise((resolveListen, reject) => {
    server.once('error', reject);
    server.listen(port, HOST, () => {
      const address = server.address();
      resolveListen({
        url: `http://${HOST}:${typeof address === 'object' && address ? address.port : port}`,
        exchanges,
        stats,
        done,
        secrets: () => [...secrets],
        close: () => new Promise((closed) => {
          server.close(() => closed());
          server.closeAllConnections();
        }),
      });
    });
  });
}

/**
 * 脱敏、断言、写入。任何命中都不写录制，只写 `<out>.failed`，内容仅有规则名和 JSON 路径。
 * 成功时原子替换目标文件并清掉过期的 `.failed`。
 */
export function writeCassette(out, exchanges, { secrets }) {
  if (!exchanges.length) throw new Error('no exchanges were recorded; nothing was written');
  const target = resolve(out);
  const failed = `${target}.failed`;
  const cassette = redactExchanges(exchanges);
  const text = serializeCassette(cassette);
  const findings = checkCassette(cassette, { secrets, text });
  mkdirSync(dirname(target), { recursive: true });
  if (findings.length) {
    let report = {
      status: 'failed',
      target: basename(target),
      message: 'redaction check failed; the cassette was not written',
      findings,
    };
    // 报告本身也过一遍检查；万一路径里带出原文，就只保留规则名。
    if (findLeaks(report, { secrets }).length) {
      report = { ...report, findings: findings.map(({ rule }) => ({ rule, path: '<withheld>' })) };
    }
    writeFileSync(failed, `${JSON.stringify(report, null, 2)}\n`);
    return { ok: false, path: failed, findings: report.findings };
  }
  parseCassette(text);
  const temporary = `${target}.${process.pid}.tmp`;
  writeFileSync(temporary, text);
  renameSync(temporary, target);
  rmSync(failed, { force: true });
  return { ok: true, path: target, exchanges: cassette.length };
}

async function main(args) {
  const options = parseOptions(args);
  const home = mkdtempSync(join(tmpdir(), 'metapi-recorder-home-'));
  try {
    const { key, env } = prepareRecorderEnvironment(process.env, { keyEnv: options.keyEnv, home });
    for (const name of Object.keys(process.env)) delete process.env[name];
    Object.assign(process.env, env);
    const recorder = await startRecorder({ ...options, key });
    console.log(`recording on ${recorder.url}`);
    const stopped = new Promise((stop) => {
      process.once('SIGINT', stop);
      process.once('SIGTERM', stop);
    });
    await Promise.race([recorder.done, stopped]);
    await recorder.close();
    const { skipped, aborted, failed } = recorder.stats;
    if (skipped || aborted || failed) {
      console.error(`not recorded: ${skipped} non-POST, ${aborted} aborted, ${failed} upstream failure(s)`);
    }
    const result = writeCassette(options.out, recorder.exchanges, { secrets: recorder.secrets() });
    if (result.ok) {
      console.log(`wrote ${result.exchanges} exchange(s) to ${result.path}`);
    } else {
      console.error(`redaction check failed with ${result.findings.length} finding(s); see ${result.path}`);
      process.exitCode = 1;
    }
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
}

if (import.meta.main) {
  main(process.argv.slice(2)).catch((error) => {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  });
}
