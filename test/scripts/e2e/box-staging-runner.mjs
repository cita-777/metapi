// Box-staging e2e runner. Filter with --tag so one PR can run its subset.
// Tokens are read from AUTH_TOKEN and PROXY_TOKEN and are never printed.
import { createHash, randomUUID } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { clientRequest } from '../../fixtures/clients/index.mjs';
import { assertLoopbackUrl } from '../loopback-url.mjs';

const DEFAULT_CASES = fileURLToPath(new URL('../../fixtures/e2e/cases.json', import.meta.url));

export function loadCases(file) {
  const parsed = JSON.parse(readFileSync(file, 'utf8'));
  if (!Array.isArray(parsed.cases)) throw new Error('case file is missing a cases array');
  return parsed;
}

export function selectCases(cases, tags) {
  if (!tags.length) return cases;
  const wanted = new Set(tags);
  return cases.filter((item) => (item.tags || []).some((tag) => wanted.has(tag)));
}

function stepsOf(testCase) {
  if (Array.isArray(testCase.steps) && testCase.steps.length > 0) return testCase.steps;
  return [testCase];
}

function tokenFor(auth, env) {
  if (auth === 'admin') {
    if (!env.AUTH_TOKEN) throw new Error('AUTH_TOKEN is required');
    return env.AUTH_TOKEN;
  }
  if (auth === 'proxy') {
    if (!env.PROXY_TOKEN) throw new Error('PROXY_TOKEN is required');
    return env.PROXY_TOKEN;
  }
  return '';
}

function checkChatStream(text, contentType, expectedContent) {
  if (contentType?.split(';')[0].trim().toLowerCase() !== 'text/event-stream') {
    return 'expected an SSE content type';
  }
  const frames = text.replaceAll('\r\n', '\n').replaceAll('\r', '\n').split('\n\n');
  if (frames.pop()?.trim()) return 'SSE stream ended with an incomplete event';
  const events = frames.flatMap((frame) => {
    const data = frame.split('\n').filter((line) => line.startsWith('data:'));
    return data.length ? [data.map((line) => line.slice(5).trimStart()).join('\n')] : [];
  });
  const done = events.pop();
  if (done !== '[DONE]') return 'SSE stream is missing the final [DONE] event';
  const choices = [];
  try {
    for (const event of events) {
      const chunk = JSON.parse(event);
      if (chunk?.object !== 'chat.completion.chunk' || !Array.isArray(chunk.choices)) {
        return 'expected a chat completion chunk in the SSE stream';
      }
      choices.push(...chunk.choices);
    }
  } catch {
    return 'invalid JSON in an SSE data event';
  }
  const firstChoice = choices.filter((choice) => choice?.index === 0);
  const content = firstChoice.map((choice) => choice.delta?.content ?? '').join('');
  if (content !== expectedContent || firstChoice.at(-1)?.finish_reason !== 'stop') {
    return 'SSE stream did not return the expected content and stop reason';
  }
  return null;
}

function checkResponse(response, expectSpec, billingClientId) {
  if (!expectSpec) return null;
  if (expectSpec.status != null && response.status !== expectSpec.status) {
    return `status ${response.status}`;
  }
  if (expectSpec.vary) {
    const fields = response.headers?.get('vary')?.toLowerCase().split(/\s*,\s*/);
    if (!fields?.includes(expectSpec.vary.toLowerCase())) return 'response Vary did not include the expected field';
  }
  if (expectSpec.bodyIncludes && !response.text.includes(expectSpec.bodyIncludes)) {
    return 'response body did not include the expected text';
  }
  if (expectSpec.chatStream) {
    return checkChatStream(response.text, response.headers?.get('content-type'), expectSpec.chatStream.content);
  }
  if (expectSpec.chatUsage || expectSpec.billingLog || expectSpec.latestProxyLog) {
    let body;
    try {
      body = JSON.parse(response.text);
    } catch {
      return 'expected a JSON response containing usage';
    }
    if (expectSpec.chatUsage && !Object.entries(expectSpec.chatUsage).every(([key, value]) => body?.usage?.[key] === value)) {
      return 'chat response did not contain the expected token usage';
    }
    if (expectSpec.billingLog) {
      const logs = Array.isArray(body?.result?.data?.items) ? body.result.data.items : [];
      const entries = logs.filter((item) => item?.clientAppId === billingClientId);
      if (entries.length !== 1) return 'expected exactly one proxy log for this request';
      const entry = entries[0];
      const hasExplicitCost = Object.prototype.hasOwnProperty.call(expectSpec.billingLog, 'estimatedCost');
      const matchesFields = Object.entries(expectSpec.billingLog).every(([key, value]) => (
        key === 'errorMessageIncludes'
          ? typeof entry.errorMessage === 'string' && entry.errorMessage.includes(String(value))
          : entry[key] === value
      ));
      const validCost = hasExplicitCost
        ? entry.estimatedCost === expectSpec.billingLog.estimatedCost
        : Number.isFinite(entry.estimatedCost) && entry.estimatedCost > 0;
      if (!matchesFields || !validCost) {
        return 'proxy log did not record the expected billing data';
      }
    }
    if (expectSpec.latestProxyLog) {
      const logs = Array.isArray(body?.result?.data?.items) ? body.result.data.items : [];
      const entries = logs.filter((item) => item?.clientAppId === billingClientId);
      if (entries.length === 0) return 'expected at least one proxy log for this request';
      const latest = entries.reduce((best, item) => ((item?.id ?? 0) > (best?.id ?? 0) ? item : best), entries[0]);
      const { errorMessageIncludes, errorMessageExcludes, ...exactFields } = expectSpec.latestProxyLog;
      if (!Object.entries(exactFields).every(([key, value]) => latest[key] === value)
        || (errorMessageIncludes && !String(latest.errorMessage ?? '').includes(errorMessageIncludes))
        || (errorMessageExcludes && String(latest.errorMessage ?? '').includes(errorMessageExcludes))) {
        return 'latest proxy log did not record the expected failure data';
      }
    }
  }
  return null;
}

export function assertLoopbackBase(base) {
  assertLoopbackUrl(base, 'e2e runner only accepts a loopback --base');
}

export async function executeCases(cases, { base, env = process.env, fetchImpl = fetch, billingWaitMs = 5_000, billingPollMs = 100 } = {}) {
  assertLoopbackBase(base);
  if (cases.length === 0) throw new Error('no e2e cases selected');
  const results = [];
  for (const testCase of cases) {
    const start = performance.now();
    const result = { id: testCase.id, tags: testCase.tags ?? [], ok: true, detail: '' };
    try {
      const steps = stepsOf(testCase);
      const billingClientId = steps.some((step) => step.expect?.billingLog || step.expect?.latestProxyLog)
        ? `metapi-staging-${randomUUID()}`
        : null;
      for (const step of steps) {
        const token = tokenFor(step.auth || 'none', env);
        const request = step.sample ? clientRequest(step.sample, step.model, token) : step;
        const headers = step.sample ? request.headers : { accept: '*/*', ...(token && { authorization: `Bearer ${token}` }) };
        if (billingClientId && step.auth === 'proxy') {
          headers['x-openai-client-user-agent'] = billingClientId;
        }
        const checkLogs = step.expect?.billingLog || step.expect?.latestProxyLog;
        let body = request.body;
        if (body instanceof FormData) {
          if (billingClientId && checkLogs) body.set('clientAppId', billingClientId);
        } else {
          if (billingClientId && checkLogs) body = { ...body, clientAppId: billingClientId };
          if (body !== undefined) {
            headers['content-type'] = 'application/json';
            body = JSON.stringify(body);
          }
        }
        const url = assertLoopbackUrl(`${base}${request.path}`, 'e2e case must use a loopback URL');
        const deadline = Date.now() + billingWaitMs;
        let failure;
        do {
          const response = await fetchImpl(url.href, { redirect: 'error', method: request.method || 'GET', headers, body });
          const text = typeof response.text === 'function' ? await response.text() : String(response.body ?? '');
          failure = checkResponse({ status: response.status, headers: response.headers, text }, step.expect, billingClientId);
          let rowsMissing = false;
          if (checkLogs && response.status === 200 && request.path === '/api/trpc/usage.page') {
            try { const payload = JSON.parse(text)?.result?.data; rowsMissing = Array.isArray(payload?.items) && !payload.items.some((row) => row.clientAppId === billingClientId); } catch { /* 格式错误直接失败。 */ }
          }
          if (!rowsMissing || Date.now() >= deadline) break;
          await new Promise((resolve) => setTimeout(resolve, Math.min(billingPollMs, Math.max(0, deadline - Date.now()))));
        } while (true);
        if (failure) {
          result.ok = false;
          result.detail = failure;
          break;
        }
      }
    } catch (error) {
      result.ok = false;
      // 网络异常可能携带完整请求头或环境，不能原样写入日志或报告。
      result.detail = ['AUTH_TOKEN is required', 'PROXY_TOKEN is required', 'e2e case must use a loopback URL'].includes(error?.message)
        ? error.message : 'request failed';
    }
    result.durationMs = Math.round(performance.now() - start);
    results.push(result);
  }
  return results;
}

export function buildReport(results, startedAt, finishedAt) {
  const passed = results.filter((result) => result.ok).length;
  return {
    runnerSha256: createHash('sha256').update(readFileSync(new URL(import.meta.url))).digest('hex'),
    startedAt,
    finishedAt,
    summary: { total: results.length, passed, failed: results.length - passed },
    cases: results.map(({ id, tags, ok, durationMs, detail }) => ({
      id, tags, status: ok ? 'passed' : 'failed', durationMs, failureReason: ok ? null : detail,
    })),
  };
}

function parseArgs(argv) {
  const options = {
    cases: DEFAULT_CASES,
    tags: [],
    base: '',
    report: '',
    list: false,
  };
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--cases') options.cases = resolve(argv[++index]);
    else if (arg === '--report') {
      const path = argv[++index];
      if (!path || path.startsWith('--')) throw new Error('--report requires a path');
      options.report = resolve(path);
    }
    else if (arg === '--base') options.base = argv[++index];
    else if (arg === '--list') options.list = true;
    else if (arg === '--tag') {
      for (const tag of String(argv[++index] || '').split(',')) {
        if (tag.trim()) options.tags.push(tag.trim());
      }
    } else throw new Error(`unknown argument: ${arg}`);
  }
  return options;
}

function formatList(cases) {
  return cases.map((item) => `${item.id}\t${(item.tags || []).join(',')}\t${item.title || ''}`).join('\n');
}

const isMain = process.argv[1]
  && resolve(fileURLToPath(import.meta.url)) === resolve(process.argv[1]);

if (isMain) {
  Promise.resolve().then(async () => {
    const options = parseArgs(process.argv.slice(2));
    if (options.base) assertLoopbackBase(options.base);
    const catalog = loadCases(options.cases);
    const selected = selectCases(catalog.cases, options.tags);
    if (selected.length === 0) throw new Error('no e2e cases selected');
    if (options.list || !options.base) {
      console.log(formatList(selected));
      console.log(`${selected.length} case(s)`);
      return;
    }
    const startedAt = new Date().toISOString();
    const results = await executeCases(selected, { base: options.base });
    if (options.report) {
      const report = buildReport(results, startedAt, new Date().toISOString());
      mkdirSync(dirname(options.report), { recursive: true });
      writeFileSync(options.report, JSON.stringify(report, null, 2) + '\n');
    }
    for (const result of results) {
      console.log(`${result.ok ? 'PASS' : 'FAIL'} ${result.id}${result.detail ? ` ${result.detail}` : ''}`);
    }
    process.exitCode = results.every((result) => result.ok) ? 0 : 1;
  }).catch((error) => {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  });
}
