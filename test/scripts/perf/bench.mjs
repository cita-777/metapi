// 计算各实例的延迟中位数，--alternate 按轮交替测量基准和候选实例。
// AUTH_TOKEN is read from the environment and never printed.
// A latency regression is flagged only when a sample is slower by more than 20% and more than 1ms.
import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { assertLoopbackUrl } from '../loopback-url.mjs';

export function median(values) {
  const sorted = [...values].sort((left, right) => left - right);
  const middle = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 0 ? (sorted[middle - 1] + sorted[middle]) / 2 : sorted[middle];
}

export function percentile(sorted, p) {
  return sorted[Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1)];
}

export function isLatencyRegression(current, baseline) {
  if (!Number.isFinite(current) || !Number.isFinite(baseline) || baseline <= 0) return false;
  const delta = current - baseline;
  return delta > 1 && current > baseline * 1.2;
}

export function alternatePasses(rounds = 3) {
  return Array.from({ length: rounds }, () => ['baseline', 'candidate']).flat();
}

function summarizeRounds(rounds) {
  return {
    p50: median(rounds.map(([p50]) => p50)),
    p95: median(rounds.map(([, p95]) => p95)),
    rounds,
  };
}

function readOption(argv, name, fallback) {
  const index = argv.indexOf(name);
  if (index < 0) return fallback;
  const value = argv[index + 1];
  if (!value || value.startsWith('--')) throw new Error(`${name} requires a value`);
  argv.splice(index, 2);
  return value;
}

export function parseBenchArgs(argv) {
  const args = [...argv];
  const rounds = Number(readOption(args, '--rounds', 3));
  const samples = Number(readOption(args, '--n', 200));
  const warmup = Number(readOption(args, '--warmup', 20));
  const out = readOption(args, '--out', '');
  const compare = readOption(args, '--compare', '');
  const alternate = readOption(args, '--alternate', '');
  const concurrency = String(readOption(args, '--concurrency', '1,10'))
    .split(',')
    .map((item) => Number(item.trim()))
    .filter((item) => Number.isInteger(item) && item > 0);
  const base = args[0] || 'http://127.0.0.1:4100';
  if (!Number.isInteger(rounds) || rounds < 1) throw new Error('--rounds must be a positive integer');
  if (!Number.isInteger(samples) || samples < 1) throw new Error('--n must be a positive integer');
  if (!Number.isInteger(warmup) || warmup < 0) throw new Error('--warmup must be a non-negative integer');
  if (concurrency.length === 0) throw new Error('--concurrency must list positive integers');
  return { rounds, samples, warmup, out, compare, alternate, concurrency, base };
}

function authHeaders() {
  const token = process.env.AUTH_TOKEN;
  if (!token) throw new Error('AUTH_TOKEN is required');
  return { Authorization: `Bearer ${token}` };
}

function targets() {
  return [
    ['GET /', '/', null],
    ['GET /api/sites', '/api/sites', 'admin'],
    ['GET /api/trpc/dashboard.summary', '/api/trpc/dashboard.summary', 'admin'],
  ];
}

export async function measureOnce(base, path, headers, { samples, warmup, concurrency }) {
  const requestHeaders = { ...headers, connection: 'close' };
  for (let index = 0; index < warmup; index += 1) {
    const response = await fetch(base + path, { headers: requestHeaders, redirect: 'error' });
    await response.arrayBuffer();
  }
  const latencies = [];
  let bad = 0;
  let next = 0;
  await Promise.all(Array.from({ length: concurrency }, async () => {
    while (next < samples) {
      next += 1;
      const started = performance.now();
      const response = await fetch(base + path, { headers: requestHeaders, redirect: 'error' });
      await response.arrayBuffer();
      if (response.status !== 200) bad += 1;
      latencies.push(performance.now() - started);
    }
  }));
  if (bad) throw new Error(`${path} returned ${bad} non-200 responses`);
  latencies.sort((left, right) => left - right);
  return { p50: percentile(latencies, 50), p95: percentile(latencies, 95) };
}

export function assertLoopbackBase(base) {
  assertLoopbackUrl(base, 'bench only accepts a loopback --base');
}

export async function measureBase(base, options) {
  assertLoopbackBase(base);
  const headersFor = (kind) => (kind === 'admin' ? authHeaders() : {});
  const result = {};
  for (const concurrency of options.concurrency) {
    for (const [name, path, kind] of targets()) {
      const rounds = [];
      for (let round = 0; round < options.rounds; round += 1) {
        const { p50, p95 } = await measureOnce(base, path, headersFor(kind), { ...options, concurrency });
        rounds.push([p50, p95]);
      }
      result[`${name} c=${concurrency}`] = summarizeRounds(rounds);
    }
  }
  return result;
}

function baselineMeasurement(baseline, key) {
  if (!baseline || Object.hasOwn(baseline, key)) return baseline?.[key];
  const dashboard = /^GET \/api\/trpc\/dashboard\.summary c=([1-9]\d*)$/.exec(key);
  return dashboard ? baseline[`GET /api/stats/dashboard c=${dashboard[1]}`] : undefined;
}

export function compareResults(current, baseline) {
  const lines = [];
  let flagged = 0;
  for (const [key, value] of Object.entries(current)) {
    let line = `${key}: p50=${value.p50.toFixed(2)}ms p95=${value.p95.toFixed(2)}ms`;
    if (baseline !== null) {
      const base = baselineMeasurement(baseline, key);
      for (const metric of ['p50', 'p95']) {
        if (!Number.isFinite(base?.[metric]) || base[metric] <= 0) {
          throw new Error(`baseline is missing a positive ${metric} measurement for ${key}`);
        }
        if (!isLatencyRegression(value[metric], base[metric])) continue;
        flagged += 1;
        const delta = value[metric] - base[metric];
        const ratio = (delta / base[metric]) * 100;
        line += ` [regression ${metric} +${ratio.toFixed(0)}% / +${delta.toFixed(2)}ms]`;
      }
    }
    lines.push(line);
  }
  return { lines, flagged };
}

function combinePasses(passes) {
  return Object.fromEntries(Object.keys(passes[0]).map((key) => [
    key, summarizeRounds(passes.flatMap((pass) => pass[key].rounds)),
  ]));
}

export async function runBench(options, measure = measureBase) {
  assertLoopbackBase(options.base);
  if (options.alternate) {
    assertLoopbackUrl(options.alternate, 'bench only accepts a loopback --alternate');
  }
  if (!options.alternate) {
    const current = await measure(options.base, options);
    const baseline = options.compare ? JSON.parse(readFileSync(options.compare, 'utf8')) : null;
    if (options.compare && !baseline) throw new Error('expected a benchmark report in --compare');
    return { current, baseline, passes: ['candidate'] };
  }
  const measured = { baseline: [], candidate: [] };
  const passes = alternatePasses(options.rounds);
  for (const role of passes) {
    const url = role === 'baseline' ? options.alternate : options.base;
    measured[role].push(await measure(url, { ...options, rounds: 1 }));
  }
  return {
    current: combinePasses(measured.candidate),
    baseline: combinePasses(measured.baseline),
    passes,
  };
}

function printReport(comparison, { compared }) {
  for (const line of comparison.lines) console.log(line);
  if (!compared) return 0;
  if (comparison.flagged) {
    console.log(`flagged ${comparison.flagged} (slower by more than 20% and more than 1ms)`);
    return 2;
  }
  console.log('no regression over the threshold (more than 20% and more than 1ms)');
  return 0;
}

const isMain = process.argv[1]
  && resolve(fileURLToPath(import.meta.url)) === resolve(process.argv[1]);

if (isMain) {
  Promise.resolve().then(async () => {
    const options = parseBenchArgs(process.argv.slice(2));
    const outcome = await runBench(options);
    const comparison = compareResults(outcome.current, outcome.baseline);
    if (options.out) writeFileSync(options.out, JSON.stringify(outcome.current, null, 2));
    if (options.alternate) console.log(`passes: ${outcome.passes.join(' -> ')}`);
    process.exitCode = printReport(comparison, { compared: Boolean(outcome.baseline) });
  }).catch((error) => {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  });
}
