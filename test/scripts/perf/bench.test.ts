import { createTempDir } from '../../../src/server/test-fixtures/tempDir.js';
import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { parseBenchArgs, compareResults, isLatencyRegression, median, runBench as measureBench } from './bench.mjs';

function listen(): Promise<{ url: string; close: () => Promise<void> }> {
  const server = createServer((_request, response) => {
    response.writeHead(200, { 'content-type': 'application/json' });
    response.end('{}');
  });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      const port = typeof address === 'object' && address ? address.port : 0;
      resolve({
        url: `http://127.0.0.1:${port}`,
        close: () => new Promise((done, fail) => server.close((error) => (error ? fail(error) : done()))),
      });
    });
  });
}

function runBench(args: string[], env: NodeJS.ProcessEnv): Promise<{ status: number | null; output: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, args, { env });
    let output = '';
    child.stdout.on('data', (chunk) => { output += chunk; });
    child.stderr.on('data', (chunk) => { output += chunk; });
    child.on('error', reject);
    child.on('close', (status) => resolve({ status, output }));
  });
}

describe('latency bench', () => {
  it('takes the median and flags only when slower by more than 20% and more than 1ms', () => {
    expect(median([3, 1, 2])).toBe(2);
    expect(median([300, 100])).toBe(200);
    expect(isLatencyRegression(12, 10)).toBe(false);
    expect(isLatencyRegression(11, 10)).toBe(false);
    expect(isLatencyRegression(11.1, 10)).toBe(false);
    expect(isLatencyRegression(2, 1)).toBe(false);
    expect(isLatencyRegression(3.0001, 2)).toBe(true);
    expect(isLatencyRegression(13, 10)).toBe(true);
  });

  it('alternates three single-sample rounds per instance and compares their unrounded medians', async () => {
    const candidate = 'http://127.0.0.1:4100';
    const baseline = 'http://127.0.0.1:4200';
    const measurements = [
      [2, 4], [1, 1],
      [200, 240], [3.0001, 4.8],
      [1, 2], [6, 7],
    ];
    const visited: string[] = [];
    const outcome = await measureBench({
      base: candidate, alternate: baseline, rounds: 3, samples: 1, warmup: 0, concurrency: [1],
    }, async (url: string, options: { rounds: number }) => {
      expect(options.rounds).toBe(1);
      const [p50, p95] = measurements[visited.length];
      visited.push(url);
      return { 'GET / c=1': { p50, p95, rounds: [[p50, p95]] } };
    });
    expect(visited).toEqual([baseline, candidate, baseline, candidate, baseline, candidate]);
    expect(outcome.current['GET / c=1']).toEqual({ p50: 3.0001, p95: 4.8, rounds: [[1, 1], [3.0001, 4.8], [6, 7]] });
    expect(outcome.baseline?.['GET / c=1']).toEqual({ p50: 2, p95: 4, rounds: [[2, 4], [200, 240], [1, 2]] });
    const comparison = compareResults(outcome.current, outcome.baseline);
    expect(comparison.flagged).toBe(1);
    expect(comparison.lines[0]).toContain('regression p50');
    expect(() => compareResults(outcome.current, {})).toThrow(/baseline is missing/);
  });

  it('compares dashboard summaries with saved dashboard measurements at the same concurrency', () => {
    const current = {
      'GET /api/trpc/dashboard.summary c=1': { p50: 10, p95: 20 },
      'GET /api/trpc/dashboard.summary c=10': { p50: 30, p95: 40 },
    };
    const baseline = {
      'GET /api/stats/dashboard c=1': { p50: 5, p95: 20 },
      'GET /api/stats/dashboard c=10': { p50: 30, p95: 40 },
    };
    const comparison = compareResults(current, baseline);
    expect(comparison.flagged).toBe(1);
    expect(comparison.lines[0]).toContain('GET /api/trpc/dashboard.summary c=1:');
    expect(comparison.lines[0]).toContain('regression p50');
    expect(compareResults(current, { ...baseline, ...current }).flagged).toBe(0);
  });

  it('rejects unrelated or invalid baselines without falling back from an invalid exact key', () => {
    const key = 'GET /api/trpc/dashboard.summary c=1';
    const oldKey = 'GET /api/stats/dashboard c=1';
    const metrics = { p50: 10, p95: 20 };
    const current = { [key]: metrics };
    expect(() => compareResults(current, { 'GET /api/stats/dashboard c=10': metrics })).toThrow(/missing a positive p50/);
    expect(() => compareResults({ 'GET /api/sites c=1': metrics }, { [oldKey]: metrics })).toThrow(/missing a positive p50/);
    expect(() => compareResults(current, { [oldKey]: { ...metrics, p95: 0 } })).toThrow(/missing a positive p95/);
    expect(() => compareResults(current, { [key]: null, [oldKey]: metrics })).toThrow(/missing a positive p50/);
  });

  it('does not print AUTH_TOKEN', async () => {
    const server = await listen();
    const token = 'bench-token-should-not-appear';
    const out = join(createTempDir('metapi-bench-'), 'out.json');
    try {
      const result = await runBench([
        fileURLToPath(new URL('./bench.mjs', import.meta.url)),
        '--rounds', '1',
        '--n', '2',
        '--warmup', '0',
        '--concurrency', '1',
        '--out', out,
        server.url,
      ], { ...process.env, AUTH_TOKEN: token });
      expect(result.status, result.output).toBe(0);
      expect(result.output).not.toContain(token);
      expect(result.output).toContain('GET /');
      expect(JSON.parse(readFileSync(out, 'utf8'))['GET / c=1'].p50).toEqual(expect.any(Number));
    } finally {
      await server.close();
    }
  });

  it('rejects a non-loopback base and alternate before any fetch', async () => {
    const original = globalThis.fetch;
    let calls = 0;
    globalThis.fetch = async () => {
      calls += 1;
      throw new Error('unexpected fetch');
    };
    const options = { rounds: 1, samples: 1, warmup: 0, concurrency: [1] };
    try {
      await expect(measureBench({ ...options, base: 'https://example.com' })).rejects.toThrow(/loopback --base/);
      await expect(measureBench({
        ...options,
        base: 'http://127.0.0.1:4100',
        alternate: 'https://example.com',
      })).rejects.toThrow(/loopback --alternate/);
      expect(calls).toBe(0);
    } finally {
      globalThis.fetch = original;
    }
  });
});

it.each(['--compare', '--out', '--rounds', '--n', '--warmup', '--alternate', '--concurrency'])('rejects missing values for %s', (option) => {
  expect(() => parseBenchArgs([option])).toThrow('requires a value');
  expect(() => parseBenchArgs([option, '--rounds', '3'])).toThrow('requires a value');
});
