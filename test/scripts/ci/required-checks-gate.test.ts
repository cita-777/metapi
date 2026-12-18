import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { checkRequiredJobs } from './required-checks-gate.mjs';

describe('required checks gate', () => {
  it.each([
    ['success'], ['skipped'], ['success', 'skipped'],
  ])('allows %s and any other passing jobs', (...results) => {
    const needs = results.map((result, i) => [`job-${i}`, { result }]);
    expect(() => checkRequiredJobs(JSON.stringify(Object.fromEntries(needs)))).not.toThrow();
  });

  it.each(['failure', 'cancelled', 'unknown', undefined])('rejects a %s job in a mixed set', (result) => {
    const needs = { docs: { result: 'skipped' }, build: { result: 'success' }, test: { result } };
    expect(() => checkRequiredJobs(JSON.stringify(needs))).toThrow(/test:/);
  });

  it.each([undefined, '', '   ', '{}', '[]', 'null', 'false', '{'])('rejects empty or malformed needs: %s', (input) => {
    expect(() => checkRequiredJobs(input)).toThrow();
  });

  it('returns a nonzero exit and names every failing job without dumping outputs', () => {
    const script = fileURLToPath(new URL('./required-checks-gate.mjs', import.meta.url));
    const needs = { qa: { result: 'failure', outputs: { info: 'unused' } }, e2e: { result: 'cancelled' } };
    const result = spawnSync(process.execPath, [script], {
      encoding: 'utf8', env: { NEEDS_JSON: JSON.stringify(needs) },
    });
    expect(result.status).toBe(1);
    expect(result.stderr).toContain('qa: failure');
    expect(result.stderr).toContain('e2e: cancelled');
    expect(result.stderr).not.toContain('unused');
  });
});
