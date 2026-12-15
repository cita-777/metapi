import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { load } from 'js-yaml';
import { parseOptions } from '../../test/scripts/e2e/run-proxy-e2e.mjs';

type Step = { uses?: string; run?: string; with?: Record<string, string> };
type Job = { name: string; if?: string; needs?: string[]; steps: Step[] };
const ciWorkflow = readFileSync(resolve(process.cwd(), '.github/workflows/ci.yml'), 'utf8');
const { jobs } = load(ciWorkflow) as { jobs: Record<string, Job> };

describe('harness workflows', () => {
  it('always evaluates every other CI job exactly once in the required gate', () => {
    const gate = jobs.required;
    expect(gate.name).toBe('All required checks pass');
    expect(gate.if).toBe('always()');
    expect(gate.needs?.toSorted()).toEqual(Object.keys(jobs).filter((id) => id !== 'required').sort());
    expect(gate.steps).toContainEqual(expect.objectContaining({
      run: 'node test/scripts/ci/required-checks-gate.mjs',
      env: { NEEDS_JSON: '${{ toJSON(needs) }}' },
    }));
  });

  it.each(['required', 'e2e-proxy'])('uses the shared Node version in %s', (id) => {
    const setup = jobs[id].steps.find((step) => step.uses?.startsWith('actions/setup-node@'));
    expect(setup?.with?.['node-version']).toBe('${{ env.NODE_VERSION }}');
  });

  it('runs the local proxy suite and always uploads its default report for seven days', () => {
    const { steps } = jobs['e2e-proxy'];
    expect(steps.some((step) => step.run === 'npm run e2e:proxy')).toBe(true);
    const upload = steps.find((step) => step.uses?.startsWith('actions/upload-artifact@'));
    expect(upload).toMatchObject({ if: 'always()', with: { 'retention-days': 7 } });
    expect(resolve(upload!.with!.path)).toBe(parseOptions([]).report);
  });

  it('keeps repo drift checks wired into ci and scheduled reporting', () => {
    const driftWorkflow = readFileSync(resolve(process.cwd(), '.github/workflows/harness-drift-report.yml'), 'utf8');

    expect(ciWorkflow).toContain('name: Repo Drift Check');
    expect(ciWorkflow).toContain('npm run repo:drift-check');
    expect(ciWorkflow).toContain('name: Test Core');
    expect(ciWorkflow).toContain('name: Build Web');
    expect(ciWorkflow).toContain('name: Typecheck');

    expect(driftWorkflow).toContain('schedule:');
    expect(driftWorkflow).toContain('workflow_dispatch:');
    expect(driftWorkflow).toContain('npm run repo:drift-check -- --format markdown --output tmp/repo-drift-report.md --report-only');
    expect(driftWorkflow).toMatch(/actions\/upload-artifact@[0-9a-f]{40}\s+# v\d+/);
    expect(driftWorkflow).toContain('repo-drift-report');
  });
});
