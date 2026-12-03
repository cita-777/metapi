import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { load } from 'js-yaml';
import { describe, expect, it, vi } from 'vitest';

type Step = { name: string; id?: string; uses?: string; if?: string; with?: Record<string, string>; env?: Record<string, string> };
const source = readFileSync(resolve(process.cwd(), '.github/workflows/labeler.yml'), 'utf8');
const workflow = load(source) as { on: unknown; jobs: { 'apply-labels': { if: string; steps: Step[] } } };
const job = workflow.jobs['apply-labels'];
const resolveStep = job.steps.find((step) => step.id === 'pull')!;
const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;

async function selectPull(options: { event?: string; associated?: number[]; pulls?: Array<{ number: number; state?: string; sha?: string; repository?: number }> } = {}) {
  const sha = 'a'.repeat(40);
  const pulls = options.pulls ?? [{ number: 622 }];
  const repository = { id: 123 };
  const github = {
    rest: {
      repos: { get: vi.fn(async () => ({ data: repository })), listPullRequestsAssociatedWithCommit: vi.fn() },
      pulls: { get: vi.fn(async ({ pull_number }: { pull_number: number }) => {
        const pull = pulls.find(({ number }) => number === pull_number);
        if (!pull) throw Object.assign(new Error('Not Found'), { status: 404 });
        return { data: { number: pull.number, state: pull.state ?? 'open', head: { sha: pull.sha ?? sha }, base: { repo: { id: pull.repository ?? repository.id } } } };
      }) },
    },
    paginate: vi.fn(async () => pulls.map(({ number }) => ({ number }))),
  };
  const outputs: Record<string, string> = {};
  const core = { setOutput: (key: string, value: string) => { outputs[key] = value; }, info: vi.fn() };
  const context = { repo: { owner: 'cita-777', repo: 'metapi' }, payload: { workflow_run: {
    event: options.event ?? 'pull_request', head_sha: sha,
    pull_requests: (options.associated ?? [622]).map((number) => ({ number })),
  } } };
  await new AsyncFunction('github', 'context', 'core', resolveStep.with!.script)(github, context, core);
  return { github, outputs, core };
}

describe('trusted PR label workflow', () => {
  it('uses completed CI metadata and never checks out PR code or downloads artifacts', () => {
    expect(workflow.on).toEqual({ workflow_run: { workflows: ['CI'], types: ['completed'] } });
    expect(job.if).toBe("github.event.workflow_run.event == 'pull_request'");
    expect(source).not.toMatch(/pull_request_target:|actions\/checkout@|actions\/download-artifact@|\brun:/);
    const area = job.steps.find((step) => step.name === 'Apply area labels')!;
    expect(area.uses).toBe('actions/labeler@bf12e9b00b37c5c0ca2b87b79b2daf7891dbda13');
    expect(area.with?.['pr-number']).toBe('${{ steps.pull.outputs.pr-number }}');
    const size = job.steps.find((step) => step.name === 'Apply size label')!;
    expect(size.env?.PR_NUMBER).toBe('${{ steps.pull.outputs.pr-number }}');
    expect(size.with?.script).not.toContain('context.payload.pull_request');
  });

  it('re-fetches and selects an open PR only for the current CI head and base repository', async () => {
    const { outputs, github } = await selectPull();
    expect(outputs['pr-number']).toBe('622');
    expect(github.rest.pulls.get).toHaveBeenCalledWith({ owner: 'cita-777', repo: 'metapi', pull_number: 622 });
  });

  it.each([
    { number: 622, state: 'closed' },
    { number: 622, sha: 'b'.repeat(40) },
    { number: 622, repository: 999 },
  ])('ignores a closed, superseded or foreign PR: %j', async (pull) => {
    expect((await selectPull({ pulls: [pull] })).outputs['pr-number']).toBe('');
  });

  it('resolves a fork run with no attached PR through commit association', async () => {
    const { outputs, github } = await selectPull({ associated: [] });
    expect(outputs['pr-number']).toBe('622');
    expect(github.paginate).toHaveBeenCalledWith(github.rest.repos.listPullRequestsAssociatedWithCommit,
      { owner: 'cita-777', repo: 'metapi', commit_sha: 'a'.repeat(40), per_page: 100 });
  });

  it('does nothing for push runs or ambiguous associations', async () => {
    const push = await selectPull({ event: 'push' });
    expect(push.outputs['pr-number']).toBe('');
    expect(push.github.rest.repos.get).not.toHaveBeenCalled();
    expect((await selectPull({ associated: [622, 624], pulls: [{ number: 622 }, { number: 624 }] })).outputs['pr-number']).toBe('');
  });
});
