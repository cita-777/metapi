import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { load } from 'js-yaml';
import { describe, expect, it } from 'vitest';

type Step = { id?: string; with?: { filters?: string } };
type Workflow = { on: { push: { paths: string[] } }; jobs: Record<string, { steps: Step[] }> };

const readWorkflow = (name: string) =>
  load(readFileSync(resolve(process.cwd(), '.github/workflows', name), 'utf8')) as Workflow;

describe('docs workflows', () => {
  it('builds docs before merge for every path that triggers the Pages build', () => {
    const pagesPaths = readWorkflow('docs-pages.yml').on.push.paths;
    const filter = readWorkflow('ci.yml').jobs.changes.steps.find((step) => step.id === 'filter');
    const { docs } = load(filter?.with?.filters ?? '') as { docs: string[] };
    expect(pagesPaths.length).toBeGreaterThan(0);
    expect(docs).toEqual(expect.arrayContaining(pagesPaths));
  });
});
