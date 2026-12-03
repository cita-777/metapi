import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { evaluateActionUses, parseUsesValues } from './action-uses-guard.mjs';

const sha = 'a'.repeat(40);
const script = fileURLToPath(new URL('./action-uses-guard.mjs', import.meta.url));
let root: string;

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), 'metapi-uses-'));
});

afterEach(() => {
  rmSync(root, { recursive: true, force: true });
});

function writeWorkflow(root: string, source: string) {
  const dir = join(root, '.github', 'workflows');
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, 'ci.yml'), source);
}

describe('action uses guard', () => {
  it('reads concrete uses fields in steps and reusable jobs across YAML styles', () => {
    expect(parseUsesValues(`
      jobs:
        build:
          steps:
            # uses: actions/checkout@wrong
            - uses: actions/checkout@${sha} # v7
            - "uses": './.github/actions/local'
            - {name: "Use node", 'uses': actions/setup-node@v7}
            - uses: >-
                org/some-action@v2
            - uses: &action actions/checkout@v7
            - uses: *action
            - run: |
                uses: org/unrelated@v4
            - run: script
              env: {uses: org/env-only@v1}
        reuse: {"uses": "org/ci/.github/workflows/publish.yml@v2"}
    `)).toEqual([
      `actions/checkout@${sha}`,
      './.github/actions/local',
      'actions/setup-node@v7',
      'org/some-action@v2',
      'actions/checkout@v7',
      'actions/checkout@v7',
      'org/ci/.github/workflows/publish.yml@v2',
    ]);
  });

  it('accepts a 40-character SHA and a local action, and rejects a floating tag when enforced', () => {
    writeWorkflow(root, `jobs:\n  test:\n    steps:\n      - uses: actions/checkout@${sha}\n      - uses: ./.github/actions/local\n`);
    expect(evaluateActionUses({ root, enforce: true }).exitCode).toBe(0);

    writeWorkflow(root, 'jobs:\n  test:\n    steps:\n      - uses: actions/checkout@v7\n');
    const floating = evaluateActionUses({ root, enforce: true });
    expect(floating.exitCode).toBe(1);
    expect(floating.floating[0].value).toBe('actions/checkout@v7');
    expect(evaluateActionUses({ root, enforce: false }).exitCode).toBe(0);
  });

  it('warns and exits successfully by default when a workflow uses a floating tag', () => {
    writeWorkflow(root, 'jobs:\n  test:\n    steps:\n      - uses: actions/checkout@v7\n');
    const result = spawnSync(process.execPath, [script], {
      encoding: 'utf8',
      cwd: root,
      env: { ...process.env, METAPI_ENFORCE_ACTION_SHA: '0' },
    });
    expect(result.status).toBe(0);
    expect(result.stdout).toContain('warn');
  });

  it('reports a malformed workflow and exits nonzero', () => {
    writeWorkflow(root, 'jobs: { test: }\njobs: { second: }\n');
    const result = spawnSync(process.execPath, [script], { encoding: 'utf8', cwd: root });
    expect(result.status).toBe(1);
    expect(result.stderr).toContain('.github/workflows/ci.yml');
  });
});
