import { spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { load } from 'js-yaml';
import { afterEach, describe, expect, it } from 'vitest';

type Step = { name?: string; run?: string };
type Workflow = {
  on: Record<string, { inputs?: Record<string, { required?: boolean }> }>;
  jobs: Record<string, { uses?: string; needs?: string[]; if?: string; with?: unknown; steps: Step[] }>;
};

const readWorkflow = (name: string) => load(readFileSync(`.github/workflows/${name}.yml`, 'utf8')) as Workflow;
const hasBash = process.platform !== 'win32' || spawnSync('bash', ['--version'], { stdio: 'ignore' }).status === 0;
const itWithBash = it.skipIf(!hasBash);
const directories: string[] = [];
afterEach(() => {
  for (const directory of directories.splice(0)) rmSync(directory, { recursive: true, force: true });
});

const promote = readWorkflow('promote-release');
const release = readWorkflow('release');
const { steps } = promote.jobs.promote;

// 用记录参数的替身运行步骤里的真实脚本，不访问 GitHub 或镜像仓库。
function runStep(name: string, env: Record<string, string>) {
  const root = mkdtempSync(join(tmpdir(), 'metapi-promote-'));
  directories.push(root);
  mkdirSync(join(root, 'bin'));
  const log = join(root, 'calls.log');
  for (const command of ['gh', 'docker']) {
    writeFileSync(join(root, 'bin', command), [
      '#!/bin/sh', `echo "${command} $*" >> "$CALL_LOG"`,
      `if [ "${command} $1 $2" = "gh release view" ]; then echo "$FAKE_DRAFT"; fi`, '',
    ].join('\n'));
    chmodSync(join(root, 'bin', command), 0o755);
  }
  const step = steps.find((entry) => entry.name === name)!;
  const result = spawnSync('bash', ['-c', step.run!], {
    cwd: root, encoding: 'utf8',
    env: {
      ...process.env, PATH: `${join(root, 'bin')}:${process.env.PATH}`, CALL_LOG: log,
      REPOSITORY: 'owner/app', DOCKERHUB_IMAGE: 'hub/app', GHCR_IMAGE: 'ghcr.io/owner/app', RELEASE_TAG: 'v1.5.0', ...env,
    },
  });
  return { status: result.status, calls: existsSync(log) ? readFileSync(log, 'utf8').trim().split('\n') : [] };
}

describe('release promotion workflow', () => {
  it('is shared by tagged releases and manual recovery', () => {
    expect(promote.on.workflow_call.inputs?.tag.required).toBe(true);
    expect(promote.on.workflow_dispatch.inputs?.tag.required).toBe(true);
    expect(release.jobs['publish-docker']).toMatchObject({
      uses: './.github/workflows/promote-release.yml',
      needs: ['publish-docker-arch', 'publish-release'],
      if: "startsWith(github.ref, 'refs/tags/')",
      with: { tag: '${{ github.ref_name }}' },
    });
  });

  it('marks Latest only in the last step, after the image tags exist', () => {
    const names = steps.map((step) => step.name);
    expect(names.indexOf('Create multi-arch manifests')).toBeLessThan(names.indexOf('Promote the highest published stable release'));
    expect(names.at(-1)).toBe('Promote the highest published stable release');
    const publish = release.jobs['publish-release'].steps.find((step) => step.name === 'Publish the complete release')!;
    expect(publish.run).toContain('--latest=false');
    expect(publish.run).not.toMatch(/--latest(?!=false)/);
  });

  itWithBash('accepts only published release tags', () => {
    const name = 'Require a published release';
    expect(runStep(name, { FAKE_DRAFT: 'false' }).status).toBe(0);
    expect(runStep(name, { FAKE_DRAFT: 'false', RELEASE_TAG: 'v1.5.0-dev.2' }).status).toBe(0);
    expect(runStep(name, { FAKE_DRAFT: 'true' }).status).toBe(1);
    for (const RELEASE_TAG of ['latest', '1.5.0', 'v1.5', 'v1.5.0-rc.1', 'v1.5.0 x']) {
      expect(runStep(name, { FAKE_DRAFT: 'false', RELEASE_TAG })).toEqual({ status: 1, calls: [] });
    }
  });

  itWithBash('combines both architectures in both registries', () => {
    expect(runStep('Create multi-arch manifests', {})).toEqual({
      status: 0,
      calls: ['hub/app', 'ghcr.io/owner/app'].map((image) => (
        `docker buildx imagetools create --tag ${image}:v1.5.0 ${image}:v1.5.0-amd64 ${image}:v1.5.0-arm64`
      )),
    });
  });

  itWithBash('moves latest only for the highest stable release', () => {
    const name = 'Promote the highest published stable release';
    expect(runStep(name, { HIGHEST_TAG: 'v1.6.0' })).toEqual({ status: 0, calls: [] });
    expect(runStep(name, { HIGHEST_TAG: 'v1.5.0' })).toEqual({
      status: 0,
      calls: [
        ...['hub/app', 'ghcr.io/owner/app'].flatMap((image) => ['', '-amd64', '-arm64'].map((suffix) => (
          `docker buildx imagetools create --tag ${image}:latest${suffix} ${image}:v1.5.0${suffix}`
        ))),
        'gh release edit v1.5.0 --repo owner/app --latest',
      ],
    });
  });
});
