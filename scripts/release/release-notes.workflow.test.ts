import { execFileSync, spawnSync } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { load } from 'js-yaml';
import { afterEach, describe, expect, it } from 'vitest';
import { validateFragment } from './changelog-fragments.mjs';

type Step = { name?: string; uses?: string; run?: string; with?: Record<string, unknown>; env?: Record<string, string> };
type Workflow = { on: unknown; permissions?: unknown; jobs: Record<string, { if?: string; steps: Step[] }> };

const repoRoot = process.cwd();
const hasBash = process.platform !== 'win32' || spawnSync('bash', ['--version'], { stdio: 'ignore' }).status === 0;
const itWithBash = it.skipIf(!hasBash);
const readYaml = <T>(path: string) => load(readFileSync(resolve(repoRoot, path), 'utf8')) as T;
const directories: string[] = [];
afterEach(() => {
  for (const directory of directories.splice(0)) rmSync(directory, { recursive: true, force: true });
});

function temporary(prefix: string) {
  const root = mkdtempSync(join(tmpdir(), prefix));
  directories.push(root);
  return root;
}

function write(root: string, path: string, text: string) {
  mkdirSync(dirname(join(root, path)), { recursive: true });
  writeFileSync(join(root, path), text);
}

const environment = (extra: Record<string, string>) => {
  const env: Record<string, string | undefined> = { ...process.env, ...extra };
  delete env.GITHUB_ACTIONS;
  return env;
};

describe('changelog workflow', () => {
  const workflow = readYaml<Workflow>('.github/workflows/changelog.yml');
  const job = workflow.jobs.fragment;
  const check = job.steps.find((step) => step.name === 'Check changelog fragments')!;

  it('runs on every pull request change with read-only permissions, outside the CI workflow', () => {
    expect(workflow.on).toEqual({ pull_request: { types: ['opened', 'synchronize', 'reopened', 'labeled', 'unlabeled'] } });
    expect(workflow.permissions).toEqual({ contents: 'read' });
    expect(job.if).toBe("${{ !contains(github.event.pull_request.labels.*.name, 'no-changelog') && github.event.pull_request.user.login != 'dependabot[bot]' }}");
    const checkout = job.steps.find((step) => step.uses?.startsWith('actions/checkout@'));
    expect(checkout?.with).toEqual({ 'fetch-depth': 2, 'persist-credentials': false });
    expect(check.env).toEqual({ HEAD_REF: '${{ github.head_ref }}' });
    expect(check.run).toBe('node scripts/release/changelog-fragments.mjs pr --base HEAD^1 --head HEAD --branch "$HEAD_REF"');
    expect(readFileSync(resolve(repoRoot, '.github/workflows/ci.yml'), 'utf8')).not.toContain('changelog');
  });

  itWithBash('checks only the pull request changes on the merge commit', () => {
    const root = temporary('metapi-changelog-workflow-');
    const git = (...args: string[]) => execFileSync('git', [
      '-c', 'user.name=test', '-c', 'user.email=test@example.invalid', '-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=/dev/null', ...args,
    ], { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    const commit = (message: string) => {
      git('add', '-A');
      git('commit', '--quiet', '-m', message);
    };
    const runCheck = (branch: string) => spawnSync('bash', ['-c', check.run!.replace(
      'node scripts/release/changelog-fragments.mjs',
      `"${process.execPath}" "${resolve(repoRoot, 'scripts/release/changelog-fragments.mjs')}"`,
    )], { cwd: root, encoding: 'utf8', env: environment({ HEAD_REF: branch }) });

    git('init', '--quiet', '--initial-branch=main');
    write(root, 'changelog.d/old.md', '### 修复\n- 修复旧问题\n');
    write(root, 'src/a.ts', 'export const a = 1;\n');
    commit('base');
    git('checkout', '--quiet', '-b', 'fix/a');
    write(root, 'changelog.d/fix-a.md', '### 修复\n- 修复 A\n');
    commit('fragment');
    git('checkout', '--quiet', 'main');
    write(root, 'changelog.d/main.md', '### 修复\n- main 上的其他改动\n');
    commit('main moves on');
    git('merge', '--quiet', '--no-ff', '--no-edit', 'fix/a');
    const passed = runCheck('fix/a');
    expect(passed.status).toBe(0);
    expect(passed.stdout.trim()).toBe('changelog 片段检查通过：changelog.d/fix-a.md');

    git('checkout', '--quiet', '-b', 'chore/b', 'HEAD^1');
    write(root, 'src/a.ts', 'export const a = 2;\n');
    commit('code only');
    git('checkout', '--quiet', 'main');
    git('merge', '--quiet', '--no-ff', '--no-edit', 'chore/b');
    const failed = runCheck('chore/b');
    expect(failed.status).toBe(1);
    expect(failed.stderr).toContain('changelog.d/chore-b.md');
  });

  it('documents a fragment example that passes the validator', () => {
    const readme = readFileSync(resolve(repoRoot, 'changelog.d/README.md'), 'utf8');
    const example = /```markdown\n([\s\S]*?)```/.exec(readme)?.[1];
    expect(example).toBeDefined();
    expect(validateFragment({ name: 'fix-model-list-refresh.md', text: example! })).toEqual([]);
    expect(readme).toContain('no-changelog');
  });
});

describe('release notes on the GitHub release', () => {
  const workflow = readYaml<Workflow>('.github/workflows/release.yml');
  const step = workflow.jobs['publish-release'].steps.find((entry) => entry.name === 'Prepare draft release with all verified assets')!;

  function createArguments(notes: string | null) {
    const root = temporary('metapi-release-notes-');
    write(root, 'bin/gh', [
      '#!/bin/sh',
      'for arg in "$@"; do printf "[%s]" "$arg"; done >> "$GH_LOG"',
      'echo >> "$GH_LOG"',
      'if [ "$1 $2" = "release view" ]; then exit 1; fi',
      '',
    ].join('\n'));
    chmodSync(join(root, 'bin/gh'), 0o755);
    if (notes !== null) write(root, 'docs/releases/v1.5.0.md', notes);
    const result = spawnSync('bash', ['-c', step.run!], {
      cwd: root,
      encoding: 'utf8',
      env: environment({ PATH: `${join(root, 'bin')}:${process.env.PATH}`, GH_LOG: join(root, 'gh.log'), RELEASE_TAG: 'v1.5.0', PRERELEASE: 'false' }),
    });
    expect(result.stderr).toBe('');
    expect(result.status).toBe(0);
    return readFileSync(join(root, 'gh.log'), 'utf8').trim().split('\n').find((line) => line.startsWith('[release][create]'));
  }

  itWithBash('puts the composed notes first and keeps the generated pull request list as an appendix', () => {
    expect(step.env).toMatchObject({ RELEASE_TAG: '${{ github.ref_name }}' });
    expect(createArguments('## 修复\n\n- 修复 A\n')).toBe(
      '[release][create][v1.5.0][--verify-tag][--draft][--prerelease=false][--latest=false][--notes-file][docs/releases/v1.5.0.md][--generate-notes]',
    );
  });

  itWithBash('keeps the generated notes alone when release:prepare was not run', () => {
    expect(createArguments(null)).toBe('[release][create][v1.5.0][--verify-tag][--draft][--prerelease=false][--latest=false][--generate-notes]');
  });

  it('files dependency updates separately and leaves no-changelog pull requests out of the appendix', () => {
    const config = readYaml<{ changelog: { exclude: unknown; categories: { title: string; labels: string[] }[] } }>('.github/release.yml');
    expect(config.changelog.exclude).toEqual({ labels: ['no-changelog'] });
    expect(config.changelog.categories.map(({ title, labels }) => [title, labels])).toEqual([
      ['依赖更新', ['dependencies']],
      ['其他合并的 PR', ['*']],
    ]);
    // 分类依赖 Dependabot 的默认 dependencies 标签；自定义 labels 时必须保留它。
    const dependabot = readYaml<{ updates: { labels?: string[] }[] }>('.github/dependabot.yml');
    for (const update of dependabot.updates) expect(update.labels ?? ['dependencies']).toContain('dependencies');
  });
});
