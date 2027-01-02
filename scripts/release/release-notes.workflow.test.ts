import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, dirname, join, resolve } from 'node:path';
import { load } from 'js-yaml';
import { afterEach, describe, expect, it } from 'vitest';
import { validateFragment } from './changelog-fragments.mjs';

type Step = { name?: string; uses?: string; run?: string; with?: Record<string, unknown>; env?: Record<string, string> };
type Workflow = { on: unknown; concurrency?: unknown; permissions?: unknown; jobs: Record<string, { if?: string; steps: Step[] }> };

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
  const publishSteps = workflow.jobs['publish-release'].steps.filter(entry => entry.run && entry.env?.GH_TOKEN);
  const tag = 'v2.0.0';
  const files = ['app.zip', ...['amd64', 'arm64'].map(arch => `metapi-server-${tag}-linux-${arch}.tar.gz`),
    'checksums.txt', 'checksums.txt.sigstore.json'];
  const assets = files.map(name => ({ name, size: 50, state: 'uploaded' }));
  const published = { tag_name: tag, draft: false, assets };
  const draft = { tag_name: tag, draft: true };

  function publish(releases: unknown, { notes = false, fail = '' } = {}) {
    const root = temporary('metapi-release-');
    for (const name of ['publish-release', 'highest-stable-tag']) {
      const path = `scripts/release/${name}.mjs`;
      write(root, path, readFileSync(path, 'utf8'));
    }
    for (const name of files) write(root, `${name === 'app.zip' ? 'release-assets' : 'server-assets'}/${name}`, 'data');
    if (notes) write(root, `docs/releases/${tag}.md`, '## 修复\n\n- 修复 A\n');
    // 运行工作流里的命令。两端都在临时目录替换，不能读取开发者的凭据或写入真实 Release。
    write(root, 'fixture.mjs', `
      import childProcess from 'node:child_process';
      import { appendFileSync } from 'node:fs';
      import { syncBuiltinESMExports } from 'node:module';
      globalThis.fetch = async () => Response.json(${JSON.stringify(releases)}, { status: ${fail === 'list' ? 503 : 200} });
      // Windows 的 execFileSync 无法直接启动没有扩展名的 shell 脚本。所有平台都在启动外部命令前记录参数。
      childProcess.execFileSync = (command, args) => {
        if (command !== 'gh') throw new Error('Unexpected command: ' + command);
        appendFileSync('calls', args.join(' ') + '\\n');
        if (args[1] === process.env.FAIL) throw new Error('Simulated failure');
      };
      syncBuiltinESMExports();
    `);
    write(root, 'calls', '');
    // 每一步是独立的 shell。前一步成功退出也要检查后续步骤是否仍然编辑了正式版本。
    const commands = publishSteps.map(step => `(\n${step.run}\n)`).join('\n');
    const result = spawnSync('bash', ['-e', '-c', commands], {
      cwd: root, encoding: 'utf8',
      env: {
        HOME: root, PATH: [dirname(process.execPath), process.env.PATH].join(delimiter),
        GH_TOKEN: 'synthetic', GITHUB_REPOSITORY: 'owner/app', NODE_OPTIONS: '--import=./fixture.mjs',
        RELEASE_TAG: tag, PRERELEASE: 'false', FAIL: fail,
      },
    });
    const calls = readFileSync(join(root, 'calls'), 'utf8').trim().split('\n').filter(Boolean);
    return { status: result.status, calls, stderr: result.stderr };
  }

  it('queues tags and publishes only from tag runs', () => {
    expect(workflow.concurrency).toMatchObject({ queue: 'max', 'cancel-in-progress': false });
    expect(workflow.jobs['publish-release'].if).toBe("startsWith(github.ref, 'refs/tags/')");
    expect(publishSteps).toContainEqual(expect.objectContaining({ env: expect.objectContaining({
      RELEASE_TAG: '${{ github.ref_name }}', PRERELEASE: '${{ needs.verify.outputs.prerelease }}',
    }) }));
  });

  itWithBash.each([true, false])('creates a draft, uploads, then publishes with composed notes=%s', (notes) => {
    const { status, calls, stderr } = publish([], { notes });
    expect(status, stderr).toBe(0);
    const [create, upload, edit] = calls;
    expect(calls).toHaveLength(3);
    expect(create).toMatch(/^release create v2\.0\.0 /);
    for (const flag of ['--verify-tag', '--draft', '--generate-notes', '--latest=false']) expect(create).toContain(flag);
    if (notes) expect(create).toContain('--notes-file docs/releases/v2.0.0.md');
    else expect(create).not.toContain('--notes-file');
    expect(upload).toContain(`release upload ${tag} `);
    for (const name of files) expect(upload).toContain(name);
    expect(upload).not.toContain('--clobber');
    expect(edit).toContain(`release edit ${tag} `);
    for (const flag of ['--draft=false', '--prerelease=false', '--latest=false']) expect(edit).toContain(flag);
  });

  itWithBash('resumes a draft and never publishes a failed upload', () => {
    const { status, calls, stderr } = publish([draft]);
    expect(status, stderr).toBe(0);
    expect(calls).toEqual([expect.stringMatching(/^release upload .*--clobber/), expect.stringMatching(/^release edit /)]);
    expect(publish([draft], { fail: 'upload' })).toMatchObject({ status: 1, calls: [calls[0]] });
  });

  itWithBash('leaves a public release and Latest intact when retrying image promotion', () => {
    expect(publish([published])).toMatchObject({ status: 0, calls: [] });
  });

  itWithBash('stops before any write on failed or ambiguous reads and incomplete public assets', () => {
    expect(publish([], { fail: 'list' })).toMatchObject({ status: 1, calls: [] });
    for (const releases of [
      null, [{}], [draft, published], [{ ...draft, draft: 'false' }],
      [{ ...published, assets: assets.slice(1) }], [{ ...published, assets: [...assets, assets[0]] }],
      [{ ...published, assets: [{ ...assets[0], size: 0 }, ...assets.slice(1)] }],
      [{ ...published, assets: [{ ...assets[0], state: 'starter' }, ...assets.slice(1)] }],
    ]) {
      expect(publish(releases)).toMatchObject({ status: 1, calls: [] });
    }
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
