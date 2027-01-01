import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import {
  GATE_SPEC_PATH,
  checkMigrationJournal,
  checkReleasedMigrations,
  evaluateCiRuns,
  formatReport,
  globToRegExp,
  isVersionOnlyChange,
  matchGates,
  parseNameStatus,
  parseReleaseGates,
  runCli,
  runPreflight,
  selectBaselineTag,
} from './release-preflight.mjs';
import { resolveReleaseTarget } from './validate-release.mjs';

type RunResult = { status: number | null; stdout?: string; stderr?: string; error?: Error & { code?: string } };
type Response = RunResult | string;

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const HEAD = 'a'.repeat(40);
const OTHER = 'c'.repeat(40);
const GH_KEY = `gh run list --commit ${HEAD} --event push --json databaseId,workflowName,event,status,conclusion,createdAt,url --limit 100`;

const json = (value: unknown) => `${JSON.stringify(value, null, 2)}\n`;
const pkg = (version: string) => json({ name: 'metapi', version, private: true, scripts: { test: 'vitest' } });
const lock = (version: string, fastify = '^5.0.0') => json({
  name: 'metapi',
  version,
  lockfileVersion: 3,
  requires: true,
  packages: { '': { name: 'metapi', version, dependencies: { fastify } }, 'node_modules/fastify': { version: '5.0.0' } },
});
const journal = (tags: string[]) => json({
  version: '7',
  dialect: 'sqlite',
  entries: tags.map((tag, idx) => ({ idx, version: '6', when: idx, tag, breakpoints: true })),
});
const ciRun = (overrides: Record<string, unknown> = {}) => ({
  databaseId: 1,
  workflowName: 'CI',
  event: 'push',
  status: 'completed',
  conclusion: 'success',
  createdAt: '2026-12-16T10:00:00Z',
  url: 'https://example.invalid/runs/1',
  ...overrides,
});

const SPEC = [
  '# 测试用规范',
  '',
  '<!-- release-gates:begin -->',
  '| Gate | 名称 | 触发路径 |',
  '| --- | --- | --- |',
  '| `database` | 数据库迁移 | `drizzle/**` `src/server/db/**` |',
  '| `desktop` | 桌面打包 | `src/desktop/**` `package.json` `package-lock.json` |',
  '<!-- release-gates:end -->',
  '',
].join('\n');

const directories: string[] = [];
afterEach(() => {
  for (const directory of directories.splice(0)) rmSync(directory, { recursive: true, force: true });
});

function workspace(files: Record<string, string | null> = {}, version = '2.5.0') {
  const root = mkdtempSync(join(tmpdir(), 'metapi-release-preflight-'));
  directories.push(root);
  const defaults: Record<string, string> = {
    'package.json': pkg(version),
    'package-lock.json': lock(version),
    'drizzle/meta/_journal.json': journal(['0000_init', '0001_next']),
    'drizzle/0000_init.sql': 'CREATE TABLE a (id integer);\n',
    'drizzle/0001_next.sql': 'CREATE TABLE b (id integer);\n',
    [`docs/releases/v${version}.md`]: '## 修复\n\n- 修复 A\n',
    'changelog.d/README.md': '# 说明\n',
    [GATE_SPEC_PATH]: SPEC,
  };
  for (const [path, text] of Object.entries({ ...defaults, ...files })) {
    if (text === null) continue;
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), text);
  }
  return root;
}

/** 一个发版条件全部满足的仓库：上一个 tag 之后只改了版本号和一个服务端文件。 */
function scenario({ tag = 'v2.5.0', baseline = 'v1.4.0', overrides = {} as Record<string, Response> } = {}) {
  const version = tag.slice(1);
  return {
    'git rev-parse --verify HEAD^{commit}': `${HEAD}\n`,
    'git status --porcelain --untracked-files=normal': '',
    [`git rev-parse -q --verify refs/tags/${tag}`]: { status: 1 },
    [`git ls-remote --tags origin refs/tags/${tag}`]: '',
    'git rev-parse -q --verify refs/heads/main^{commit}': `${HEAD}\n`,
    'git ls-remote --heads origin refs/heads/main': `${HEAD}\trefs/heads/main\n`,
    [GH_KEY]: JSON.stringify([ciRun()]),
    'git tag --merged HEAD --list v*': 'v1.2\nv1.3.0\nv1.4.0\nv2.5.0-dev.1\n',
    [`git diff --name-status --no-renames -z ${baseline} HEAD`]: 'M\0package.json\0M\0package-lock.json\0M\0src/server/index.ts\0',
    [`git show ${baseline}:package.json`]: pkg('1.4.0'),
    'git show HEAD:package.json': pkg(version),
    [`git show ${baseline}:package-lock.json`]: lock('1.4.0'),
    'git show HEAD:package-lock.json': lock(version),
    [`git show ${baseline}:drizzle/meta/_journal.json`]: journal(['0000_init', '0001_next']),
    'git show v2.5.0-dev.1:drizzle/meta/_journal.json': journal(['0000_init', '0001_next']),
    'git diff --name-status --no-renames -z v2.5.0-dev.1 HEAD': 'M\0src/server/index.ts\0',
    'git show HEAD:drizzle/meta/_journal.json': journal(['0000_init', '0001_next']),
    ...overrides,
  };
}

function fakeRun(responses: Record<string, Response>) {
  const calls: string[] = [];
  const run = (command: string, args: string[]): RunResult => {
    const key = [command, ...args].join(' ');
    calls.push(key);
    const response = responses[key];
    if (response === undefined) return { status: 128, stdout: '', stderr: `unexpected command: ${key}` };
    return typeof response === 'string' ? { status: 0, stdout: response, stderr: '' } : { stdout: '', stderr: '', ...response };
  };
  return { run, calls };
}

function preflight({ input = '2.5.0', files = {} as Record<string, string | null>, responses = scenario(), version = '2.5.0' } = {}) {
  const { run, calls } = fakeRun(responses);
  const report = runPreflight({ input, root: workspace(files, version), branch: 'main', run });
  const row = (item: string) => report.rows.find((entry: { item: string }) => entry.item === item);
  return { report, row, calls };
}

describe('release gate table', () => {
  it('parses gates and rejects malformed tables', () => {
    expect(parseReleaseGates(SPEC)).toEqual([
      { id: 'database', name: '数据库迁移', globs: ['drizzle/**', 'src/server/db/**'] },
      { id: 'desktop', name: '桌面打包', globs: ['src/desktop/**', 'package.json', 'package-lock.json'] },
    ]);
    const table = (...rows: string[]) => ['<!-- release-gates:begin -->', '| Gate | 名称 | 触发路径 |', '| --- | --- | --- |', ...rows, '<!-- release-gates:end -->'].join('\n');
    expect(() => parseReleaseGates('# 没有表格')).toThrow('没有找到');
    expect(() => parseReleaseGates(table())).toThrow('没有任何 gate');
    expect(() => parseReleaseGates(table('| `a` | A | drizzle/** |'))).toThrow('格式不对');
    expect(() => parseReleaseGates(table('| a | A | `drizzle/**` |'))).toThrow('格式不对');
    expect(() => parseReleaseGates(table('| `a` | A | `../x` |'))).toThrow('格式不对');
    expect(() => parseReleaseGates(table('| `a` | A | `/abs/**` |'))).toThrow('格式不对');
    expect(() => parseReleaseGates(table('| `a` | A | `src/a**` |'))).toThrow('格式不对');
    expect(() => parseReleaseGates(table('| `a` | A | `x` |', '| `a` | B | `y` |'))).toThrow('gate 重复：a');
    expect(() => parseReleaseGates(['<!-- release-gates:begin -->', '| Gate | 名称 |', '| --- | --- |', '<!-- release-gates:end -->'].join('\n'))).toThrow('三列');
  });

  it('matches globs within one directory level or across levels, case-sensitively and including dotfiles', () => {
    const matches = (glob: string, path: string) => globToRegExp(glob).test(path);
    expect(matches('src/server/services/updateCenter*', 'src/server/services/updateCenterLocalUpdateService.ts')).toBe(true);
    expect(matches('src/server/services/updateCenter*', 'src/server/services/updateCenter/nested.ts')).toBe(false);
    expect(matches('docker/**', 'docker/.env.example')).toBe(true);
    expect(matches('drizzle/**', 'drizzle/meta/_journal.json')).toBe(true);
    expect(matches('drizzle/**', 'Drizzle/meta/_journal.json')).toBe(false);
    expect(matches('a/**/b.ts', 'a/b.ts')).toBe(true);
    expect(matches('a/**/b.ts', 'a/x/y/b.ts')).toBe(true);
    expect(matches('.nvmrc', 'x.nvmrc')).toBe(false);
    expect(matches('docker/docker-compose*.yml', 'docker/docker-compose.override.yml')).toBe(true);
    expect(matchGates(parseReleaseGates(SPEC), ['drizzle/0001_next.sql', 'src/web/a.tsx']).map(({ id, matched }) => [id, matched]))
      .toEqual([['database', ['drizzle/0001_next.sql']], ['desktop', []]]);
  });

  describe('the release upgrade safety spec', () => {
    const spec = readFileSync(join(repoRoot, GATE_SPEC_PATH), 'utf8');
    const gates = parseReleaseGates(spec);
    const tracked = execFileSync('git', ['ls-files', '-z'], { cwd: repoRoot, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 })
      .split('\0').filter(Boolean);

    it('declares the six gates, each with its own section', () => {
      expect(gates.map(({ id }) => id)).toEqual(['database', 'update-center', 'desktop', 'docker', 'auth-boundary', 'live-e2e']);
      for (const { id } of gates) expect(spec).toContain(`#### \`${id}\``);
    });

    it('requires a manual live run for stable releases even without path changes, never for dev builds', () => {
      const files = { [GATE_SPEC_PATH]: spec };
      const item = 'gate：本地 Live E2E（live-e2e）';
      expect(preflight({ files }).row(item)).toMatchObject({
        verdict: 'needs a human', detail: expect.stringContaining('npm run e2e:live'),
      });
      const version = '2.5.0-dev.2';
      expect(preflight({ files, input: version, version, responses: scenario({ tag: 'v' + version }) }).row(item)).toBeUndefined();
      expect(() => parseReleaseGates(spec.replaceAll('`@stable`', '`src/**`'))).toThrow('格式不对');
    });

    it('only uses globs that match tracked files', () => {
      const unmatched = gates.flatMap(({ id, globs }) => globs
        .filter((glob) => !tracked.some((path) => globToRegExp(glob).test(path)))
        .map((glob) => `${id}: ${glob}`));
      expect(unmatched).toEqual([]);
    });

    it.each([
      'src/server/middleware/apiPath.ts', 'src/server/middleware/auth.ts',
      'src/server/desktop.ts', 'src/server/config.ts', 'src/server/index.ts',
    ])('鉴权相关改动仍需要发版前复核 %s', (path) => {
      const { row } = preflight({
        files: { [GATE_SPEC_PATH]: spec },
        responses: scenario({ overrides: {
          'git diff --name-status --no-renames -z v1.4.0 HEAD': `M\0${path}\0`,
        } }),
      });
      expect(row('gate：鉴权边界（auth-boundary）')).toMatchObject({
        verdict: 'needs a human', detail: expect.stringContaining(path),
      });
    });
  });
});

describe('release preflight helpers', () => {
  it('selects the highest canonical tag below the target', () => {
    const tags = ['v1.0', 'v1.2.3', 'v01.3.0', '1.4.1', 'v1.4.0', 'v2.5.0-dev.1', 'v2.5.0', 'v2.6.0'];
    expect(selectBaselineTag(tags, resolveReleaseTarget('2.5.0'))).toBe('v1.4.0');
    expect(selectBaselineTag(tags, resolveReleaseTarget('2.5.1'))).toBe('v2.5.0');
    expect(selectBaselineTag(tags, resolveReleaseTarget('2.5.0-dev.2'))).toBe('v2.5.0-dev.1');
    expect(selectBaselineTag(tags, resolveReleaseTarget('2.5.0-dev.1'))).toBe('v1.4.0');
    expect(selectBaselineTag(['v1.0', 'v1.1'], resolveReleaseTarget('2.5.0'))).toBeNull();
  });

  it('parses name-status output and ignores version-only manifest changes', () => {
    expect(parseNameStatus('M\0a b.ts\0A\0drizzle/0002.sql\0D\0old.ts\0')).toEqual([
      { status: 'M', path: 'a b.ts' },
      { status: 'A', path: 'drizzle/0002.sql' },
      { status: 'D', path: 'old.ts' },
    ]);
    expect(parseNameStatus('')).toEqual([]);
    expect(isVersionOnlyChange(lock('1.4.0'), lock('2.5.0'))).toBe(true);
    expect(isVersionOnlyChange(pkg('1.4.0'), pkg('2.5.0'))).toBe(true);
    expect(isVersionOnlyChange(lock('1.4.0'), lock('2.5.0', '^5.1.0'))).toBe(false);
    expect(isVersionOnlyChange('{', lock('2.5.0'))).toBe(false);
  });

  it('requires the journal and the SQL files to match one to one', () => {
    const entries = (tags: string[]) => JSON.parse(journal(tags));
    expect(checkMigrationJournal(entries(['0000_a', '0001_b']), ['0000_a.sql', '0001_b.sql', '0005_proxy_log_billing_details.sql'])).toEqual([]);
    expect(checkMigrationJournal(entries(['0000_a']), ['0000_a.sql', '0001_b.sql'])).toEqual(['drizzle/0001_b.sql 没有登记到 journal']);
    expect(checkMigrationJournal(entries(['0000_a', '0001_b']), ['0000_a.sql'])).toEqual(['journal 登记了 0001_b，但缺少 drizzle/0001_b.sql']);
    expect(checkMigrationJournal({ entries: [{ idx: 0, tag: '0000_a' }, { idx: 2, tag: '0000_a' }] }, ['0000_a.sql']))
      .toEqual(['0000_a 的 idx 是 2，应为 1', '0000_a 重复登记']);
    expect(checkMigrationJournal({ entries: [{ idx: 0, tag: '../x' }] }, [])).toEqual(['journal 第 0 项的 tag 无效']);
    expect(checkMigrationJournal({}, [])).toEqual(['drizzle/meta/_journal.json 缺少 entries']);
  });

  it('only allows released migrations to be appended', () => {
    const base = ['0000_a', '0001_b'];
    expect(checkReleasedMigrations({ baseTags: base, headTags: [...base, '0002_c'], changes: [{ status: 'A', path: 'drizzle/0002_c.sql' }] })).toEqual([]);
    expect(checkReleasedMigrations({ baseTags: base, headTags: ['0000_a', '0002_c'], changes: [] }))
      .toEqual(['上一个 tag 的第 1 笔迁移 0001_b 在当前 journal 中变成了 0002_c']);
    expect(checkReleasedMigrations({ baseTags: base, headTags: ['0000_a'], changes: [] }))
      .toEqual(['上一个 tag 的第 1 笔迁移 0001_b 在当前 journal 中变成了 （缺失）']);
    expect(checkReleasedMigrations({
      baseTags: base,
      headTags: base,
      changes: [{ status: 'M', path: 'drizzle/0000_a.sql' }, { status: 'D', path: 'drizzle/0001_b.sql' }, { status: 'M', path: 'drizzle/meta/_journal.json' }],
    })).toEqual(['drizzle/0000_a.sql 已发布，不能修改', 'drizzle/0001_b.sql 已发布，不能删除']);
  });

  it('judges CI by the latest push run of each workflow', () => {
    const verdicts = (runs: unknown[]) => {
      const { ci, others } = evaluateCiRuns(runs);
      return [ci.verdict, others.verdict];
    };
    expect(verdicts([ciRun()])).toEqual(['pass', 'pass']);
    expect(verdicts([ciRun({ conclusion: 'failure' }), ciRun({ createdAt: '2026-12-16T11:00:00Z' })])).toEqual(['pass', 'pass']);
    expect(verdicts([ciRun({ conclusion: 'failure' })])).toEqual(['stop', 'pass']);
    expect(verdicts([ciRun({ conclusion: 'timed_out' })])).toEqual(['stop', 'pass']);
    expect(verdicts([ciRun({ conclusion: 'cancelled' })])).toEqual(['needs a human', 'pass']);
    expect(verdicts([ciRun({ status: 'in_progress', conclusion: '' })])).toEqual(['needs a human', 'pass']);
    expect(verdicts([ciRun({ event: 'pull_request' })])).toEqual(['needs a human', 'pass']);
    expect(verdicts([])).toEqual(['needs a human', 'pass']);
    expect(verdicts([ciRun(), ciRun({ workflowName: 'Docs Pages', conclusion: 'skipped' })])).toEqual(['pass', 'pass']);
    const failedOther = evaluateCiRuns([ciRun(), ciRun({ workflowName: 'Docs Pages', conclusion: 'failure', url: 'https://example.invalid/runs/2' })]);
    expect(failedOther.others).toEqual({ verdict: 'needs a human', detail: 'Docs Pages failure：https://example.invalid/runs/2' });
  });
});

describe('release preflight', () => {
  it('passes every check when the release is ready', () => {
    const { report, row } = preflight();
    expect(report.rows.filter(({ verdict }: { verdict: string }) => verdict !== 'pass')).toEqual([]);
    expect(report.exitCode).toBe(0);
    expect(row('上一个 tag')?.detail).toBe('v1.4.0，此后有 1 个文件改动；package.json、package-lock.json 只改了版本号，不计入');
    expect(report.rows.map(({ item }: { item: string }) => item)).toEqual([
      '版本号', '版本号同步', '工作树', '本地 tag', '远端 tag', '分支同步', 'CI', '其他 push workflow',
      '迁移登记', '上一个 tag', '已发布迁移', '发布说明', 'gate：数据库迁移（database）', 'gate：桌面打包（desktop）',
    ]);
    expect(formatReport(report).at(-1)).toBe('结论：stop 0 项，needs a human 0 项，pass 14 项。全部 pass，可以打 tag v2.5.0');
  });

  it('stops on an invalid version without running any command', () => {
    const { report, calls } = preflight({ input: '1.5' });
    expect(report.rows).toEqual([{ verdict: 'stop', item: '版本号', detail: expect.stringContaining('版本号无效') }]);
    expect(report.exitCode).toBe(1);
    expect(calls).toEqual([]);
  });

  it.each([
    ['版本号同步', { files: { 'package-lock.json': lock('1.4.0') } }, 'package-lock.json 的 version 为 1.4.0'],
    ['工作树', { responses: scenario({ overrides: { 'git status --porcelain --untracked-files=normal': ' M src/a.ts\n?? tmp.txt\n' } }) }, '2 个文件有未提交的改动，例如 src/a.ts、tmp.txt'],
    ['本地 tag', { responses: scenario({ overrides: { 'git rev-parse -q --verify refs/tags/v2.5.0': `${OTHER}\n` } }) }, '本地已有 v2.5.0'],
    ['远端 tag', { responses: scenario({ overrides: { 'git ls-remote --tags origin refs/tags/v2.5.0': `${OTHER}\trefs/tags/v2.5.0\n` } }) }, 'origin 上已有 v2.5.0'],
    ['分支同步', { responses: scenario({ overrides: { 'git rev-parse -q --verify refs/heads/main^{commit}': `${OTHER}\n` } }) }, '不是 main'],
    ['分支同步', { responses: scenario({ overrides: { 'git ls-remote --heads origin refs/heads/main': '' } }) }, 'origin 上没有 main 分支'],
    ['CI', { responses: scenario({ overrides: { [GH_KEY]: JSON.stringify([ciRun({ conclusion: 'failure' })]) } }) }, 'CI push 运行结论为 failure'],
    ['迁移登记', { files: { 'drizzle/0002_orphan.sql': 'SELECT 1;\n' } }, 'drizzle/0002_orphan.sql 没有登记到 journal'],
    ['已发布迁移', { responses: scenario({ overrides: { 'git diff --name-status --no-renames -z v1.4.0 HEAD': 'M\0drizzle/0000_init.sql\0' } }) }, 'drizzle/0000_init.sql 已发布，不能修改'],
    ['已发布迁移', { responses: scenario({ overrides: { 'git show v1.4.0:drizzle/meta/_journal.json': journal(['0000_init', '0001_old']) } }) }, '0001_old 在当前 journal 中变成了 0001_next'],
    ['发布说明', { files: { 'docs/releases/v2.5.0.md': null } }, '既没有 docs/releases/v2.5.0.md，也没有待合成的片段'],
    ['gate 表', { files: { [GATE_SPEC_PATH]: '# 表格被删掉了\n' } }, '没有找到'],
  ])('stops on %s', (item, options, detail) => {
    const { report, row } = preflight(options as Parameters<typeof preflight>[0]);
    expect(row(item)).toEqual({ verdict: 'stop', item, detail: expect.stringContaining(detail) });
    expect(report.exitCode).toBe(1);
    expect(formatReport(report).at(-1)).toContain('有 stop 项：修复后重新运行，不要打 tag');
  });

  it('reports how far the release branch is from origin', () => {
    const remote = { 'git ls-remote --heads origin refs/heads/main': `${OTHER}\trefs/heads/main\n` };
    const known = preflight({ responses: scenario({ overrides: {
      ...remote,
      [`git cat-file -e ${OTHER}^{commit}`]: '',
      [`git rev-list --left-right --count ${HEAD}...${OTHER}`]: '0\t2\n',
    } }) });
    expect(known.row('分支同步')).toMatchObject({ verdict: 'stop', detail: expect.stringContaining('本地领先 0 个提交、落后 2 个') });
    const unknown = preflight({ responses: scenario({ overrides: { ...remote, [`git cat-file -e ${OTHER}^{commit}`]: { status: 1 } } }) });
    expect(unknown.row('分支同步')).toMatchObject({ verdict: 'stop', detail: expect.stringContaining('先运行 git fetch origin') });
  });

  it.each([
    ['CI', { [GH_KEY]: { status: null, error: Object.assign(new Error('spawnSync gh ENOENT'), { code: 'ENOENT' }) } }, '没有找到 gh 命令'],
    ['CI', { [GH_KEY]: { status: 1, stderr: 'To get started with GitHub CLI, please run:  gh auth login\n' } }, 'gh 查询失败：To get started'],
    ['CI', { [GH_KEY]: '[]' }, 'HEAD 没有 CI 的 push 运行记录'],
    ['其他 push workflow', { [GH_KEY]: JSON.stringify([ciRun(), ciRun({ workflowName: 'Docs Pages', status: 'in_progress', conclusion: '' })]) }, 'Docs Pages in_progress'],
    ['远端 tag', { 'git ls-remote --tags origin refs/tags/v2.5.0': { status: 128, stderr: "fatal: unable to access 'https://user:secret@example.invalid/x.git/'\n" } }, '无法查询 origin'],
    ['分支同步', { 'git ls-remote --heads origin refs/heads/main': { status: 128, stderr: 'fatal: could not read from remote\n' } }, '请确认 main 已推送'],
  ])('asks for a human on %s', (item, overrides, detail) => {
    const { report, row } = preflight({ responses: scenario({ overrides: overrides as Record<string, Response> }) });
    expect(row(item)).toEqual({ verdict: 'needs a human', item, detail: expect.stringContaining(detail) });
    expect(report.exitCode).toBe(0);
    expect(formatReport(report).join('\n')).not.toContain('secret');
  });

  it('lists triggered gates, but not for version-only manifest changes', () => {
    const triggered = preflight({ responses: scenario({ overrides: {
      'git diff --name-status --no-renames -z v1.4.0 HEAD': 'A\0drizzle/0002_new.sql\0M\0package-lock.json\0',
      'git show HEAD:package-lock.json': lock('2.5.0', '^5.1.0'),
    } }) });
    expect(triggered.row('gate：数据库迁移（database）')).toMatchObject({ verdict: 'needs a human', detail: expect.stringContaining('1 个改动文件命中，例如 drizzle/0002_new.sql') });
    expect(triggered.row('gate：桌面打包（desktop）')).toMatchObject({ verdict: 'needs a human', detail: expect.stringContaining('package-lock.json') });
    expect(triggered.row('已发布迁移')?.verdict).toBe('pass');
    expect(triggered.report.exitCode).toBe(0);
    expect(formatReport(triggered.report).at(-1)).toContain(`没有 stop。打 tag 前逐项确认 needs a human，gate 的命令和通过标准见 ${GATE_SPEC_PATH}`);
  });

  it('treats every gate as triggered when no earlier tag exists', () => {
    const { row } = preflight({ responses: scenario({ overrides: { 'git tag --merged HEAD --list v*': 'v1.0\nv1.1\n' } }) });
    expect(row('上一个 tag')?.verdict).toBe('needs a human');
    expect(row('已发布迁移')?.verdict).toBe('needs a human');
    expect(row('gate：数据库迁移（database）')).toMatchObject({ verdict: 'needs a human', detail: expect.stringContaining('改动范围未知') });
  });

  it('checks release notes against leftover fragments by channel', () => {
    const fragment = { 'changelog.d/fix-a.md': '### 修复\n- 修复 A\n' };
    expect(preflight({ files: fragment }).row('发布说明')).toMatchObject({ verdict: 'needs a human', detail: expect.stringContaining('还有 1 个片段不会进入本次说明') });
    expect(preflight({ files: { ...fragment, 'docs/releases/v2.5.0.md': null } }).row('发布说明'))
      .toMatchObject({ verdict: 'needs a human', detail: expect.stringContaining('先运行 npm run release:prepare -- 2.5.0') });
    const development = preflight({
      input: '2.5.0-dev.2',
      version: '2.5.0-dev.2',
      files: fragment,
      responses: scenario({
        tag: 'v2.5.0-dev.2',
        baseline: 'v2.5.0-dev.1',
        overrides: {
          'git diff --name-status --no-renames -z v1.4.0 HEAD': '',
          'git show v1.4.0:drizzle/meta/_journal.json': journal(['0000_init', '0001_next']),
        },
      }),
    });
    expect(development.row('发布说明')).toMatchObject({ verdict: 'pass', detail: expect.stringContaining('开发版保留 1 个片段') });
    expect(development.row('上一个 tag')?.detail).toContain('v2.5.0-dev.1');
    expect(development.report.exitCode).toBe(0);
  });

  it('checks dev-published migrations before a stable release while keeping stable baseline for scope', () => {
    const blocked = preflight({
      responses: scenario({
        overrides: {
          'git diff --name-status --no-renames -z v1.4.0 HEAD': 'A\0drizzle/0002_dev.sql\0',
          'git diff --name-status --no-renames -z v2.5.0-dev.1 HEAD': 'M\0drizzle/0002_dev.sql\0',
          'git show v2.5.0-dev.1:drizzle/meta/_journal.json': journal(['0000_init', '0001_next', '0002_dev']),
          'git show HEAD:drizzle/meta/_journal.json': journal(['0000_init', '0001_next', '0002_dev']),
        },
      }),
    });
    expect(blocked.row('上一个 tag')?.detail).toContain('v1.4.0');
    expect(blocked.row('已发布迁移')).toMatchObject({ verdict: 'stop', detail: expect.stringContaining('drizzle/0002_dev.sql 已发布，不能修改') });

    const preserved = preflight({
      responses: scenario({
        overrides: {
          'git diff --name-status --no-renames -z v1.4.0 HEAD': 'A\0drizzle/0002_dev.sql\0',
          'git diff --name-status --no-renames -z v2.5.0-dev.1 HEAD': '',
          'git show v2.5.0-dev.1:drizzle/meta/_journal.json': journal(['0000_init', '0001_next', '0002_dev']),
          'git show HEAD:drizzle/meta/_journal.json': journal(['0000_init', '0001_next', '0002_dev']),
        },
      }),
    });
    expect(preserved.row('已发布迁移')?.verdict).toBe('pass');

    const rewrittenAcrossDev = preflight({
      responses: scenario({
        overrides: {
          'git tag --merged HEAD --list v*': 'v1.4.0\nv2.5.0-dev.1\nv2.5.0-dev.2',
          'git diff --name-status --no-renames -z v1.4.0 HEAD': '',
          'git diff --name-status --no-renames -z v2.5.0-dev.1 HEAD': 'M\0drizzle/0002_dev.sql\0',
          'git diff --name-status --no-renames -z v2.5.0-dev.2 HEAD': '',
          'git show v1.4.0:drizzle/meta/_journal.json': journal(['0000_init', '0001_next']),
          'git show v2.5.0-dev.1:drizzle/meta/_journal.json': journal(['0000_init', '0001_next', '0002_dev']),
          'git show v2.5.0-dev.2:drizzle/meta/_journal.json': journal(['0000_init', '0001_next', '0002_dev']),
          'git show HEAD:drizzle/meta/_journal.json': journal(['0000_init', '0001_next', '0002_dev']),
        },
      }),
    });
    expect(rewrittenAcrossDev.row('已发布迁移')).toMatchObject({
      verdict: 'stop',
      detail: expect.stringContaining('drizzle/0002_dev.sql'),
    });

    const dev3Rewritten = preflight({
      input: '2.5.0-dev.3',
      version: '2.5.0-dev.3',
      responses: scenario({
        tag: 'v2.5.0-dev.3',
        baseline: 'v2.5.0-dev.2',
        overrides: {
          'git tag --merged HEAD --list v*': 'v1.4.0\nv2.5.0-dev.1\nv2.5.0-dev.2\n',
          'git diff --name-status --no-renames -z v1.4.0 HEAD': '',
          'git diff --name-status --no-renames -z v2.5.0-dev.1 HEAD': 'M\0drizzle/0002_dev.sql\0',
          'git diff --name-status --no-renames -z v2.5.0-dev.2 HEAD': '',
          'git show v1.4.0:drizzle/meta/_journal.json': journal(['0000_init', '0001_next']),
          'git show v2.5.0-dev.1:drizzle/meta/_journal.json': journal(['0000_init', '0001_next', '0002_dev']),
          'git show v2.5.0-dev.2:drizzle/meta/_journal.json': journal(['0000_init', '0001_next', '0002_dev']),
          'git show HEAD:drizzle/meta/_journal.json': journal(['0000_init', '0001_next', '0002_dev']),
        },
      }),
    });
    expect(dev3Rewritten.row('已发布迁移')).toMatchObject({
      verdict: 'stop',
      detail: expect.stringContaining('drizzle/0002_dev.sql'),
    });
  });
});

describe('release:preflight CLI', () => {
  it('prints the verdict table and exits by the worst verdict', () => {
    const out: string[] = [];
    const { run } = fakeRun(scenario({ overrides: { 'git status --porcelain --untracked-files=normal': '?? a|b.txt\n' } }));
    const code = runCli(['v2.5.0', '--branch', 'main'], { root: workspace(), run, log: (line: string) => out.push(line), error: () => {} });
    expect(code).toBe(1);
    expect(out[0]).toBe(`release:preflight v2.5.0，发版分支 main，HEAD ${HEAD.slice(0, 10)}`);
    expect(out).toContain('| 结论 | 检查项 | 说明 |');
    expect(out).toContain('| stop | 工作树 | 1 个文件有未提交的改动，例如 a\\|b.txt |');
  });

  it.each([[[]], [['2.5.0', '2.6.0']], [['2.5.0', '--branch']], [['2.5.0', '--branch', '-x']], [['2.5.0', '--branch=a..b']], [['--force', '2.5.0']]])(
    'rejects usage %j',
    (args) => {
      const errors: string[] = [];
      expect(runCli(args, { root: workspace(), run: fakeRun({}).run, log: () => {}, error: (line: string) => errors.push(line) })).toBe(2);
      expect(errors[0]).toContain('用法：npm run release:preflight');
    },
  );
});
