import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  composeReleaseNotes,
  countEntries,
  evaluatePullRequestFragments,
  fragmentNameForBranch,
  parseFragment,
  releaseNotesPath,
  runCli,
  selectFragmentPaths,
  validateFragment,
} from './changelog-fragments.mjs';

const directories: string[] = [];
afterEach(() => {
  for (const directory of directories.splice(0)) rmSync(directory, { recursive: true, force: true });
});

function workspace(files: Record<string, string>) {
  const root = mkdtempSync(join(tmpdir(), 'metapi-changelog-'));
  directories.push(root);
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(join(root, path, '..'), { recursive: true });
    writeFileSync(join(root, path), text);
  }
  return root;
}

function cli(args: string[], root: string) {
  const out: string[] = [];
  const err: string[] = [];
  const code = runCli(args, { root, log: (line: string) => out.push(line), error: (line: string) => err.push(line) });
  return { code, out: out.join('\n'), err: err.join('\n') };
}

const messages = (text: string) => parseFragment(text).errors.map(({ line, message }) => `${line}: ${message}`);

describe('changelog fragment format', () => {
  it('maps branch names to fragment names and release notes paths', () => {
    expect(fragmentNameForBranch('fix/model-list-refresh')).toBe('fix-model-list-refresh.md');
    expect(fragmentNameForBranch('chore/a/b')).toBe('chore-a-b.md');
    expect(fragmentNameForBranch('')).toBe('');
    expect(releaseNotesPath('1.5.0-dev.2')).toBe('docs/releases/v1.5.0-dev.2.md');
  });

  it('accepts the three sections, continuation lines, CRLF and a byte order mark', () => {
    const text = `${String.fromCharCode(0xfeff)}### 修复\r\n\r\n- 修复模型列表没有刷新的问题\r\n  （切换站点后出现）\r\n\r\n### 新增\n- 新增 \`<model>\` 占位符说明\n`;
    const { sections, errors } = parseFragment(text);
    expect(errors).toEqual([]);
    expect([...sections.keys()]).toEqual(['修复', '新增']);
    expect(sections.get('修复')).toEqual(['- 修复模型列表没有刷新的问题\n  （切换站点后出现）']);
    expect(validateFragment({ name: 'fix-model-list.md', text })).toEqual([]);
  });

  it.each([
    ['## 新增\n- 新增功能', '1: 只允许 "### 新增"、"### 变更"、"### 修复" 三种小节标题'],
    ['### Added\n- 新增功能', '1: 只允许 "### 新增"、"### 变更"、"### 修复" 三种小节标题'],
    ['- 新增功能', '1: 条目必须写在合法的小节标题下面'],
    ['### 新增\n* 新增功能', '2: 条目只用顶格的 "- " 开头，不要嵌套或编号'],
    ['### 新增\n- 新增功能\n  - 嵌套条目', '3: 条目只用顶格的 "- " 开头，不要嵌套或编号'],
    ['### 新增\n1. 新增功能', '2: 条目只用顶格的 "- " 开头，不要嵌套或编号'],
    ['### 新增\n-', '2: 条目内容为空'],
    ['### 新增\n普通段落', '2: 只允许小节标题、以 "- " 开头的条目和缩进两格的续行'],
    ['### 新增\n- Add model tags', '2: 条目要用中文写面向用户的描述'],
    ['### 新增\n- 新增 <details> 折叠', '2: 尖括号标签和 {{ 要放进反引号，否则发布说明会吞掉或误解析它们'],
    ['### 新增\n- 新增 {{ model }} 变量', '2: 尖括号标签和 {{ 要放进反引号，否则发布说明会吞掉或误解析它们'],
    ['### 新增\n\n### 修复\n- 修复问题', '1: 小节 "### 新增" 没有条目'],
    ['### 修复\n- 修复 A\n### 修复\n- 修复 B', '3: 小节 "### 修复" 重复，请合并到第 1 行'],
    ['', '1: 片段为空；至少写一个 "### 新增"、"### 变更"、"### 修复" 小节'],
  ])('rejects %j', (text, expected) => {
    expect(messages(text)).toContain(expected);
  });

  it('allows autolinks and markup inside inline code, and rejects unmatched backtick runs', () => {
    expect(messages('### 变更\n- 文档见 <https://example.com/docs>，配置项 `<model>` 与 `` `<model>` `` 保持原样')).toEqual([]);
    expect(messages('### 修复\n- 修复 `<model>`` 显示')).toContain('2: 尖括号标签和 {{ 要放进反引号，否则发布说明会吞掉或误解析它们');
  });

  it('requires the file name to follow the branch naming rule', () => {
    const text = '### 修复\n- 修复问题';
    expect(validateFragment({ name: 'README.md', text })).toHaveLength(1);
    expect(validateFragment({ name: 'fix foo.md', text })).toHaveLength(1);
    expect(validateFragment({ name: '.hidden.md', text })).toHaveLength(1);
    expect(validateFragment({ name: 'feature-v2g.dashboard.md', text })).toEqual([]);
  });
});

describe('release notes composition', () => {
  it('merges fragments in a fixed section order and sorts fragments by file name', () => {
    const notes = composeReleaseNotes([
      { name: 'fix-b.md', text: '### 修复\n- 修复 B\n' },
      { name: 'feature-a.md', text: '### 修复\n- 修复 A\n\n### 新增\n- 新增 A\n  第二行\n' },
      { name: 'chore-c.md', text: '### 变更\n- 变更 C\n' },
    ]);
    expect(notes).toBe([
      '<!-- 由 npm run release:prepare 从 3 个 changelog 片段合成。发布前可以在前面补充更新亮点和升级说明。 -->',
      '',
      '## 新增',
      '',
      '- 新增 A',
      '  第二行',
      '',
      '## 变更',
      '',
      '- 变更 C',
      '',
      '## 修复',
      '',
      '- 修复 A',
      '- 修复 B',
      '',
    ].join('\n'));
    expect(Object.fromEntries(countEntries([{ text: '### 修复\n- 修复 A\n- 修复 B' }]))).toEqual({ 新增: 0, 变更: 0, 修复: 2 });
  });

  it('refuses to compose an invalid fragment', () => {
    expect(() => composeReleaseNotes([{ name: 'bad.md', text: '### Added\n- x' }])).toThrow('changelog.d/bad.md:1:');
  });
});

describe('pull request fragment rule', () => {
  it('selects only direct markdown fragments other than the README', () => {
    expect(selectFragmentPaths([
      'changelog.d/README.md', 'changelog.d/b.md', 'changelog.d\\a.md', 'changelog.d/nested/c.md',
      'changelog.d/notes.txt', 'docs/changelog.d/d.md', 'changelog.d/b.md',
    ])).toEqual(['changelog.d/b.md']);
    expect(selectFragmentPaths([
      'changelog.d/README.md', 'changelog.d/b.md', 'changelog.d\\a.md',
    ], { normalizeSeparators: true })).toEqual(['changelog.d/a.md', 'changelog.d/b.md']);
  });

  it('requires a fragment and only hints when its name differs from the branch', () => {
    expect(evaluatePullRequestFragments({ changedPaths: ['src/a.ts'], branch: 'fix/a' })).toMatchObject({ missing: true, expected: 'changelog.d/fix-a.md' });
    expect(evaluatePullRequestFragments({ changedPaths: ['changelog.d/fix-a.md'], branch: 'fix/a' })).toMatchObject({ missing: false, nameMismatch: false });
    expect(evaluatePullRequestFragments({ changedPaths: ['changelog.d/other.md'], branch: 'fix/a' })).toMatchObject({ missing: false, nameMismatch: true });
  });
});

describe('changelog fragment CLI', () => {
  it('checks every fragment or only the named files and reports file and line', () => {
    const root = workspace({
      'changelog.d/README.md': '# 说明\n不是片段',
      'changelog.d/.gitkeep': '',
      'changelog.d/fix-a.md': '### 修复\n- 修复 A\n',
      'changelog.d/fix-b.md': '### 修复\n- fix b\n',
    });
    expect(cli(['check'], root)).toMatchObject({ code: 1, err: expect.stringContaining('changelog.d/fix-b.md:2: 条目要用中文写面向用户的描述') });
    expect(cli(['check', 'changelog.d/fix-a.md', 'changelog.d/README.md'], root)).toMatchObject({ code: 0, out: 'changelog 片段检查通过：1 个片段' });
    expect(cli(['check', 'src/a.md'], root)).toMatchObject({ code: 1, err: expect.stringContaining('src/a.md:1: 不是 changelog.d/ 下的片段') });
  });

  it('reports stray files and composes valid fragments', () => {
    const stray = workspace({ 'changelog.d/notes.txt': 'x', 'changelog.d/nested/a.md': '### 修复\n- 修复 A' });
    const result = cli(['check'], stray);
    expect(result.code).toBe(1);
    expect(result.err).toContain('changelog.d/nested:1: 片段目录不支持子目录');
    expect(result.err).toContain('changelog.d/notes.txt:1: 片段必须是 .md 文件');

    const root = workspace({ 'changelog.d/fix-a.md': '### 修复\n- 修复 A\n' });
    expect(cli(['compose'], root)).toMatchObject({ code: 0, out: expect.stringContaining('## 修复\n\n- 修复 A') });
    expect(cli(['compose', 'extra'], root).code).toBe(2);
    expect(cli(['unknown'], root).code).toBe(2);
    expect(cli(['pr'], root).code).toBe(2);
  });

  it('checks added or modified fragments between two commits', () => {
    const root = workspace({ 'src/a.ts': 'export {};\n', 'changelog.d/old.md': '### 修复\n- 修复旧问题\n' });
    const git = (...args: string[]) => execFileSync('git', args, { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
    const commit = (message: string) => {
      git('add', '-A');
      git('-c', 'user.name=test', '-c', 'user.email=test@example.invalid', '-c', 'commit.gpgsign=false',
        '-c', 'core.hooksPath=/dev/null', 'commit', '--quiet', '-m', message);
    };
    git('init', '--quiet');
    commit('base');
    const base = git('rev-parse', 'HEAD');

    rmSync(join(root, 'changelog.d/old.md'));
    writeFileSync(join(root, 'src/a.ts'), 'export const a = 1;\n');
    commit('code only');
    expect(cli(['pr', '--base', base, '--branch', 'fix/a'], root)).toMatchObject({
      code: 1, err: expect.stringContaining('建议文件名 changelog.d/fix-a.md'),
    });

    writeFileSync(join(root, 'changelog.d/fix-a.md'), '### 修复\n- fix a\n');
    commit('bad fragment');
    expect(cli(['pr', '--base', base, '--branch', 'fix/a'], root)).toMatchObject({ code: 1, err: expect.stringContaining('changelog.d/fix-a.md:2:') });

    writeFileSync(join(root, 'changelog.d/fix-a.md'), '### 修复\n- 修复 A\n');
    commit('good fragment');
    expect(cli(['pr', '--base', base, '--head', 'HEAD', '--branch', 'fix/a'], root)).toMatchObject({ code: 0, out: 'changelog 片段检查通过：changelog.d/fix-a.md' });
    const prevGa = process.env.GITHUB_ACTIONS;
    try {
      delete process.env.GITHUB_ACTIONS;
      expect(cli(['pr', '--base', base, '--branch', 'fix/other'], root).out).toContain('提示：片段文件名建议与分支一致：changelog.d/fix-other.md');
      process.env.GITHUB_ACTIONS = 'true';
      expect(cli(['pr', '--base', base, '--branch', 'fix/other'], root).out).toContain('::warning::片段文件名建议与分支一致：changelog.d/fix-other.md');
    } finally {
      if (prevGa === undefined) delete process.env.GITHUB_ACTIONS;
      else process.env.GITHUB_ACTIONS = prevGa;
    }

    // 校验 --head 版本里的片段内容，不读工作树。
    const good = git('rev-parse', 'HEAD');
    writeFileSync(join(root, 'changelog.d/fix-a.md'), '## Fixes\n- fix a\n');
    expect(cli(['pr', '--base', base, '--head', good, '--branch', 'fix/a'], root).code).toBe(0);
    rmSync(join(root, 'changelog.d/fix-a.md'));
    expect(cli(['pr', '--base', base, '--head', good, '--branch', 'fix/a'], root).code).toBe(0);
    commit('drop fragment');
    expect(cli(['pr', '--base', good, '--head', 'HEAD'], root).code).toBe(1);

    // 非 ASCII 文件名不被 git 转义，按原名报告文件名问题。
    writeFileSync(join(root, 'changelog.d/修复.md'), '### 修复\n- 修复 B\n');
    commit('non-ascii fragment name');
    expect(cli(['pr', '--base', good], root)).toMatchObject({
      code: 1, err: expect.stringContaining('changelog.d/修复.md:1: 文件名用分支名'),
    });

    // 嵌套子目录或非 .md 文件即使同 PR 有合法片段也会被拒绝。
    const badLayoutBase = git('rev-parse', 'HEAD');
    mkdirSync(join(root, 'changelog.d/nested'), { recursive: true });
    writeFileSync(join(root, 'changelog.d/nested/b.md'), '### 修复\n- 修复嵌套\n');
    writeFileSync(join(root, 'changelog.d/fix-c.md'), '### 修复\n- 修复 C\n');
    commit('nested fragment');
    expect(cli(['pr', '--base', badLayoutBase, '--branch', 'fix/c'], root)).toMatchObject({
      code: 1, err: expect.stringContaining('changelog.d/nested/b.md:1: 片段目录不支持子目录'),
    });

    // 符号链接替换为普通文件（T）应计入；普通文件替换为符号链接应被拒绝。
    const typeBase = git('rev-parse', 'HEAD');
    git('rm', '-q', '-rf', 'changelog.d/nested');
    const targetBlob = execFileSync('git', ['hash-object', '-w', '--stdin'], {
      cwd: root,
      input: 'fix-c.md',
      encoding: 'utf8',
    }).trim();
    git('update-index', '--add', '--cacheinfo', `120000,${targetBlob},changelog.d/link.md`);
    git('-c', 'user.name=test', '-c', 'user.email=test@example.invalid', '-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=/dev/null', 'commit', '-q', '-m', 'add symlink');
    expect(cli(['pr', '--base', typeBase], root)).toMatchObject({
      code: 1, err: expect.stringContaining('changelog.d/link.md:1: 片段必须是普通文件'),
    });
    const symlinkCommit = git('rev-parse', 'HEAD');
    git('rm', '-q', '--cached', 'changelog.d/link.md');
    writeFileSync(join(root, 'changelog.d/link.md'), '### 修复\n- 符号链接改为普通文件\n');
    commit('replace symlink with regular file');
    expect(cli(['pr', '--base', symlinkCommit, '--branch', 'link'], root)).toMatchObject({
      code: 0, out: 'changelog 片段检查通过：changelog.d/link.md',
    });

    writeFileSync(join(root, 'changelog.d/fix-escaped-backtick.md'), '### 修复\n- 修复 \\`<model>` 显示\n');
    commit('escaped backtick');
    expect(cli(['pr', '--base', symlinkCommit, '--branch', 'fix/escaped-backtick'], root)).toMatchObject({
      code: 1, err: expect.stringContaining('尖括号标签和 {{ 要放进反引号'),
    });
  });
});
