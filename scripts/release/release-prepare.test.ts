import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { planRelease, runCli, setLockfileVersion, setPackageVersion } from './release-prepare.mjs';

const json = (value: unknown) => `${JSON.stringify(value, null, 2)}\n`;
const packageJson = json({ name: 'metapi', version: '1.4.0', private: true, scripts: { test: 'vitest' } });
const packageLock = json({
  name: 'metapi',
  version: '1.4.0',
  lockfileVersion: 3,
  requires: true,
  packages: {
    '': { name: 'metapi', version: '1.4.0', dependencies: { fastify: '^5.0.0' } },
    'node_modules/fastify': { version: '5.0.0' },
  },
});

const directories: string[] = [];
afterEach(() => {
  for (const directory of directories.splice(0)) rmSync(directory, { recursive: true, force: true });
});

function workspace(files: Record<string, string>) {
  const root = mkdtempSync(join(tmpdir(), 'metapi-release-prepare-'));
  directories.push(root);
  for (const [path, text] of Object.entries({ 'package.json': packageJson, 'package-lock.json': packageLock, ...files })) {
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

const fragment = (path: string, text: string) => ({ path, name: path.split('/').pop()!, text });

describe('release version sync', () => {
  it('changes only the root version fields and keeps key order', () => {
    expect(setPackageVersion(packageJson, '1.5.0')).toBe(packageJson.replace('"version": "1.4.0"', '"version": "1.5.0"'));
    const lock = JSON.parse(setLockfileVersion(packageLock, '1.5.0'));
    expect(lock.version).toBe('1.5.0');
    expect(lock.packages[''].version).toBe('1.5.0');
    expect(lock.packages['node_modules/fastify'].version).toBe('5.0.0');
    expect(Object.keys(lock)).toEqual(['name', 'version', 'lockfileVersion', 'requires', 'packages']);
  });

  it('refuses files that npm would not have written', () => {
    expect(() => setPackageVersion(packageJson.replaceAll('\n', '\r\n'), '1.5.0')).toThrow('不是 npm 默认的两空格缩进格式');
    expect(() => setPackageVersion(JSON.stringify({ version: '1.4.0' }), '1.5.0')).toThrow('不是 npm 默认的两空格缩进格式');
    expect(() => setLockfileVersion(json({ version: '1.4.0', lockfileVersion: 1 }), '1.5.0')).toThrow('packages[""]');
  });
});

describe('release plan', () => {
  const base = {
    fragments: [fragment('changelog.d/fix-a.md', '### 修复\n- 修复 A\n')],
    packageJsonText: packageJson,
    packageLockText: packageLock,
    exists: () => false,
  };

  it('composes notes, removes stable fragments and keeps development fragments', () => {
    const stable = planRelease({ ...base, input: 'v1.5.0' });
    expect(stable).toMatchObject({ notesPath: 'docs/releases/v1.5.0.md', currentVersion: '1.4.0', removals: ['changelog.d/fix-a.md'] });
    expect(stable.notes).toContain('## 修复\n\n- 修复 A');
    const development = planRelease({ ...base, input: '1.4.1-dev.1' });
    expect(development).toMatchObject({ notesPath: 'docs/releases/v1.4.1-dev.1.md', removals: [], fragments: ['changelog.d/fix-a.md'] });
  });

  it.each([
    ['1.4', '版本号无效'],
    ['1.4.0', '必须高于 package.json 当前版本 1.4.0'],
    ['1.3.9', '必须高于 package.json 当前版本 1.4.0'],
    ['3.0.0', 'supported release majors'],
  ])('rejects target %s', (input, message) => {
    expect(() => planRelease({ ...base, input })).toThrow(message);
  });

  it('rejects an existing notes file and an empty fragment set', () => {
    expect(() => planRelease({ ...base, input: '1.5.0', exists: (path: string) => path === 'docs/releases/v1.5.0.md' })).toThrow('已存在');
    expect(() => planRelease({ ...base, input: '1.5.0', fragments: [] })).toThrow('没有待合成的片段');
  });
});

describe('release:prepare CLI', () => {
  it('writes the notes, deletes merged fragments and syncs both versions', () => {
    const root = workspace({
      'changelog.d/README.md': '# 说明\n',
      'changelog.d/feature-b.md': '### 新增\n- 新增 B\n',
      'changelog.d/fix-a.md': '### 修复\n- 修复 A\n',
    });
    const result = cli(['1.5.0'], root);
    expect(result).toMatchObject({ code: 0, err: '' });
    expect(result.out).toContain('已生成 docs/releases/v1.5.0.md：2 个片段，新增 1 条、修复 1 条');
    expect(result.out).toContain('版本号：1.4.0 → 1.5.0');
    expect(readFileSync(join(root, 'docs/releases/v1.5.0.md'), 'utf8')).toContain('## 新增\n\n- 新增 B\n\n## 修复\n\n- 修复 A\n');
    expect(existsSync(join(root, 'changelog.d/fix-a.md'))).toBe(false);
    expect(existsSync(join(root, 'changelog.d/README.md'))).toBe(true);
    expect(JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')).version).toBe('1.5.0');
    expect(JSON.parse(readFileSync(join(root, 'package-lock.json'), 'utf8')).packages[''].version).toBe('1.5.0');
  });

  it('prints the plan without writing on --dry-run', () => {
    const root = workspace({ 'changelog.d/fix-a.md': '### 修复\n- 修复 A\n' });
    const result = cli(['--dry-run', '1.5.0'], root);
    expect(result.code).toBe(0);
    expect(result.out).toContain('## 修复\n\n- 修复 A');
    expect(result.out).toContain('（--dry-run：没有写入任何文件）');
    expect(existsSync(join(root, 'docs/releases/v1.5.0.md'))).toBe(false);
    expect(readFileSync(join(root, 'package.json'), 'utf8')).toBe(packageJson);
  });

  it('changes nothing when any fragment is invalid', () => {
    const root = workspace({ 'changelog.d/fix-a.md': '### 修复\n- 修复 A\n', 'changelog.d/fix-b.md': '### Fixed\n- b\n' });
    const result = cli(['1.5.0'], root);
    expect(result.code).toBe(1);
    expect(result.err).toContain('changelog.d/fix-b.md:1:');
    expect(result.err).toContain('没有改动任何文件');
    expect(existsSync(join(root, 'changelog.d/fix-a.md'))).toBe(true);
    expect(readFileSync(join(root, 'package.json'), 'utf8')).toBe(packageJson);
  });

  it('reports usage errors', () => {
    const root = workspace({});
    expect(cli([], root).code).toBe(2);
    expect(cli(['1.5.0', '1.6.0'], root).code).toBe(2);
    expect(cli(['--force'], root).code).toBe(2);
  });
});
