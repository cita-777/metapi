import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { describe, expect, it, onTestFinished } from 'vitest';
import { buildVitestArgs, parseArgs, vitestEnv } from './test-scoped.mjs';

describe('定向测试入口', () => {
  it('changed 按实际合并基点选测，默认由 Vitest 决定并行度', () => {
    expect(buildVitestArgs(parseArgs(['changed']), 'abc123')).toEqual([
      'run', '--changed', 'abc123',
    ]);
  });

  it('related 默认交给 Vitest 调度，也可透传显式限制', () => {
    expect(buildVitestArgs(parseArgs(['related', 'src/a.ts']))).toEqual(['related', '--run', 'src/a.ts']);
    expect(buildVitestArgs(parseArgs(['related', 'src/a.ts', '--', '--maxWorkers=6'], '2'))).toEqual([
      'related', '--run', 'src/a.ts', '--maxWorkers=6',
    ]);
  });

  it('保留多个文件、空格、Windows 路径和分隔符后的原始参数', () => {
    const files = ['src/two words.ts', 'src\\utils.ts'];
    const extra = ['-t', 'some test', '--reporter=verbose', '--', '--maxWorkers=2'];
    const args = parseArgs(['related', ...files, '--', ...extra], '4');
    expect(buildVitestArgs(args)).toEqual(['related', '--run', ...files, '--maxWorkers=4', ...extra]);
  });

  it('changed 也可透传参数', () => {
    expect(buildVitestArgs(parseArgs(['changed', '--', '--bail=1']), 'abc123')).toEqual([
      'run', '--changed', 'abc123', '--bail=1',
    ]);
  });

  it('显式并行度优先于环境变量，重复的显式选项仍交给 Vitest 处理', () => {
    const options = ['--max-workers', '50%'];
    expect(buildVitestArgs(parseArgs(['changed', '--', ...options], 'invalid'), 'abc123')).toEqual([
      'run', '--changed', 'abc123', ...options,
    ]);
    const repeated = ['--maxWorkers', '2', '--max-workers=4'];
    expect(buildVitestArgs(parseArgs(['related', 'src/a.ts', '--', ...repeated], '1'))).toEqual([
      'related', '--run', 'src/a.ts', ...repeated,
    ]);
  });

  it('changed 让 Git 返回中文原路径，保留传入的 Git 配置', () => {
    const cwd = mkdtempSync(join(tmpdir(), 'metapi-changed-'));
    onTestFinished(() => rmSync(cwd, { recursive: true, force: true }));
    const env = vitestEnv('changed', {
      PATH: process.env.PATH, GIT_CONFIG_COUNT: '1', GIT_CONFIG_KEY_0: 'test.keep', GIT_CONFIG_VALUE_0: 'yes',
    });
    const git = (...args: string[]) => execFileSync('git', args, { cwd, env, encoding: 'utf8' }).trim();
    git('init', '-q', '--template=');
    git('config', 'core.quotePath', 'true');
    writeFileSync(join(cwd, '通道 1.ts'), '');
    expect(git('ls-files', '--others')).toBe('通道 1.ts');
    expect(git('config', 'test.keep')).toBe('yes');
  });

  it('不把选项误当作文件', () => {
    expect(() => parseArgs(['related'])).toThrow(/文件/);
    expect(() => parseArgs(['related', '--', '--reporter', 'verbose'])).toThrow(/文件/);
    expect(() => parseArgs(['related', '--watch'])).toThrow(/文件/);
    expect(() => parseArgs(['related', '--reporter', 'verbose'])).toThrow(/文件/);
    expect(() => parseArgs(['unknown'])).toThrow(/模式/);
  });

  it.each(['', '0', '1.2', '-1', 'two', '9007199254740992'])('拒绝无效的 worker 数 %s', (workers) => {
    expect(() => parseArgs(['changed'], workers)).toThrow(/METAPI_TEST_WORKERS/);
  });
});

function runFixture(mode: string, ...args: string[]) {
  const cwd = mkdtempSync(join(tmpdir(), 'metapi-p0a-cli-'));
  onTestFinished(() => rmSync(cwd, { recursive: true, force: true }));
  const entry = join(cwd, 'node_modules', 'vitest');
  mkdirSync(entry, { recursive: true });
  writeFileSync(join(entry, 'vitest.mjs'), 'console.log(JSON.stringify(process.argv.slice(2))); process.exitCode = 37;');
  return spawnSync(process.execPath, [resolve('scripts/dev/test-scoped.mjs'), mode, ...args], {
    cwd, encoding: 'utf8', env: { ...process.env, GIT_DIR: join(cwd, 'missing'), METAPI_TEST_WORKERS: '3' },
  });
}

it('找不到合并基点时提示 fetch，且不运行 Vitest', () => {
  const result = runFixture('changed');
  expect(result.status).toBe(1);
  expect(result.stderr).toContain('git fetch origin main');
  expect(result.stdout).toBe('');
});

it('透传包含空格的参数和 Vitest 退出码', () => {
  const result = runFixture('related', 'file name.ts', '--', '-t', 'two words');
  expect(result.status).toBe(37);
  expect(JSON.parse(result.stdout)).toEqual(['related', '--run', 'file name.ts', '--maxWorkers=3', '-t', 'two words']);
});
