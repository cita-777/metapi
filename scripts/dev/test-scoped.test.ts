import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { describe, expect, it, onTestFinished } from 'vitest';
import { checkNodeVersion, parseNodeMajor } from './node-version-check.mjs';
import { buildVitestArgs, parseArgs } from './test-scoped.mjs';

describe('Node 主版本检查', () => {
  it.each(['25', '25.0.0\n', ' v25.9.0\r\n'])('允许同一主版本的不同补丁：%s', (version) => {
    expect(checkNodeVersion(version, 'v25.1.2', 'test:changed')).toBe(25);
  });

  it('提示当前版本、要求及三种可用的切换方式', () => {
    expect(() => checkNodeVersion('26', 'v25.9.0', 'test:related')).toThrow(
      /v25\.9\.0.*主版本 26.*fnm use.*nvm use.*fnm exec --using=26 npm run test:related/,
    );
  });

  it('重试命令保留原始文件和 Vitest 参数，并为特殊字符加引号', () => {
    const args = ['src/two words.ts', "it's.ts", '--', '--reporter=verbose'];
    expect(() => checkNodeVersion('26', 'v25.9.0', 'test:related', args)).toThrow(
      "fnm exec --using=26 npm run test:related -- 'src/two words.ts' 'it'\\''s.ts' -- --reporter=verbose",
    );
  });

  it('没有参数时不追加分隔符', () => {
    expect(() => checkNodeVersion('26', 'v25.9.0', 'test:changed')).toThrow(/npm run test:changed$/);
  });

  it.each(['', 'lts/*', '25beta', 'v25.1.x', '25\n26'])('拒绝非数字版本：%s', (version) => {
    expect(() => parseNodeMajor(version)).toThrow(/\.nvmrc.*数字/);
  });
});

describe('定向测试入口', () => {
  it('changed 按实际合并基点选测，默认由 Vitest 决定并行度', () => {
    expect(buildVitestArgs(parseArgs(['changed']), 'abc123')).toEqual([
      'run', '--changed', 'abc123',
    ]);
  });

  it('related 默认交给 Vitest 调度，也可透传显式限制', () => {
    expect(buildVitestArgs(parseArgs(['related', 'src/a.ts']))).toEqual(['related', '--run', 'src/a.ts']);
    expect(buildVitestArgs(parseArgs(['related', 'src/a.ts', '--', '--maxWorkers=6']))).toEqual([
      'related', '--run', 'src/a.ts', '--maxWorkers=6',
    ]);
  });

  it('保留多个文件、空格、Windows 路径和分隔符后的原始参数', () => {
    const files = ['src/two words.ts', 'src\\utils.ts'];
    const extra = ['-t', 'some test', '--reporter=verbose', '--', 'tail'];
    const args = parseArgs(['related', ...files, '--', ...extra], '4');
    expect(buildVitestArgs(args)).toEqual(['related', '--run', ...files, '--maxWorkers=4', ...extra]);
  });

  it('changed 也可透传参数', () => {
    expect(buildVitestArgs(parseArgs(['changed', '--', '--bail=1']), 'abc123')).toEqual([
      'run', '--changed', 'abc123', '--bail=1',
    ]);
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
  writeFileSync(join(cwd, '.nvmrc'), process.version);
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
