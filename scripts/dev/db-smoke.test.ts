import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { expect, it, onTestFinished } from 'vitest';

function fixture() {
  const dir = mkdtempSync(join(tmpdir(), 'metapi-smoke-'));
  onTestFinished(() => rmSync(dir, { recursive: true, force: true }));
  const fallback = join(dir, 'fallback.db');
  const file = join(dir, 'local=private-fixture.db');
  const run = (...args: string[]) => {
    const result = spawnSync(process.execPath, ['--import', 'tsx', 'scripts/dev/db-smoke.ts', ...args], {
      encoding: 'utf8',
      env: { ...process.env, DATA_DIR: dir, DB_TYPE: 'sqlite', DB_URL: fallback, DOTENV_CONFIG_PATH: join(dir, '.env') },
    });
    expect(result.error).toBeUndefined();
    const output = result.stdout + result.stderr;
    expect(output).not.toContain('private-fixture');
    expect(existsSync(fallback)).toBe(false);
    expect(existsSync(join(dir, 'hub.db'))).toBe(false);
    return { status: result.status, output };
  };
  return { run, file, dir };
}

it.each(['inline', 'separate'])('冒烟检查使用完整的数据库路径，值中的等号不分隔参数（%s）', (mode) => {
  const { run, file, dir } = fixture();
  const result = mode === 'inline' ? run(`--db-url=${file}`) : run('--db-url', file);
  expect(result.status).toBe(0);
  expect(result.output).toContain('[db-smoke] success');
  expect(existsSync(file)).toBe(true);
  expect(existsSync(join(dir, 'local'))).toBe(false);
});

it.each([
  ['--db-type', 'sqltie'],
  ['--db-url', ''],
  ['--db-url'],
  ['--unknown=private-fixture'],
])('目标参数无效时直接失败，不回退到其他数据库（%s）', (...args) => {
  const { run } = fixture();
  expect(run(...args).status).toBe(1);
});

it('数据库目录无法创建时，错误信息不回显路径', () => {
  const { run, file } = fixture();
  writeFileSync(file, 'fixture');
  const result = run('--db-url', join(file, 'probe.db'));
  expect(result.status).toBe(1);
  expect(result.output).toContain('[db-smoke] failed');
});
