import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

const runnerFile = resolve('scripts/runtime/docker-runner.mjs');

function checkRunnerExport(file: string) {
  // 子进程隔离信号处理器。将模块路径放在 argv[2]，使 Runner 不会误判为 CLI 入口。
  return spawnSync(process.execPath, ['--input-type=module', '--eval', `
    import { pathToFileURL } from 'node:url';
    const runner = await import(pathToFileURL(process.argv[2]).href);
    if (typeof runner.run !== 'function') {
      throw new TypeError('docker-runner.mjs must export a run() function');
    }
  `, 'metapi-qa-runner-contract', file], { encoding: 'utf8', timeout: 5_000 });
}

describe('Docker Runner contract', () => {
  it.skipIf(!existsSync(runnerFile))('loads the runtime entry and requires an exported run function', () => {
    const result = checkRunnerExport(runnerFile);
    expect(result.error).toBeUndefined();
    expect(result.status, result.stderr).toBe(0);
  });

  it.each([
    ['export const run = async () => {};', 0],
    ['function start() {} export { start as run };', 0],
    [`
      import { fileURLToPath } from 'node:url';
      if (process.argv[1] === fileURLToPath(import.meta.url)) throw new Error('unexpected CLI invocation');
      export function run() {}
    `, 0],
    ['const run = () => {};', 1],
    ['export const run = false;', 1],
  ])('checks the loaded export for %s', (source, status) => {
    const root = mkdtempSync(join(tmpdir(), 'metapi-runner-contract-'));
    try {
      const file = join(root, 'docker-runner.mjs');
      writeFileSync(file, source);
      const result = checkRunnerExport(file);
      expect(result.error).toBeUndefined();
      expect(result.status, result.stderr).toBe(status);
      if (status === 1) expect(result.stderr).toContain('must export a run() function');
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
