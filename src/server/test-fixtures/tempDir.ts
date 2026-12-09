import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { onTestFinished } from 'vitest';

export function createTempDir(prefix: string) {
  const directory = mkdtempSync(join(tmpdir(), prefix));
  onTestFinished(() => rmSync(directory, { recursive: true, force: true }));
  return directory;
}

// SQLite parity 在内部创建数据库。先指定本例的临时目录，迁移中途失败也能清理。
export function isolateTestTmpdir() {
  const key = process.platform === 'win32' ? 'TEMP' : 'TMPDIR';
  const previous = process.env[key];
  process.env[key] = createTempDir('metapi-parity-test-');
  onTestFinished(() => {
    if (previous === undefined) delete process.env[key];
    else process.env[key] = previous;
  });
}
