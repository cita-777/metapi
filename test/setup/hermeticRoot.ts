import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { TestProject } from 'vitest/node';

declare module 'vitest' {
  interface ProvidedContext {
    hermeticRoot: string;
  }
}

// vitest list 会加载测试文件，但不会执行文件里的 afterAll。
export default function setup(project: TestProject) {
  const root = mkdtempSync(join(tmpdir(), 'metapi-vitest-'));
  project.provide('hermeticRoot', root);
  return () => rmSync(root, { recursive: true, force: true });
}
