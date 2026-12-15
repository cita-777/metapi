import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { expect, it } from 'vitest';

it('keeps URL trailing-slash normalization on the shared linear implementation', () => {
  const root = fileURLToPath(new URL('../../', import.meta.url));
  const violations: string[] = [];
  function inspect(directory: string) {
    for (const entry of readdirSync(directory, { withFileTypes: true })) {
      const path = join(directory, entry.name);
      if (entry.isDirectory()) inspect(path);
      else if (/\.[jt]sx?$/.test(entry.name) && !entry.name.includes('.test.')) {
        if (readFileSync(path, 'utf8').includes(String.raw`/\/+$/`)) violations.push(relative(root, path));
      }
    }
  }
  inspect(root);
  expect(violations).toEqual([]);
});
